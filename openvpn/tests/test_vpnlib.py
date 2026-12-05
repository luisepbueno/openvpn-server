"""Unit tests for vpnlib / nft-gen (no RADIUS or OpenVPN needed).

In the container:  docker compose exec openvpn python3 -m unittest discover -s /opt/vpn-tests -v
Locally:           python -m unittest discover -s openvpn/tests -v
"""
import contextlib
import importlib.util
import io
import ipaddress
import json
import multiprocessing
import os
import sys
import tempfile
import time
import unittest

# The scripts live next to the tests in the repo, and in /etc/openvpn/scripts
# inside the image (where the tests are copied to /opt/vpn-tests).
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = next(p for p in (os.path.join(HERE, "..", "scripts"), "/etc/openvpn/scripts")
               if os.path.isdir(p))
sys.path.insert(0, SCRIPTS)

if os.name == "nt":  # fcntl is POSIX-only; a no-op stub lets the logic run on Windows
    import types
    sys.modules["fcntl"] = types.SimpleNamespace(flock=lambda *a: None, LOCK_EX=2)

import vpnlib  # noqa: E402

# nft-gen.py has a dash in its name, so it cannot be imported normally.
spec = importlib.util.spec_from_file_location("nftgen", os.path.join(SCRIPTS, "nft-gen.py"))
nftgen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nftgen)

# Valid baseline config: independent pools, each with its own gateway.
# "staff" is dual-stack (random IPv6 in a /64), full tunnel, gateways left
# to their defaults. "tiny" is IPv4-only, from an unrelated range, with an
# explicit gateway; a /30 leaves room for exactly one client (exhaustion
# test) and it has a pool route to test route merging.
BASE = {
    "default_pool": None,
    "pools": {
        "staff": {"cidr": "10.8.1.0/24", "cidr6": "2001:db8:8:1::/64", "redirect_gateway": True,
                  "dns": ["1.1.1.1", "2606:4700:4700::1111"], "push_routes": ["2001:db8:50::/48"]},
        "tiny": {"cidr": "10.20.2.0/30", "gateway": "10.20.2.2", "push_routes": ["192.168.50.0/24"]},
    },
}


def write_cfg(d, cfg):
    """Write a pools config dict to <d>/pools.json and return the path."""
    path = os.path.join(d, "pools.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    return path


def _alloc_worker(args):
    """Allocate one 'staff' address in a separate process (concurrency test).

    Module-level so multiprocessing can pickle it.
    """
    run_dir, pools_path = args
    cfg = vpnlib.load_pools(pools_path)
    return vpnlib.allocate(cfg, "staff", {"username": "u"}, run_dir=run_dir)  # (ipv4, ipv6)


class Base(unittest.TestCase):
    """Common fixture: a temp dir used as run dir, holding a valid pools.json."""

    def setUp(self):
        """Create the temp dir and load the BASE config from it."""
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.pools_path = write_cfg(self.dir, BASE)
        self.cfg = vpnlib.load_pools(self.pools_path)

    def tearDown(self):
        """Remove the temp dir and everything the test wrote into it."""
        self.tmp.cleanup()

    def bad(self, **changes):
        """Assert that BASE with the given changes is rejected by load_pools.

        Keyword "pool_<anything>" updates the "staff" pool with the given dict,
        "tiny_<anything>" the "tiny" pool; any other keyword replaces that
        top-level key (None deletes it).
        """
        cfg = json.loads(json.dumps(BASE))  # deep copy
        for k, v in changes.items():
            if k.startswith("pool_"):
                cfg["pools"]["staff"].update(v)
            elif k.startswith("tiny_"):
                cfg["pools"]["tiny"].update(v)
            elif v is None:
                cfg.pop(k, None)
            else:
                cfg[k] = v
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.load_pools(write_cfg(self.dir, cfg))


class TestConfig(Base):
    """pools.json validation and pool selection."""

    def test_valid(self):
        """The baseline loads; gateways default to the first host (IPv6: ::1) or are taken as given."""
        staff, tiny = self.cfg["pools"]["staff"], self.cfg["pools"]["tiny"]
        self.assertEqual(set(self.cfg["pools"]), {"staff", "tiny"})
        self.assertEqual(str(staff["gateway"]), "10.8.1.1")
        self.assertEqual(str(staff["gateway6"]), "2001:db8:8:1::1")
        self.assertEqual(str(tiny["gateway"]), "10.20.2.2")
        self.assertIsNone(tiny["gateway6"])

    def test_pools_need_no_common_supernet(self):
        """Pools from unrelated ranges are fine; only overlaps are rejected."""
        self.bad(tiny_x={"cidr": "10.8.1.128/25", "gateway": None})   # overlaps staff
        self.bad(tiny_x={"cidr6": "2001:db8:8:1:8000::/65"})          # overlaps staff (IPv6)

    def test_gateway_validation(self):
        """A gateway must be a host address of its own pool."""
        self.bad(tiny_x={"gateway": "10.20.3.1"})       # outside the pool
        self.bad(tiny_x={"gateway": "10.20.2.0"})       # network address
        self.bad(tiny_x={"gateway": "10.20.2.3"})       # broadcast address
        self.bad(tiny_x={"gateway": "not-an-ip"})
        self.bad(tiny_x={"cidr": "10.20.2.0/31", "gateway": None})   # no room for a client

    def test_removed_supernet_keys_rejected(self):
        """The old top-level supernet/gateway keys fail loudly instead of being ignored."""
        for key, value in (("supernet", "10.8.0.0/16"), ("gateway", "10.8.0.1"),
                           ("supernet6", "2001:db8:8::/48"), ("gateway6", "2001:db8:8::1")):
            cfg = json.loads(json.dumps(BASE))
            cfg[key] = value
            with self.subTest(key=key), self.assertRaises(vpnlib.ConfigError):
                vpnlib.load_pools(write_cfg(self.dir, cfg))

    def test_unknown_default(self):
        """default_pool must name a defined pool."""
        self.bad(default_pool="nope")

    def test_ipv6_config(self):
        """IPv6 settings load as networks/addresses, split by family."""
        staff = self.cfg["pools"]["staff"]
        self.assertEqual(str(staff["network6"]), "2001:db8:8:1::/64")
        self.assertEqual(staff["dns"], ["1.1.1.1"])
        self.assertEqual(staff["dns6"], ["2606:4700:4700::1111"])
        self.assertEqual([str(r) for r in staff["push_routes6"]], ["2001:db8:50::/48"])
        self.assertIsNone(self.cfg["pools"]["tiny"]["network6"])

    def test_ipv6_validation(self):
        """Bad IPv6 settings are rejected like their IPv4 counterparts."""
        self.bad(pool_x={"cidr6": "10.8.1.0/24"})                 # not IPv6
        self.bad(pool_x={"cidr6": "2001:db8:8:1::/125"})          # too small for OpenVPN
        self.bad(pool_x={"cidr6": "2001:db8:8::/48"})             # too large for OpenVPN
        self.bad(pool_x={"gateway6": "2001:db8:9::1"})            # outside the pool
        self.bad(pool_x={"gateway6": "2001:db8:8:1::"})           # the subnet-router anycast
        self.bad(tiny_x={"gateway6": "2001:db8:20::1"})           # gateway6 without cidr6
        self.bad(tiny_x={"dns": ["2606:4700:4700::1111"]})        # IPv6 DNS, IPv4-only pool
        self.bad(tiny_x={"push_routes": ["2001:db8:50::/48"]})    # IPv6 route, IPv4-only pool

    def test_default_dns_and_domain(self):
        """Top-level dns/domain apply to pools without their own; pool keys replace them."""
        cfg = json.loads(json.dumps(BASE))
        cfg["dns"] = ["10.0.0.53", "2001:db8:53::53"]
        cfg["domain"] = "Corp.Example.com"
        cfg["pools"]["other"] = {"cidr": "10.8.3.0/24", "cidr6": "2001:db8:8:3::/64",
                                 "dns": [], "domain": None}
        pools = vpnlib.load_pools(write_cfg(self.dir, cfg))["pools"]
        # tiny inherits, but only the IPv4 resolver (it has no IPv6).
        self.assertEqual((pools["tiny"]["dns"], pools["tiny"]["dns6"]), (["10.0.0.53"], []))
        self.assertEqual(pools["tiny"]["domain"], "corp.example.com")
        # staff keeps its own resolvers but inherits the domain.
        self.assertEqual(pools["staff"]["dns"], ["1.1.1.1"])
        self.assertEqual(pools["staff"]["domain"], "corp.example.com")
        # other explicitly has none.
        self.assertEqual((pools["other"]["dns"], pools["other"]["dns6"], pools["other"]["domain"]),
                         ([], [], None))

    def test_dns_and_domain_validation(self):
        """Bad resolvers and domains are rejected, at the top level and per pool."""
        for key, value in (("dns", ["not-an-ip"]), ("dns", "10.0.0.53"), ("domain", "bad domain"),
                           ("domain", "-x.example"), ("domain", 'x"; push "route'), ("domain", 7)):
            cfg = json.loads(json.dumps(BASE))
            cfg[key] = value
            with self.subTest(top=key, value=value), self.assertRaises(vpnlib.ConfigError):
                vpnlib.load_pools(write_cfg(self.dir, cfg))
        self.bad(tiny_x={"domain": "a..b"})

    def test_removed_filter_keys_rejected(self):
        """The old per-pool "allow"/"peers" filters fail loudly instead of being ignored."""
        self.bad(pool_x={"allow": ["0.0.0.0/0"]})
        self.bad(pool_x={"peers": ["tiny"]})

    def test_resolve_pool(self):
        """Known Framed-Pool wins; otherwise default_pool (None = refuse)."""
        self.assertEqual(vpnlib.resolve_pool(self.cfg, "staff"), "staff")
        self.assertIsNone(vpnlib.resolve_pool(self.cfg, "unknown"))
        self.assertIsNone(vpnlib.resolve_pool(self.cfg, None))
        self.cfg["default_pool"] = "tiny"
        self.assertEqual(vpnlib.resolve_pool(self.cfg, "unknown"), "tiny")

    def test_pool_networks_and_tun_addresses(self):
        """Helpers used by the firewall, routes and tun-up.sh list every pool."""
        self.assertEqual([str(n) for n in vpnlib.pool_networks(self.cfg, 4)], ["10.8.1.0/24", "10.20.2.0/30"])
        self.assertEqual([str(n) for n in vpnlib.pool_networks(self.cfg, 6)], ["2001:db8:8:1::/64"])
        self.assertEqual(vpnlib.tun_addresses(self.cfg),
                         [(4, "10.8.1.1/24"), (6, "2001:db8:8:1::1/64"), (4, "10.20.2.2/30")])


class TestLeases(Base):
    """IP allocation and release."""

    def test_allocate_release_reuse(self):
        """The gateway is never handed out; exhaustion raises; released IPs are reused."""
        a, a6 = vpnlib.allocate(self.cfg, "tiny", {"username": "a"}, run_dir=self.dir)
        self.assertEqual(a, "10.20.2.1")   # .2 is tiny's gateway
        self.assertIsNone(a6)              # IPv4-only pool
        with self.assertRaises(vpnlib.PoolExhausted):
            vpnlib.allocate(self.cfg, "tiny", {"username": "b"}, run_dir=self.dir)
        self.assertEqual(vpnlib.release(a, run_dir=self.dir)["username"], "a")
        self.assertIsNone(vpnlib.release(a, run_dir=self.dir))
        self.assertEqual(vpnlib.allocate(self.cfg, "tiny", {"username": "c"}, run_dir=self.dir)[0], a)

    def test_pools_are_independent(self):
        """Each pool allocates from its own subnet, skipping its own gateway."""
        self.assertEqual(vpnlib.allocate(self.cfg, "staff", {}, run_dir=self.dir)[0], "10.8.1.2")
        self.assertEqual(vpnlib.allocate(self.cfg, "tiny", {}, run_dir=self.dir)[0], "10.20.2.1")

    def test_ipv6_allocated_independently(self):
        """Dual-stack pools lease a random, unique IPv6 address stored in the same lease."""
        net6 = self.cfg["pools"]["staff"]["network6"]
        got = [vpnlib.allocate(self.cfg, "staff", {}, run_dir=self.dir) for _ in range(20)]
        v6 = [ipaddress.IPv6Address(ip6) for _, ip6 in got]
        self.assertEqual(len(set(v6)), 20)
        for a in v6:
            self.assertIn(a, net6)
            self.assertNotEqual(a, net6.network_address)  # subnet-router anycast
            self.assertNotEqual(a, self.cfg["pools"]["staff"]["gateway6"])
        ip, ip6 = got[0]
        self.assertEqual(vpnlib.list_leases(run_dir=self.dir)[ip]["ipv6"], ip6)
        self.assertEqual(vpnlib.release(ip, run_dir=self.dir)["ipv6"], ip6)

    def test_ipv6_exhaustion_leases_nothing(self):
        """A full IPv6 prefix refuses the session without taking an IPv4 address."""
        cfg = json.loads(json.dumps(BASE))
        cfg["pools"]["staff"]["cidr6"] = "2001:db8:8:1::/124"   # 15 addresses, minus the gateway
        cfg = vpnlib.load_pools(write_cfg(self.dir, cfg))
        got = [vpnlib.allocate(cfg, "staff", {}, run_dir=self.dir)[1] for _ in range(14)]
        self.assertNotIn("2001:db8:8:1::1", got)   # the gateway6
        with self.assertRaises(vpnlib.PoolExhausted):
            vpnlib.allocate(cfg, "staff", {}, run_dir=self.dir)
        self.assertEqual(len(vpnlib.list_leases(run_dir=self.dir)), 14)

    @unittest.skipIf(os.name == "nt", "flock needs POSIX")
    def test_concurrent_allocations_are_unique(self):
        """40 allocations from 8 parallel processes never hand out an address twice."""
        with multiprocessing.get_context("fork").Pool(8) as p:
            got = p.map(_alloc_worker, [(self.dir, self.pools_path)] * 40)
        self.assertEqual(len({ip for ip, _ in got}), 40)
        self.assertEqual(len({ip6 for _, ip6 in got}), 40)
        self.assertEqual(len(vpnlib.list_leases(run_dir=self.dir)), 40)


class TestSessions(Base):
    """auth -> client-connect hand-off."""

    def test_handoff_auth_to_connect(self):
        """untrusted_* (auth) and trusted_* (connect) map to the same key; pop is one-shot."""
        auth_env = {"untrusted_ip": "203.0.113.5", "untrusted_port": "51000"}
        conn_env = {"trusted_ip": "203.0.113.5", "trusted_port": "51000"}
        vpnlib.save_session(vpnlib.session_key(auth_env, "untrusted"), {"username": "alice"}, run_dir=self.dir)
        s = vpnlib.pop_session(vpnlib.session_key(conn_env, "trusted"), run_dir=self.dir)
        self.assertEqual(s["username"], "alice")
        self.assertIsNone(vpnlib.pop_session(vpnlib.session_key(conn_env, "trusted"), run_dir=self.dir))

    def test_ipv6_key_is_filename_safe(self):
        """IPv6 colons are replaced so the key is a valid file name."""
        key = vpnlib.session_key({"untrusted_ip6": "2001:db8::1", "untrusted_port": "1"}, "untrusted")
        self.assertNotIn(":", key)

    def test_expired_session_ignored(self):
        """A hand-off older than SESSION_MAX_AGE is treated as missing."""
        vpnlib.save_session("k", {"username": "a"}, run_dir=self.dir)
        path = os.path.join(self.dir, "sessions", "k.json")
        with open(path) as f:
            data = json.load(f)
        data["time"] = time.time() - vpnlib.SESSION_MAX_AGE - 1
        with open(path, "w") as f:
            json.dump(data, f)
        self.assertIsNone(vpnlib.pop_session("k", run_dir=self.dir))


class TestClientConfig(Base):
    """Lines written to OpenVPN's client-connect config file."""

    def test_staff(self):
        """Pool netmask and gateway, redirect-gateway (incl. IPv6) and DNS for a full-tunnel pool."""
        lines = vpnlib.build_client_config(self.cfg, "staff", "10.8.1.7", {}, ip6="2001:db8:8:1::abcd")
        self.assertEqual(lines[0], "ifconfig-push 10.8.1.7 255.255.255.0")
        self.assertEqual(lines[1], 'push "route-gateway 10.8.1.1"')
        self.assertEqual(lines[2], "ifconfig-ipv6-push 2001:db8:8:1::abcd/64 2001:db8:8:1::1")
        self.assertIn('push "redirect-gateway def1 ipv6 bypass-dhcp"', lines)
        self.assertNotIn('push "block-ipv6"', lines)
        self.assertIn('push "dhcp-option DNS 1.1.1.1"', lines)
        self.assertIn('push "dhcp-option DNS6 2606:4700:4700::1111"', lines)
        self.assertIn('push "route-ipv6 2001:db8:50::/48"', lines)

    def test_each_pool_gets_its_own_gateway(self):
        """A pool from another range gets its own netmask and gateway, not staff's."""
        lines = vpnlib.build_client_config(self.cfg, "tiny", "10.20.2.1", {})
        self.assertEqual(lines[:2], ["ifconfig-push 10.20.2.1 255.255.255.252", 'push "route-gateway 10.20.2.2"'])
        self.assertFalse(any("ifconfig-ipv6-push" in l for l in lines))

    def test_ipv4_only_full_tunnel_blocks_ipv6(self):
        """A redirect_gateway pool without IPv6 blocks the client's IPv6 instead of leaking it."""
        cfg = json.loads(json.dumps(BASE))
        cfg["pools"]["tiny"]["redirect_gateway"] = True
        cfg = vpnlib.load_pools(write_cfg(self.dir, cfg))
        lines = vpnlib.build_client_config(cfg, "tiny", "10.20.2.1", {})
        self.assertIn('push "redirect-gateway def1 ipv6 bypass-dhcp"', lines)
        self.assertIn('push "block-ipv6"', lines)

    def test_split_tunnel_routes_resolvers_and_pushes_domain(self):
        """Split tunnel: resolvers not otherwise routed get host routes; DOMAIN is pushed."""
        cfg = json.loads(json.dumps(BASE))
        cfg["domain"] = "corp.example.com"
        cfg["pools"]["tiny"]["dns"] = ["10.0.0.53", "192.168.50.53", "10.20.2.2"]
        cfg = vpnlib.load_pools(write_cfg(self.dir, cfg))
        lines = vpnlib.build_client_config(cfg, "tiny", "10.20.2.1", {})
        routes = [l for l in lines if l.startswith('push "route ')]
        # 192.168.50.53 is inside the pool route and 10.20.2.2 in the client's own subnet.
        self.assertEqual(routes, ['push "route 192.168.50.0 255.255.255.0"',
                                  'push "route 10.0.0.53 255.255.255.255"'])
        self.assertIn('push "dhcp-option DNS 10.0.0.53"', lines)
        self.assertIn('push "dhcp-option DOMAIN corp.example.com"', lines)
        self.assertFalse(any("redirect-gateway" in l for l in lines))

    def test_split_tunnel_routes_ipv6_resolvers(self):
        """The same for IPv6 resolvers, when the client has IPv6."""
        cfg = json.loads(json.dumps(BASE))
        cfg["pools"]["staff"]["redirect_gateway"] = False
        cfg = vpnlib.load_pools(write_cfg(self.dir, cfg))
        lines = vpnlib.build_client_config(cfg, "staff", "10.8.1.7", {}, ip6="2001:db8:8:1::5")
        self.assertIn('push "route 1.1.1.1 255.255.255.255"', lines)
        self.assertIn('push "route-ipv6 2606:4700:4700::1111/128"', lines)

    def test_full_tunnel_needs_no_resolver_routes(self):
        """With redirect-gateway everything goes through the tunnel already."""
        lines = vpnlib.build_client_config(self.cfg, "staff", "10.8.1.7", {}, ip6="2001:db8:8:1::5")
        self.assertNotIn('push "route 1.1.1.1 255.255.255.255"', lines)
        self.assertIn('push "dhcp-option DNS 1.1.1.1"', lines)

    def test_routes_and_timeout(self):
        """Split-tunnel routes are pushed and Session-Timeout becomes session-timeout."""
        lines = vpnlib.build_client_config(self.cfg, "tiny", "10.20.2.1", {"Session-Timeout": [3600]})
        self.assertIn('push "route 192.168.50.0 255.255.255.0"', lines)
        self.assertIn("session-timeout 3600", lines)
        self.assertFalse(any("redirect-gateway" in l for l in lines))

    def test_radius_routes_merged_with_pool_routes(self):
        """Framed-Route values are pushed after the pool's routes, without duplicates."""
        attrs = {"Framed-Route": ["10.255.255.1/32", "172.16.0.0/12 0.0.0.0 1", "192.168.50.0/24"]}
        lines = vpnlib.build_client_config(self.cfg, "tiny", "10.20.2.1", attrs)
        routes = [l for l in lines if l.startswith('push "route ')]
        self.assertEqual(routes, ['push "route 192.168.50.0 255.255.255.0"',
                                  'push "route 10.255.255.1 255.255.255.255"',
                                  'push "route 172.16.0.0 255.240.0.0"'])

    def test_radius_ipv6_routes(self):
        """Framed-IPv6-Route values are pushed as route-ipv6 after the pool's IPv6 routes."""
        attrs = {"Framed-IPv6-Route": ["2001:db8:ffff::1/128", "2001:db8:aaaa::/48 :: 1", "2001:db8:50::/48"]}
        lines = vpnlib.build_client_config(self.cfg, "staff", "10.8.1.7", attrs, ip6="2001:db8:8:1::5")
        routes6 = [l for l in lines if l.startswith('push "route-ipv6 ')]
        self.assertEqual(routes6, ['push "route-ipv6 2001:db8:50::/48"',
                                   'push "route-ipv6 2001:db8:ffff::1/128"',
                                   'push "route-ipv6 2001:db8:aaaa::/48"'])

    def test_bad_radius_routes_skipped_with_warning(self):
        """Invalid, default and pool-overlapping routes are dropped and reported, per family."""
        warnings = []
        # 10.20.0.0/16 covers the *other* pool (tiny): also refused.
        attrs = {"Framed-Route": ["garbage", "0.0.0.0/0", "10.8.1.128/25", "10.20.0.0/16",
                                  "10.255.255.1/32", "2001:db8::/32"],
                 "Framed-IPv6-Route": ["::/0", "2001:db8:8::/48", "10.0.0.0/8", "2001:db8:ffff::1"]}
        routes4, routes6 = vpnlib.client_routes(self.cfg, "staff", attrs, warn=warnings.append)
        self.assertEqual([str(r) for r in routes4], ["10.255.255.1/32"])
        self.assertEqual([str(r) for r in routes6], ["2001:db8:50::/48", "2001:db8:ffff::1/128"])
        self.assertEqual(len(warnings), 8)

    def test_ipv6_routes_skipped_for_ipv4_only_pool(self):
        """An IPv4-only pool gets no IPv6 routes, and the skip is reported."""
        warnings = []
        _, routes6 = vpnlib.client_routes(self.cfg, "tiny", {"Framed-IPv6-Route": ["2001:db8:ffff::1/128"]},
                                          warn=warnings.append)
        self.assertEqual(routes6, [])
        self.assertIn("no IPv6", warnings[0])

    def test_parse_framed_route(self):
        """RFC 2865/3162 forms: optional length (/32, /128), gateway/metric ignored, host bits masked."""
        self.assertEqual(str(vpnlib.parse_framed_route("10.255.255.1")), "10.255.255.1/32")
        self.assertEqual(str(vpnlib.parse_framed_route("10.1.2.3/24 0.0.0.0 1")), "10.1.2.0/24")
        self.assertEqual(str(vpnlib.parse_framed_route("2001:db8:ffff::1", 6)), "2001:db8:ffff::1/128")
        self.assertEqual(str(vpnlib.parse_framed_route("2001:db8::1/64 :: 1", 6)), "2001:db8::/64")
        for bad, version in (("", 4), ("2001:db8::/64", 4), ("10.0.0.0/8", 6)):
            with self.assertRaises(ValueError):
                vpnlib.parse_framed_route(bad, version)


class TestCli(Base):
    """vpnlib.py command-line interface used by entrypoint.sh and tun-up.sh."""

    def run_cli(self, cfg, cmd):
        """Run `vpnlib.py <cmd>` against cfg and return its stdout."""
        old = vpnlib.POOLS_FILE
        vpnlib.POOLS_FILE = write_cfg(self.dir, cfg)
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(vpnlib.main(["vpnlib.py", cmd]), 0)
            return out.getvalue()
        finally:
            vpnlib.POOLS_FILE = old

    def test_server_args_dual_stack(self):
        """First pool's gateway and mask, then the first IPv6 pool's gateway6/len and remote."""
        self.assertEqual(self.run_cli(BASE, "server-args").split(),
                         ["10.8.1.1", "255.255.255.0", "2001:db8:8:1::1/64", "2001:db8:8:1::"])

    def test_server_args_ipv6_from_a_later_pool(self):
        """--ifconfig-ipv6 comes from the first pool *with* IPv6, which need not be the first pool."""
        cfg = json.loads(json.dumps(BASE))
        cfg["pools"] = {"tiny": cfg["pools"]["tiny"], "staff": cfg["pools"]["staff"]}
        self.assertEqual(self.run_cli(cfg, "server-args").split(),
                         ["10.20.2.2", "255.255.255.252", "2001:db8:8:1::1/64", "2001:db8:8:1::"])

    def test_server_args_ipv4_only(self):
        """Without any cidr6 only the IPv4 fields are printed."""
        cfg = json.loads(json.dumps(BASE))
        del cfg["pools"]["staff"]["cidr6"]
        cfg["pools"]["staff"]["dns"] = ["1.1.1.1"]
        cfg["pools"]["staff"]["push_routes"] = []
        self.assertEqual(self.run_cli(cfg, "server-args").split(), ["10.8.1.1", "255.255.255.0"])

    def test_tun_addrs(self):
        """One "<family> <gateway>/<len>" line per pool gateway."""
        self.assertEqual(self.run_cli(BASE, "tun-addrs").splitlines(),
                         ["4 10.8.1.1/24", "6 2001:db8:8:1::1/64", "4 10.20.2.2/30"])


class TestNft(Base):
    """Generated nftables ruleset."""

    def test_ruleset(self):
        """Isolation and deny rules cover every pool, come before the accepts, and there is no NAT."""
        rs = nftgen.build_ruleset(self.cfg, deny=["172.30.0.0/24", "fd00:172:30::/64"])
        direct = 'iifname "tun0" oifname "tun0" drop'
        hairpin = 'iifname != "tun0" oifname "tun0" ip saddr { 10.8.1.0/24, 10.20.2.0/30 } drop'
        hairpin6 = 'iifname != "tun0" oifname "tun0" ip6 saddr { 2001:db8:8:1::/64 } drop'
        deny_out = 'iifname "tun0" ip daddr { 172.30.0.0/24 } drop'
        deny_out6 = 'iifname "tun0" ip6 daddr { fd00:172:30::/64 } drop'
        deny_in = 'oifname "tun0" ip saddr { 172.30.0.0/24 } drop'
        deny_in6 = 'oifname "tun0" ip6 saddr { fd00:172:30::/64 } drop'
        egress = 'iifname "tun0" ip saddr { 10.8.1.0/24, 10.20.2.0/30 } accept'
        egress6 = 'iifname "tun0" ip6 saddr { 2001:db8:8:1::/64 } accept'
        ingress = 'iifname != "tun0" oifname "tun0" accept'
        ordered = (direct, hairpin, hairpin6, deny_out, deny_in, deny_out6, deny_in6, egress, egress6, ingress)
        for rule in ordered:
            self.assertIn(rule, rs)
        order = [rs.index(r) for r in ordered]
        self.assertEqual(order, sorted(order))
        self.assertNotIn("masquerade", rs)
        self.assertNotIn("nat", rs)

    def test_ipv4_only_ruleset_has_no_ip6_rules(self):
        """Without any cidr6 no ip6 rules are generated (IPv6 from clients is simply dropped)."""
        cfg = json.loads(json.dumps(BASE))
        del cfg["pools"]["staff"]["cidr6"]
        cfg["pools"]["staff"]["dns"] = []
        cfg["pools"]["staff"]["push_routes"] = []
        cfg = vpnlib.load_pools(write_cfg(self.dir, cfg))
        self.assertNotIn("ip6", nftgen.build_ruleset(cfg, deny=["fd00:172:30::/64"]))

    def test_pool_overlapping_protected_network_rejected(self):
        """A pool inside the Docker network (or another --deny network) refuses to start."""
        with self.assertRaises(vpnlib.ConfigError):
            nftgen.build_ruleset(self.cfg, deny=["10.20.0.0/16"])

    def test_ruleset_without_deny(self):
        """No empty "{ }" set (an nft syntax error) when nothing is denied."""
        self.assertNotIn("{  }", nftgen.build_ruleset(self.cfg))
        self.assertNotIn("{ }", nftgen.build_ruleset(self.cfg))


if __name__ == "__main__":
    unittest.main()
