"""Unit tests for vpnlib / nft-gen (no RADIUS or OpenVPN needed).

In the container:  docker compose exec openvpn python3 -m unittest discover -s /opt/vpn-tests -v
Locally:           python -m unittest discover -s openvpn/tests -v
"""
import importlib.util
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

# Valid baseline config. "tiny" is a /30 (2 usable hosts) to test exhaustion
# and has a pool route to test route merging.
BASE = {
    "supernet": "10.8.0.0/16",
    "gateway": "10.8.0.1",
    "default_pool": None,
    "pools": {
        "staff": {"cidr": "10.8.1.0/24", "redirect_gateway": True, "dns": ["1.1.1.1"]},
        "tiny": {"cidr": "10.8.2.0/30", "push_routes": ["192.168.50.0/24"]},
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
    return vpnlib.allocate(cfg, "staff", {"username": "u"}, run_dir=run_dir)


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

        Keyword "pool_<anything>" updates the "staff" pool with the given dict;
        any other keyword replaces that top-level key.
        """
        cfg = json.loads(json.dumps(BASE))  # deep copy
        for k, v in changes.items():
            if k.startswith("pool_"):
                cfg["pools"]["staff"].update(v)
            else:
                cfg[k] = v
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.load_pools(write_cfg(self.dir, cfg))


class TestConfig(Base):
    """pools.json validation and pool selection."""

    def test_valid(self):
        """The baseline config loads with the expected gateway and pools."""
        self.assertEqual(str(self.cfg["gateway"]), "10.8.0.1")
        self.assertEqual(set(self.cfg["pools"]), {"staff", "tiny"})

    def test_pool_outside_supernet(self):
        """A pool outside the supernet is rejected."""
        self.bad(pool_x={"cidr": "10.9.1.0/24"})

    def test_pool_contains_gateway(self):
        """A pool containing the gateway address is rejected."""
        self.bad(pool_x={"cidr": "10.8.0.0/24"})

    def test_overlapping_pools(self):
        """Pools that overlap each other are rejected."""
        self.bad(pool_x={"cidr": "10.8.2.0/23"})

    def test_unknown_default(self):
        """default_pool must name a defined pool."""
        self.bad(default_pool="nope")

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


class TestLeases(Base):
    """IP allocation and release."""

    def test_allocate_release_reuse(self):
        """Lowest free address first, exhaustion raises, released IPs are reused."""
        a = vpnlib.allocate(self.cfg, "tiny", {"username": "a"}, run_dir=self.dir)
        b = vpnlib.allocate(self.cfg, "tiny", {"username": "b"}, run_dir=self.dir)
        self.assertEqual((a, b), ("10.8.2.1", "10.8.2.2"))
        with self.assertRaises(vpnlib.PoolExhausted):
            vpnlib.allocate(self.cfg, "tiny", {"username": "c"}, run_dir=self.dir)
        self.assertEqual(vpnlib.release(a, run_dir=self.dir)["username"], "a")
        self.assertIsNone(vpnlib.release(a, run_dir=self.dir))
        self.assertEqual(vpnlib.allocate(self.cfg, "tiny", {"username": "c"}, run_dir=self.dir), a)

    def test_pools_are_independent(self):
        """Each pool allocates from its own subnet."""
        self.assertEqual(vpnlib.allocate(self.cfg, "staff", {}, run_dir=self.dir), "10.8.1.1")
        self.assertEqual(vpnlib.allocate(self.cfg, "tiny", {}, run_dir=self.dir), "10.8.2.1")

    @unittest.skipIf(os.name == "nt", "flock needs POSIX")
    def test_concurrent_allocations_are_unique(self):
        """40 allocations from 8 parallel processes never hand out an IP twice."""
        with multiprocessing.get_context("fork").Pool(8) as p:
            ips = p.map(_alloc_worker, [(self.dir, self.pools_path)] * 40)
        self.assertEqual(len(set(ips)), 40)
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
        """Supernet netmask, redirect-gateway and DNS for a full-tunnel pool."""
        lines = vpnlib.build_client_config(self.cfg, "staff", "10.8.1.7", {})
        self.assertEqual(lines[0], "ifconfig-push 10.8.1.7 255.255.0.0")
        self.assertIn('push "redirect-gateway def1 bypass-dhcp"', lines)
        self.assertIn('push "dhcp-option DNS 1.1.1.1"', lines)

    def test_routes_and_timeout(self):
        """Split-tunnel routes are pushed and Session-Timeout becomes session-timeout."""
        lines = vpnlib.build_client_config(self.cfg, "tiny", "10.8.2.1", {"Session-Timeout": [3600]})
        self.assertIn('push "route 192.168.50.0 255.255.255.0"', lines)
        self.assertIn("session-timeout 3600", lines)
        self.assertFalse(any("redirect-gateway" in l for l in lines))

    def test_radius_routes_merged_with_pool_routes(self):
        """Framed-Route values are pushed after the pool's routes, without duplicates."""
        attrs = {"Framed-Route": ["10.255.255.1/32", "172.16.0.0/12 0.0.0.0 1", "192.168.50.0/24"]}
        lines = vpnlib.build_client_config(self.cfg, "tiny", "10.8.2.1", attrs)
        routes = [l for l in lines if l.startswith('push "route ')]
        self.assertEqual(routes, ['push "route 192.168.50.0 255.255.255.0"',
                                  'push "route 10.255.255.1 255.255.255.255"',
                                  'push "route 172.16.0.0 255.240.0.0"'])

    def test_bad_radius_routes_skipped_with_warning(self):
        """Invalid, default and VPN-overlapping routes are dropped and reported."""
        warnings = []
        attrs = {"Framed-Route": ["garbage", "0.0.0.0/0", "10.8.5.0/24", "10.255.255.1/32"]}
        routes = vpnlib.client_routes(self.cfg, "staff", attrs, warn=warnings.append)
        self.assertEqual([str(r) for r in routes], ["10.255.255.1/32"])
        self.assertEqual(len(warnings), 3)

    def test_parse_framed_route(self):
        """RFC 2865 forms: optional length (default /32), gateway/metric ignored, host bits masked."""
        self.assertEqual(str(vpnlib.parse_framed_route("10.255.255.1")), "10.255.255.1/32")
        self.assertEqual(str(vpnlib.parse_framed_route("10.1.2.3/24 0.0.0.0 1")), "10.1.2.0/24")
        with self.assertRaises(ValueError):
            vpnlib.parse_framed_route("")


class TestNft(Base):
    """Generated nftables ruleset."""

    def test_ruleset(self):
        """Isolation and deny rules exist, come before the accepts, and there is no NAT."""
        rs = nftgen.build_ruleset(self.cfg, deny=["172.30.0.0/24"])
        direct = 'iifname "tun0" oifname "tun0" drop'
        hairpin = 'iifname != "tun0" oifname "tun0" ip saddr 10.8.0.0/16 drop'
        deny_out = 'iifname "tun0" ip daddr { 172.30.0.0/24 } drop'
        deny_in = 'oifname "tun0" ip saddr { 172.30.0.0/24 } drop'
        egress = 'iifname "tun0" ip saddr 10.8.0.0/16 accept'
        ingress = 'iifname != "tun0" oifname "tun0" accept'
        for rule in (direct, hairpin, deny_out, deny_in, egress, ingress):
            self.assertIn(rule, rs)
        order = [rs.index(r) for r in (direct, hairpin, deny_out, deny_in, egress, ingress)]
        self.assertEqual(order, sorted(order))
        self.assertNotIn("masquerade", rs)
        self.assertNotIn("nat", rs)

    def test_ruleset_without_deny(self):
        """No empty "{ }" set (an nft syntax error) when nothing is denied."""
        self.assertNotIn("{  }", nftgen.build_ruleset(self.cfg))
        self.assertNotIn("{ }", nftgen.build_ruleset(self.cfg))


if __name__ == "__main__":
    unittest.main()
