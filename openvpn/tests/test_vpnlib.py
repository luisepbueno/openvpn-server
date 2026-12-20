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
import types
import unittest
import unittest.mock

# The scripts live next to the tests in the repo, and in /etc/openvpn/scripts
# inside the image (where the tests are copied to /opt/vpn-tests).
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = next(p for p in (os.path.join(HERE, "..", "scripts"), "/etc/openvpn/scripts")
               if os.path.isdir(p))
sys.path.insert(0, SCRIPTS)

if os.name == "nt":  # fcntl is POSIX-only; a no-op stub lets the logic run on Windows
    sys.modules["fcntl"] = types.SimpleNamespace(flock=lambda *a: None, LOCK_EX=2)

import vpnlib  # noqa: E402

# nft-gen.py has a dash in its name, so it cannot be imported normally.
spec = importlib.util.spec_from_file_location("nftgen", os.path.join(SCRIPTS, "nft-gen.py"))
nftgen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nftgen)

# Valid baseline config (the snapshot format): independent pools, each with
# its own gateway. "staff" is dual-stack (a /64), full tunnel, gateways left
# to their defaults. "tiny" is IPv4-only, from an unrelated range, with an
# explicit gateway; a /30 leaves room for exactly one client, and it has a
# pool route to test route merging.
BASE = {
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


def _register_worker(args):
    """Register a session in a separate process (concurrency test).

    Module-level so multiprocessing can pickle it. Returns True when the
    address was registered, False on a conflict.
    """
    run_dir, ip = args
    try:
        vpnlib.register("staff", ip, None, {"username": ip}, run_dir=run_dir)
        return True
    except vpnlib.AddressConflict:
        return False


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
        """Assert that BASE with the given changes is rejected by load_pools / parse_pools.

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
    """Pool validation (parse_pools, load_pools) and pool selection."""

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

    def test_pool_size_limit(self):
        """Every address becomes a vpn_ippool row, so pools are at most a /16."""
        self.bad(tiny_x={"cidr": "10.20.0.0/15", "gateway": None})
        cfg = json.loads(json.dumps(BASE))
        cfg["pools"]["tiny"] = {"cidr": "10.20.0.0/16"}
        self.assertEqual(str(vpnlib.parse_pools(cfg)["pools"]["tiny"]["gateway"]), "10.20.0.1")

    def test_missing_or_empty(self):
        """No snapshot, or no pools at all, is a configuration error."""
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.load_pools(os.path.join(self.dir, "missing.json"))
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.parse_pools({"pools": {}})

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

    def test_dns_and_domain_per_pool(self):
        """Each pool has its own resolvers and domain; a pool without them gets none."""
        cfg = json.loads(json.dumps(BASE))
        cfg["pools"]["tiny"]["domain"] = "Corp.Example.com"
        pools = vpnlib.parse_pools(cfg)["pools"]
        self.assertEqual(pools["tiny"]["domain"], "corp.example.com")
        self.assertEqual((pools["tiny"]["dns"], pools["tiny"]["dns6"]), ([], []))
        self.assertIsNone(pools["staff"]["domain"])
        self.assertEqual(pools["staff"]["dns"], ["1.1.1.1"])

    def test_dns_and_domain_validation(self):
        """Bad resolvers and domains are rejected."""
        for key, value in (("dns", ["not-an-ip"]), ("dns", "10.0.0.53"), ("domain", "bad domain"),
                           ("domain", "-x.example"), ("domain", 'x"; push "route'), ("domain", 7),
                           ("domain", "a..b")):
            with self.subTest(key=key, value=value):
                self.bad(tiny_x={key: value})

    def test_resolve_pool(self):
        """A known Framed-Pool is used; anything else is None (refuse)."""
        self.assertEqual(vpnlib.resolve_pool(self.cfg, "staff"), "staff")
        self.assertIsNone(vpnlib.resolve_pool(self.cfg, "unknown"))
        self.assertIsNone(vpnlib.resolve_pool(self.cfg, None))

    def test_pool_networks_and_tun_addresses(self):
        """Helpers used by the firewall, routes and tun-up.sh list every pool."""
        self.assertEqual([str(n) for n in vpnlib.pool_networks(self.cfg, 4)], ["10.8.1.0/24", "10.20.2.0/30"])
        self.assertEqual([str(n) for n in vpnlib.pool_networks(self.cfg, 6)], ["2001:db8:8:1::/64"])
        self.assertEqual(vpnlib.tun_addresses(self.cfg),
                         [(4, "10.8.1.1/24"), (6, "2001:db8:8:1::1/64"), (4, "10.20.2.2/30")])


class TestSettings(unittest.TestCase):
    """RADIUS settings from the container env (settings_from_env)."""

    def test_defaults_and_overrides(self):
        """Unset variables get their defaults; set ones are used."""
        s = vpnlib.settings_from_env({"RADIUS_SECRET": "x"})
        self.assertEqual((s["timeout"], s["retries"], s["nas_identifier"]), (3, 2, "openvpn"))
        s = vpnlib.settings_from_env({"RADIUS_SECRET": "x", "RADIUS_TIMEOUT": "5", "RADIUS_RETRIES": "0",
                                      "NAS_IDENTIFIER": "vpn1"})
        self.assertEqual((s["timeout"], s["retries"], s["nas_identifier"]), (5, 0, "vpn1"))
        # An empty value (compose passes "" for an unset variable) means the default.
        s = vpnlib.settings_from_env({"RADIUS_SECRET": "x", "RADIUS_TIMEOUT": "", "RADIUS_RETRIES": ""})
        self.assertEqual((s["timeout"], s["retries"]), (3, 2))

    def test_invalid(self):
        """No secret, non-numbers, out-of-range values and waits beyond hand-window are refused."""
        for env in ({},
                    {"RADIUS_TIMEOUT": "abc"},
                    {"RADIUS_TIMEOUT": "0"},
                    {"RADIUS_RETRIES": "-1"},
                    {"RADIUS_AUTH_PORT": "x"},
                    {"RADIUS_TIMEOUT": "20", "RADIUS_RETRIES": "2"},     # 60 s: not below hand-window
                    {"RADIUS_TIMEOUT": "10", "RADIUS_RETRIES": "5"}):
            if env:
                env = {"RADIUS_SECRET": "x", **env}
            with self.subTest(env=env), self.assertRaises(vpnlib.ConfigError):
                vpnlib.settings_from_env(env)


class TestAddresses(Base):
    """Addresses assigned by FreeRADIUS, and the local session registry."""

    def test_assigned_addresses(self):
        """Framed-IP-Address / Framed-IPv6-Address inside the pool are accepted."""
        attrs = {"Framed-IP-Address": ["10.8.1.9"], "Framed-IPv6-Address": ["2001:db8:8:1::abcd"]}
        self.assertEqual(vpnlib.assigned_addresses(self.cfg, "staff", attrs),
                         ("10.8.1.9", "2001:db8:8:1::abcd"))
        self.assertEqual(vpnlib.assigned_addresses(self.cfg, "tiny", {"Framed-IP-Address": ["10.20.2.1"]}),
                         ("10.20.2.1", None))

    def test_bad_ipv4_refuses(self):
        """A missing IPv4 address, or one outside the pool or on its gateway, refuses the client."""
        for value in (None, "garbage", "10.8.2.5", "10.20.2.2", "10.20.2.0", "10.20.2.3"):
            attrs = {"Framed-IP-Address": [value]} if value else {}
            with self.subTest(value=value), self.assertRaises(vpnlib.ConfigError):
                vpnlib.assigned_addresses(self.cfg, "tiny", attrs)

    def test_bad_or_missing_ipv6_is_dropped_with_warning(self):
        """IPv6 is optional: a bad or missing address means IPv4 only, with a warning."""
        for attrs6 in ({}, {"Framed-IPv6-Address": ["2001:db8:9::1"]},
                       {"Framed-IPv6-Address": ["2001:db8:8:1::1"]},      # the gateway6
                       {"Framed-IPv6-Address": ["2001:db8:8:1::"]}):      # subnet-router anycast
            warnings = []
            got = vpnlib.assigned_addresses(self.cfg, "staff", {"Framed-IP-Address": ["10.8.1.9"], **attrs6},
                                            warn=warnings.append)
            with self.subTest(attrs6=attrs6):
                self.assertEqual(got, ("10.8.1.9", None))
                self.assertEqual(len(warnings), 1)
        # An IPv4-only pool ignores an IPv6 address.
        warnings = []
        got = vpnlib.assigned_addresses(self.cfg, "tiny", {"Framed-IP-Address": ["10.20.2.1"],
                                                           "Framed-IPv6-Address": ["2001:db8:8:1::5"]},
                                        warn=warnings.append)
        self.assertEqual((got, len(warnings)), (("10.20.2.1", None), 1))

    def test_register_release(self):
        """A session is registered once; a second one on either address is refused."""
        vpnlib.register("staff", "10.8.1.9", "2001:db8:8:1::5", {"username": "a"}, run_dir=self.dir)
        with self.assertRaises(vpnlib.AddressConflict):
            vpnlib.register("staff", "10.8.1.9", None, {"username": "b"}, run_dir=self.dir)
        with self.assertRaises(vpnlib.AddressConflict):
            vpnlib.register("staff", "10.8.1.10", "2001:db8:8:1::5", {"username": "b"}, run_dir=self.dir)
        self.assertEqual(list(vpnlib.list_leases(run_dir=self.dir)), ["10.8.1.9"])
        lease = vpnlib.release("10.8.1.9", run_dir=self.dir)
        self.assertEqual((lease["username"], lease["ipv6"], lease["pool"]), ("a", "2001:db8:8:1::5", "staff"))
        self.assertIsNone(vpnlib.release("10.8.1.9", run_dir=self.dir))
        vpnlib.register("staff", "10.8.1.9", None, {"username": "b"}, run_dir=self.dir)

    @unittest.skipIf(os.name == "nt", "flock needs POSIX")
    def test_concurrent_registrations(self):
        """Parallel processes: each address is registered exactly once."""
        ips = [f"10.8.1.{n}" for n in range(2, 22)] * 2
        with multiprocessing.get_context("fork").Pool(8) as p:
            got = p.map(_register_worker, [(self.dir, ip) for ip in ips])
        self.assertEqual(sum(got), 20)
        self.assertEqual(len(vpnlib.list_leases(run_dir=self.dir)), 20)


class FakeCursor:
    """Minimal DB-API cursor over in-memory tables, for sync_pools()."""

    def __init__(self, db):
        """db: {"settings": [...], "pools": [dict], "routes": [...], "ippool": [(id, pool, fam, addr)]}."""
        self.db = db
        self.result = []
        self.description = None

    def __enter__(self):
        """Context manager, like pymysql cursors."""
        return self

    def __exit__(self, *exc):
        """Nothing to close."""
        return False

    def execute(self, sql, args=None):
        """Answer the handful of statements sync_pools() sends."""
        self.db["log"].append(sql)
        if sql.startswith("SELECT pool_name, name, value FROM vpn_settings"):
            self.result = list(self.db["settings"])
        elif sql.startswith("SELECT name, cidr"):
            cols = ["name", "cidr", "gateway", "cidr6", "gateway6", "redirect_gateway"]
            self.description = [(c,) for c in cols]
            self.result = [tuple(p.get(c) for c in cols) for p in self.db["pools"]]
        elif sql.startswith("SELECT pool_name, prefix"):
            self.result = list(self.db["routes"])
        elif sql.startswith("SELECT id, pool_name, family, address FROM vpn_ippool"):
            self.result = list(self.db["ippool"])
        elif sql.startswith("DELETE FROM vpn_ippool"):
            self.db["ippool"] = [r for r in self.db["ippool"] if r[0] not in args]
        elif sql.startswith("SELECT COUNT(*)"):
            self.result = [(len(self.db["ippool"]),)]
        elif sql.startswith("UPDATE vpn_ippool"):
            self.db["freed"] = True
        else:
            raise AssertionError(f"unexpected SQL: {sql}")

    def executemany(self, sql, rows):
        """INSERT INTO vpn_ippool ... (pool_name, family, address)."""
        assert sql.startswith("INSERT INTO vpn_ippool"), sql
        next_id = max((r[0] for r in self.db["ippool"]), default=0) + 1
        for i, (pool, fam, addr) in enumerate(rows):
            self.db["ippool"].append((next_id + i, pool, fam, addr))

    def fetchall(self):
        """Rows of the last SELECT."""
        return self.result

    def fetchone(self):
        """First row of the last SELECT."""
        return self.result[0]


class FakeConn:
    """Minimal DB-API connection wrapping FakeCursor."""

    def __init__(self, db):
        """Keep the shared in-memory database."""
        self.db = db
        self.db.setdefault("log", [])
        self.committed = False

    def cursor(self):
        """A new cursor on the same data."""
        return FakeCursor(self.db)

    def commit(self):
        """Remember that the transaction was committed."""
        self.committed = True


class TestSync(Base):
    """Pools from MySQL: table rows -> snapshot, and filling vpn_ippool."""

    POOL_ROWS = [
        {"name": "admins", "cidr": "10.8.10.0/29", "gateway": "10.8.10.1", "cidr6": None, "gateway6": None,
         "redirect_gateway": 0},
        {"name": "staff", "cidr": "10.8.1.0/28", "gateway": "10.8.1.1", "cidr6": "2001:db8:8:1::/64",
         "gateway6": None, "redirect_gateway": 1},
    ]

    def test_pools_from_rows(self):
        """Settings belong to their pool, with no defaults; routes are attached to their pool."""
        settings = [("admins", "dns", "10.0.0.53"), ("admins", "domain", "Corp.Example.com"),
                    ("staff", "dns", "1.1.1.1 2606:4700:4700::1111")]
        raw = vpnlib.pools_from_rows(settings, self.POOL_ROWS,
                                     [("staff", "192.168.50.0/24"), ("staff", "2001:db8:50::/48")])
        cfg = vpnlib.parse_pools(raw)
        admins, staff = cfg["pools"]["admins"], cfg["pools"]["staff"]
        self.assertEqual(list(cfg["pools"]), ["admins", "staff"])   # table order
        self.assertEqual((admins["dns"], admins["dns6"], admins["domain"]), (["10.0.0.53"], [], "corp.example.com"))
        # staff has no domain row: none, not admins' domain.
        self.assertEqual((staff["dns"], staff["dns6"], staff["domain"]), (["1.1.1.1"], ["2606:4700:4700::1111"], None))
        self.assertTrue(staff["redirect_gateway"])
        self.assertFalse(admins["redirect_gateway"])
        self.assertEqual(str(staff["gateway6"]), "2001:db8:8:1::1")
        self.assertEqual([str(r) for r in staff["push_routes"] + staff["push_routes6"]],
                         ["192.168.50.0/24", "2001:db8:50::/48"])
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.pools_from_rows([("staff", "dnss", "1.1.1.1")], self.POOL_ROWS, [])

    def test_pool_without_settings_pushes_none(self):
        """No rows (or empty values) in vpn_settings: no resolvers and no domain."""
        cfg = vpnlib.parse_pools(vpnlib.pools_from_rows([("staff", "dns", ""), ("staff", "domain", "")],
                                                        self.POOL_ROWS, []))
        for p in cfg["pools"].values():
            self.assertEqual((p["dns"], p["dns6"], p["domain"]), ([], [], None))

    def test_ipv6_resolver_needs_ipv6_pool(self):
        """An IPv6 resolver for an IPv4-only pool is a configuration error, not silently dropped."""
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.parse_pools(vpnlib.pools_from_rows([("admins", "dns", "10.0.0.53 2001:db8::53")],
                                                      self.POOL_ROWS, []))

    def test_ipv6_addresses(self):
        """Random, unique, inside the prefix; never the anycast address, gateway6 or a taken one."""
        net6 = ipaddress.ip_network("2001:db8:8:1::/64")
        gw6 = ipaddress.ip_address("2001:db8:8:1::1")
        got = vpnlib.ipv6_addresses(net6, gw6, 200, taken={"2001:db8:8:1::2"})
        self.assertEqual(len(set(got)), 200)
        for a in map(ipaddress.IPv6Address, got):
            self.assertIn(a, net6)
            self.assertNotIn(a, (net6.network_address, gw6, ipaddress.IPv6Address("2001:db8:8:1::2")))
        # A small prefix is filled in order and can run out: a /124 has 16
        # addresses minus the anycast and the gateway.
        small = vpnlib.ipv6_addresses(ipaddress.ip_network("2001:db8::/124"),
                                      ipaddress.ip_address("2001:db8::1"), 100)
        self.assertEqual(small[:2], ["2001:db8::2", "2001:db8::3"])
        self.assertEqual(len(small), 14)

    def test_plan_ippool(self):
        """IPv4 rows are the hosts minus the gateway; IPv6 matches the IPv4 count; stale rows go."""
        cfg = vpnlib.parse_pools(vpnlib.pools_from_rows([], self.POOL_ROWS, []))
        rows = [(1, "staff", 4, "10.8.1.2"),           # kept
                (2, "staff", 4, "10.8.1.1"),           # the gateway: removed
                (3, "gone", 4, "10.9.0.2"),            # removed pool
                (4, "admins", 6, "2001:db8:8:a::5"),   # admins has no IPv6
                (5, "staff", 6, "2001:db8:8:1::77"),   # kept
                (6, "staff", 6, "2001:db8:9::1")]      # outside the prefix
        delete, inserts = vpnlib.plan_ippool(cfg, rows)
        self.assertEqual(sorted(delete), [2, 3, 4, 6])
        v4 = {(p, a) for p, f, a in inserts if f == 4}
        self.assertEqual(len([1 for p, _ in v4 if p == "staff"]), 13 - 1)    # /28: 14 hosts - gw - kept
        self.assertEqual(len([1 for p, _ in v4 if p == "admins"]), 5)        # /29: 6 hosts - gw
        self.assertNotIn(("staff", "10.8.1.1"), v4)
        v6 = [a for p, f, a in inserts if f == 6]
        self.assertEqual(len(v6), 13 - 1)    # as many as staff's IPv4 rows, minus the kept one
        self.assertNotIn("2001:db8:8:1::77", v6)

    def test_plan_ippool_is_stable(self):
        """Running the plan on its own result changes nothing."""
        cfg = vpnlib.parse_pools(vpnlib.pools_from_rows([], self.POOL_ROWS, []))
        _, inserts = vpnlib.plan_ippool(cfg, [])
        rows = [(i, p, f, a) for i, (p, f, a) in enumerate(inserts, 1)]
        self.assertEqual(vpnlib.plan_ippool(cfg, rows), ([], []))

    def test_sync_pools(self):
        """Reads the tables, writes a loadable snapshot, fills vpn_ippool, frees every lease."""
        db = {"settings": [("admins", "dns", "10.0.0.53")], "pools": self.POOL_ROWS,
              "routes": [("admins", "192.168.50.0/24")], "ippool": [(1, "old", 4, "10.99.0.2")]}
        conn = FakeConn(db)
        path = os.path.join(self.dir, "snap", "pools.json")
        cfg, stats = vpnlib.sync_pools(conn, path)
        self.assertTrue(conn.committed)
        self.assertTrue(db["freed"])
        self.assertEqual(stats, {"deleted": 1, "inserted": 13 * 2 + 5, "rows": 13 * 2 + 5})
        self.assertEqual(vpnlib.load_pools(path)["pools"].keys(), cfg["pools"].keys())
        self.assertEqual(vpnlib.load_pools(path)["pools"]["admins"]["dns"], ["10.0.0.53"])
        if os.name != "nt":
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)

    def test_sync_pools_invalid_changes_nothing(self):
        """Overlapping pools: ConfigError, no snapshot, no commit."""
        rows = self.POOL_ROWS + [{"name": "x", "cidr": "10.8.1.0/24", "gateway": "10.8.1.1"}]
        conn = FakeConn({"settings": [], "pools": rows, "routes": [], "ippool": []})
        path = os.path.join(self.dir, "pools-new.json")
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.sync_pools(conn, path)
        self.assertFalse(conn.committed)
        self.assertFalse(os.path.exists(path))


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

    def test_port_id(self):
        """NAS-Port-Id is the client's real ip:port, the same in auth and connect."""
        self.assertEqual(vpnlib.port_id({"untrusted_ip": "203.0.113.5", "untrusted_port": "51000"}, "untrusted"),
                         "203.0.113.5:51000")
        self.assertEqual(vpnlib.port_id({"trusted_ip": "203.0.113.5", "trusted_port": "51000"}, "trusted"),
                         "203.0.113.5:51000")
        self.assertEqual(vpnlib.port_id({"trusted_ip6": "2001:db8::1", "trusted_port": "1"}, "trusted"),
                         "[2001:db8::1]:1")
        self.assertEqual(vpnlib.port_id({}, "trusted"), "")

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


class FakePacket(dict):
    """Stand-in for a pyrad packet: a dict of attribute -> value."""

    def PwCrypt(self, password):
        """pyrad obfuscates the password; the fake keeps it readable."""
        return password

    def AddAttribute(self, key, value):
        """Repeatable attributes (Class) collect into a list."""
        self.setdefault(key, []).append(value)


def fake_pyrad(sent):
    """Install fake pyrad modules that record every packet sent into `sent`."""
    class Client:
        """Fake pyrad.client.Client."""

        def __init__(self, **kw):
            """Accept and ignore the connection settings."""

        def CreateAuthPacket(self, code, User_Name):
            """A new Access-Request."""
            return FakePacket({"User-Name": User_Name})

        def CreateAcctPacket(self, User_Name):
            """A new Accounting-Request."""
            return FakePacket({"User-Name": User_Name})

        def SendPacket(self, pkt):
            """Record the packet; answer with an empty Access-Accept."""
            sent.append(pkt)
            return types.SimpleNamespace(code=2, keys=lambda: [])

    packet = types.SimpleNamespace(AccessRequest=1, AccessAccept=2)
    modules = {"pyrad": types.SimpleNamespace(packet=packet),
               "pyrad.client": types.SimpleNamespace(Client=Client),
               "pyrad.dictionary": types.SimpleNamespace(Dictionary=lambda path: None),
               "pyrad.packet": packet}
    return unittest.mock.patch.dict(sys.modules, modules)


class TestRadius(Base):
    """Attributes the hooks send (pyrad replaced by a fake)."""

    SETTINGS = {"server": "x", "auth_port": 1812, "acct_port": 1813, "secret": "s", "timeout": 1,
                "retries": 0, "nas_identifier": "openvpn", "message_authenticator": False}

    def test_nas_port_id_in_auth_and_accounting(self):
        """The same NAS-Port-Id goes into the Access-Request and the accounting packets."""
        sent = []
        with fake_pyrad(sent):
            ok, _ = vpnlib.authenticate(self.SETTINGS, "alice", "pw", "203.0.113.5",
                                        nas_port_id="203.0.113.5:51000")
            vpnlib.accounting(self.SETTINGS, "Stop", "alice", "sid", framed_ip="10.8.1.2",
                              nas_port_id="203.0.113.5:51000",
                              stats={"bytes_received": 1, "bytes_sent": 2, "duration": 3})
        self.assertTrue(ok)
        self.assertEqual([p["NAS-Port-Id"] for p in sent], ["203.0.113.5:51000"] * 2)
        self.assertEqual(sent[0]["NAS-Identifier"], "openvpn")
        self.assertEqual(sent[1]["Acct-Status-Type"], "Stop")

    def test_no_nas_port_id_without_one(self):
        """radtest.py sends none, so FreeRADIUS leases nothing for it."""
        sent = []
        with fake_pyrad(sent):
            vpnlib.authenticate(self.SETTINGS, "alice", "pw", "radtest")
        self.assertNotIn("NAS-Port-Id", sent[0])

    def test_dictionary_has_the_attributes(self):
        """Every attribute the hooks send or read is in the pyrad dictionary."""
        # openvpn/radius in the repo, /etc/openvpn/radius in the image: both
        # next to the scripts directory.
        with open(os.path.join(SCRIPTS, "..", "radius", "dictionary")) as f:
            names = {line.split()[1] for line in f if line.startswith("ATTRIBUTE")}
        for attr in ("NAS-Port-Id", "Framed-IP-Address", "Framed-IPv6-Address", "Framed-Pool"):
            self.assertIn(attr, names)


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
        cfg["pools"]["tiny"]["domain"] = "corp.example.com"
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


spec = importlib.util.spec_from_file_location("auth_hook", os.path.join(SCRIPTS, "auth.py"))
auth_hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auth_hook)


class TestDeferredAuth(Base):
    """auth.py: deferred decisions through auth_control_file."""

    def setUp(self):
        """Credentials file, control file and an isolated run dir; record the order of writes."""
        super().setUp()
        self.creds = os.path.join(self.dir, "creds")
        with open(self.creds, "w") as f:
            f.write("alice\nsecret\n")
        self.control = os.path.join(self.dir, "control")
        open(self.control, "w").close()   # OpenVPN creates it empty
        self.env = {"untrusted_ip": "198.51.100.7", "untrusted_port": "40000", "auth_control_file": self.control}
        self.events = []
        self.background = []
        save, write = vpnlib.save_session, vpnlib.write_control
        patches = [
            unittest.mock.patch.object(vpnlib, "RUN_DIR", self.dir),
            unittest.mock.patch.object(vpnlib, "load_settings", lambda *a: {}),
            unittest.mock.patch.object(vpnlib, "in_background", lambda name, fn: self.background.append(fn)),
            unittest.mock.patch.object(vpnlib, "save_session",
                                       lambda *a, **k: (self.events.append("session"), save(*a, **k))),
            unittest.mock.patch.object(vpnlib, "write_control",
                                       lambda *a: (self.events.append("control"), write(*a))),
            unittest.mock.patch.object(vpnlib, "log", lambda *a: None),
            unittest.mock.patch.object(vpnlib, "authenticate", self.fake_authenticate),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    radius = (True, {"Framed-Pool": ["staff"]})

    def fake_authenticate(self, *a, **k):
        """Fake RADIUS: answer with self.radius (or raise it)."""
        if isinstance(self.radius, Exception):
            raise self.radius
        return self.radius

    def run_auth(self, env=None, radius=None):
        """Run auth.py's main() with the given RADIUS answer (or exception); return the exit code."""
        if radius is not None:
            self.radius = radius
        with unittest.mock.patch.object(sys, "argv", ["auth.py", self.creds]):
            return auth_hook.main(dict(env or self.env))

    def control_value(self):
        """What the background worker wrote into the control file."""
        with open(self.control) as f:
            return f.read()

    def test_deferred_accept(self):
        """Exit 2 at once; the worker saves the hand-off, then writes "1"."""
        self.assertEqual(self.run_auth(), 2)
        self.assertEqual(self.control_value(), "")      # nothing decided before the worker runs
        self.assertEqual(len(self.background), 1)
        self.background[0]()
        self.assertEqual(self.control_value(), "1")
        self.assertEqual(self.events, ["session", "control"])   # hand-off first
        key = vpnlib.session_key({"untrusted_ip": "198.51.100.7", "untrusted_port": "40000"}, "untrusted")
        self.assertEqual(vpnlib.pop_session(key)["username"], "alice")

    def test_deferred_reject_and_radius_error(self):
        """Access-Reject and RADIUS errors write "0", without a hand-off."""
        for radius in ((False, {}), TimeoutError("no answer")):
            with self.subTest(radius=radius):
                self.background.clear()
                self.events.clear()
                self.assertEqual(self.run_auth(radius=radius), 2)
                self.background[0]()
                self.assertEqual(self.control_value(), "0")
                self.assertEqual(self.events, ["control"])

    def test_deferred_failure_still_decides(self):
        """If the worker itself fails (e.g. the hand-off can't be written), it writes "0"."""
        self.assertEqual(self.run_auth(), 2)
        with unittest.mock.patch.object(vpnlib, "save_session", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.background[0]()
        self.assertEqual(self.control_value(), "0")

    def test_malformed_credentials_rejected_at_once(self):
        """Malformed input is rejected inline (exit 1), without a worker."""
        with open(self.creds, "w") as f:
            f.write("al\x01ice\nsecret\n")
        self.assertEqual(self.run_auth(), 1)
        self.assertEqual(self.background, [])

    def test_without_control_file_runs_inline(self):
        """Without auth_control_file the check runs inline: 0 = accept, 1 = reject."""
        env = {k: v for k, v in self.env.items() if k != "auth_control_file"}
        self.assertEqual(self.run_auth(env), 0)
        self.assertEqual(self.run_auth(env, radius=(False, {})), 1)
        self.assertEqual(self.background, [])

    @unittest.skipUnless(hasattr(os, "fork"), "needs fork()")
    def test_in_background_detaches(self):
        """in_background() returns while the worker still runs; the worker finishes on its own."""
        unittest.mock.patch.stopall()   # the real in_background and write_control
        out = os.path.join(self.dir, "worker")

        def slow():
            """Write the file after a delay."""
            time.sleep(1)
            vpnlib.write_control(out, True)
        t0 = time.monotonic()
        vpnlib.in_background("test", slow)
        self.assertLess(time.monotonic() - t0, 0.8)
        self.assertFalse(os.path.exists(out))
        deadline = time.monotonic() + 5
        while not os.path.exists(out) and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.05)
        with open(out) as f:
            self.assertEqual(f.read(), "1")


# vpn-pool.py has a dash in its name too.
spec = importlib.util.spec_from_file_location("vpnpool", os.path.join(SCRIPTS, "vpn-pool.py"))
vpnpool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vpnpool)


class PoolAdminCursor(FakeCursor):
    """FakeCursor plus the statements vpn-pool.py sends (groups, leases, writes)."""

    def execute(self, sql, args=None):
        """Record writes in db["writes"]; answer the admin tool's SELECTs."""
        if sql.startswith(("INSERT", "DELETE FROM vpn_pools")):
            self.db.setdefault("writes", []).append((sql.split(" (")[0], args))
        elif sql.startswith("SELECT DISTINCT groupname"):
            self.result = [(g,) for g, pool in self.db.get("groups", []) if pool == args[0]]
        elif sql.startswith("SELECT pool_name, COUNT(*) FROM vpn_leases"):
            self.result = []
        else:
            super().execute(sql, args)


class PoolAdminConn(FakeConn):
    """FakeConn handing out PoolAdminCursors."""

    def cursor(self):
        """A new admin cursor on the same data."""
        return PoolAdminCursor(self.db)

    def close(self):
        """Nothing to close."""


class TestPoolAdmin(Base):
    """vpn-pool.py: building, validating and writing new pools."""

    EXISTING = {"pools": {
        "staff": {"cidr": "10.8.1.0/24", "gateway": "10.8.1.1", "cidr6": "2001:db8:8:1::/64",
                  "gateway6": "2001:db8:8:1::1", "push_routes": [], "dns": [], "domain": None},
    }}

    def test_new_pool_fills_default_gateways(self):
        """Gateways default to the first address, and are stored explicitly."""
        p = vpnpool.new_pool_raw("10.30.0.0/24", cidr6="2001:db8:30::/64", dns=["10.30.0.53 2001:db8:30::53"])
        self.assertEqual(p["gateway"], "10.30.0.1")
        self.assertEqual(p["gateway6"], "2001:db8:30::1")
        self.assertEqual(p["dns"], ["10.30.0.53", "2001:db8:30::53"])
        self.assertNotIn("redirect_gateway", p)
        self.assertTrue(vpnpool.new_pool_raw("10.30.0.0/24", full_tunnel=True)["redirect_gateway"])

    def test_new_pool_bad_cidr(self):
        """A malformed subnet is a ConfigError, not a traceback."""
        with self.assertRaises(vpnlib.ConfigError):
            vpnpool.new_pool_raw("10.30.0.300/24")

    def test_validate_accepts_independent_pool(self):
        """A pool from an unrelated range validates against the existing ones."""
        cfg = vpnpool.validate_new(self.EXISTING, "support", vpnpool.new_pool_raw("172.20.5.0/24"))
        self.assertIn("support", cfg["pools"])

    def test_validate_rejects(self):
        """Duplicate names, overlaps, protected networks, IPv6 resolvers on IPv4-only pools, bad sizes."""
        cases = [
            ("staff", vpnpool.new_pool_raw("10.30.0.0/24")),                       # duplicate name
            ("support", vpnpool.new_pool_raw("10.8.1.128/25")),                    # overlaps staff
            ("support", vpnpool.new_pool_raw("10.30.0.0/24", cidr6="2001:db8:8:1::/64")),  # IPv6 overlap
            ("support", vpnpool.new_pool_raw("10.30.0.0/24", dns="2001:db8::53")),  # IPv6 dns, IPv4-only
            ("support", vpnpool.new_pool_raw("10.0.0.0/8")),                       # larger than /16
            ("support", vpnpool.new_pool_raw("10.30.0.0/24", gateway="10.31.0.1")),  # gateway outside
        ]
        for name, pool in cases:
            with self.subTest(name=name, pool=pool), self.assertRaises(vpnlib.ConfigError):
                vpnpool.validate_new(self.EXISTING, name, pool)
        with self.assertRaises(vpnlib.ConfigError):
            vpnpool.validate_new(self.EXISTING, "support", vpnpool.new_pool_raw("172.30.0.0/28"),
                                 protected=["172.30.0.0/24"])

    def test_check_protected(self):
        """check_protected() rejects a pool overlapping a protected network, of either family."""
        vpnlib.check_protected(self.cfg, ["172.30.0.0/24", "fd00:172:30::/64"])
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.check_protected(self.cfg, ["10.8.0.0/16"])
        with self.assertRaises(vpnlib.ConfigError):
            vpnlib.check_protected(self.cfg, ["2001:db8:8::/48"])

    def test_insert_pool(self):
        """A pool becomes one vpn_pools row, its routes and its settings."""
        db = {"log": []}
        pool = vpnpool.new_pool_raw("10.30.0.0/24", full_tunnel=True, dns="10.30.0.53",
                                    domain="support.example.com", routes=["192.168.60.0/24"])
        vpnpool.insert_pool(PoolAdminCursor(db), "support", pool)
        self.assertEqual(db["writes"], [
            ("INSERT INTO vpn_pools", ("support", "10.30.0.0/24", "10.30.0.1", None, None, 1)),
            ("INSERT INTO vpn_pool_routes", ("support", "192.168.60.0/24")),
            ("INSERT INTO vpn_settings", ("support", "10.30.0.53")),
            ("INSERT INTO vpn_settings", ("support", "support.example.com")),
        ])

    def test_inserted_pool_reads_back_unchanged(self):
        """What insert_pool writes, read_pools_raw reads back as "active" (no false "changed")."""
        pool = vpnpool.new_pool_raw("10.30.0.0/24", cidr6="2001:db8:30::/64", dns="10.30.0.53",
                                    routes=["192.168.60.0/24"])
        row = {"name": "support", "cidr": pool["cidr"], "gateway": pool["gateway"], "cidr6": pool["cidr6"],
               "gateway6": pool["gateway6"], "redirect_gateway": 0}
        raw = vpnlib.pools_from_rows([("support", "dns", "10.30.0.53")], [row],
                                     [("support", "192.168.60.0/24")])
        self.assertEqual(raw["pools"]["support"], pool)
        self.assertEqual(vpnpool.pool_status("support", raw["pools"]["support"], {"support": pool}), "active")

    def test_pool_status(self):
        """New and changed pools are flagged until openvpn restarts."""
        p = self.EXISTING["pools"]["staff"]
        self.assertEqual(vpnpool.pool_status("staff", p, {}), "new: restart openvpn")
        self.assertEqual(vpnpool.pool_status("staff", p, {"staff": p}), "active")
        self.assertEqual(vpnpool.pool_status("staff", p, {"staff": {**p, "domain": "x.example"}}),
                         "changed: restart openvpn")

    def test_interactive_add_rechecks_each_answer(self):
        """Interactive add asks again at once for a bad answer, with the reason."""
        answers = iter([
            "staff", "support",                       # duplicate name, then a new one
            "10.8.1.0/25", "172.30.0.0/28", "10.30.0.0/24",  # overlap, protected, ok
            "10.30.0.0/24", "10.31.0.1", "",          # malformed gateway, outside, default
            "2001:db8:8:1::/64", "2001:db8:30::/64",  # IPv6 overlap, ok
            "",                                       # default gateway6
            "n",                                      # split tunnel
            "10.30.0.53 2001:db8:30::53",
            "bad domain!", "support.example.com",
            "0.0.0.0/0 x", "192.168.60.0/24",         # bad route, ok
            "y",                                      # confirm
        ])
        out = io.StringIO()
        with unittest.mock.patch("builtins.input", lambda prompt="": next(answers)), \
                contextlib.redirect_stdout(out):
            name, pool = vpnpool.interactive_add(self.EXISTING, ["172.30.0.0/24"])
        self.assertEqual(name, "support")
        self.assertEqual(pool, vpnpool.new_pool_raw(
            "10.30.0.0/24", "10.30.0.1", "2001:db8:30::/64", "2001:db8:30::1", False,
            "10.30.0.53 2001:db8:30::53", "support.example.com", ["192.168.60.0/24"]))
        self.assertEqual(next(answers, None), None)
        self.assertEqual(out.getvalue().count("\n  "), 8 + 6)  # 8 rejections + 6 summary detail lines

    def run_main(self, argv, db):
        """Run vpn-pool.py's main() against a fake database; return (code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch.object(vpnlib, "sql_connect", lambda *a, **k: PoolAdminConn(db)), \
                unittest.mock.patch.object(vpnlib, "PROTECTED_FILE", os.path.join(self.dir, "protected")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = vpnpool.main(argv)
        return code, out.getvalue(), err.getvalue()

    def admin_db(self):
        """A fake database with two pools; group "staff" uses pool "staff"."""
        return {"log": [], "settings": [], "routes": [], "ippool": [], "groups": [("staff", "staff")],
                "pools": [{"name": "staff", "cidr": "10.8.1.0/24", "gateway": "10.8.1.1"},
                          {"name": "spare", "cidr": "10.9.0.0/24", "gateway": "10.9.0.1"}]}

    def test_main_add(self):
        """add <name> --cidr writes the pool; an overlapping one writes nothing."""
        db = self.admin_db()
        code, out, _ = self.run_main(["add", "support", "--cidr", "10.30.0.0/24", "--dns", "10.30.0.53"], db)
        self.assertEqual(code, 0)
        self.assertIn("added pool support", out)
        self.assertEqual([w[0] for w in db["writes"]], ["INSERT INTO vpn_pools", "INSERT INTO vpn_settings"])
        db = self.admin_db()
        code, _, err = self.run_main(["add", "support", "--cidr", "10.9.0.0/25"], db)
        self.assertEqual(code, 1)
        self.assertIn("nothing changed", err)
        self.assertNotIn("writes", db)

    def test_main_add_respects_protected_networks(self):
        """add refuses a pool overlapping a network the running container protects."""
        with open(os.path.join(self.dir, "protected"), "w") as f:
            f.write("172.30.0.0/24\n")
        db = self.admin_db()
        code, _, _ = self.run_main(["add", "support", "--cidr", "172.30.0.0/28"], db)
        self.assertEqual(code, 1)
        self.assertNotIn("writes", db)

    def test_main_remove(self):
        """remove refuses a pool a group uses, and deletes an unused one."""
        db = self.admin_db()
        code, _, err = self.run_main(["remove", "staff"], db)
        self.assertEqual(code, 1)
        self.assertIn("used by group(s) staff", err)
        self.assertNotIn("writes", db)
        code, _, _ = self.run_main(["remove", "spare"], db)
        self.assertEqual(code, 0)
        self.assertEqual(db["writes"], [("DELETE FROM vpn_pools WHERE name = %s", ("spare",))])


if __name__ == "__main__":
    unittest.main()
