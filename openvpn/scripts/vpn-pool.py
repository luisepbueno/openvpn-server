#!/usr/bin/python3
"""Manage the VPN's address pools (tables vpn_pools, vpn_pool_routes, vpn_settings).

Runs inside the openvpn container; on the host use host/vpn-pool.sh, which
passes the database admin account in and can apply changes.

    vpn-pool.py list
    vpn-pool.py show <name>
    vpn-pool.py add                      ask for every value
    vpn-pool.py add <name> --cidr 10.30.0.0/24 [--gateway 10.30.0.1]
                [--cidr6 2001:db8:30::/64] [--gateway6 2001:db8:30::1]
                [--full-tunnel] [--dns "10.30.0.53 2001:db8:30::53"]
                [--domain support.example.com] [--route 192.168.60.0/24 ...]
    vpn-pool.py remove <name>

A new pool is validated together with the existing ones, with the same code
OpenVPN uses at startup (sizes, gateways, overlaps, IPv6 limits, the
protected Docker network), before anything is written. Changes take effect
when openvpn restarts; "list" shows which pools are waiting for that.

Database account: SQL_ADMIN_USER (default root) and SQL_ADMIN_PASSWORD from
the environment; SQL_HOST, SQL_PORT and SQL_DATABASE as for OpenVPN itself.
Exit code: 0 ok, 1 error, 2 usage error.
"""
import argparse
import ipaddress
import json
import os
import sys

# Installed as a symlink in /usr/local/bin, so dirname() of this file is not
# the scripts directory: add the real location explicitly.
sys.path.insert(0, "/etc/openvpn/scripts")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402


class Abort(Exception):
    """The user cancelled an interactive command."""


def new_pool_raw(cidr, gateway=None, cidr6=None, gateway6=None, full_tunnel=False,
                 dns=(), domain=None, routes=()):
    """Raw definition of one pool, in pools_from_rows()' format.

    The gateways default to the first address of each subnet (as at
    startup), but are filled in here so the stored row says what is used.
    dns may be one space-separated string or a list of them. None means
    "not given" for every optional argument (interactive_add relies on it).
    """
    try:
        net = ipaddress.ip_network(cidr)
        gw = gateway or str(next(net.hosts()))
    except (ValueError, StopIteration) as e:
        raise vpnlib.ConfigError(f"invalid cidr {cidr!r}: {e}")
    dns = dns or ()
    p = {"cidr": cidr, "gateway": gw, "push_routes": list(routes or ()),
         "dns": " ".join(dns if isinstance(dns, (list, tuple)) else [dns]).split(),
         "domain": domain or None}
    if cidr6:
        try:
            net6 = ipaddress.ip_network(cidr6)
        except ValueError as e:
            raise vpnlib.ConfigError(f"invalid cidr6 {cidr6!r}: {e}")
        p["cidr6"] = cidr6
        p["gateway6"] = gateway6 or str(net6.network_address + 1)
    elif gateway6:
        p["gateway6"] = gateway6   # rejected by parse_pools with a clear message
    if full_tunnel:
        p["redirect_gateway"] = True
    return p


def validate_new(existing_raw, name, pool, protected=()):
    """Check a new pool against the existing ones; return the parsed config.

    Uses parse_pools() on all pools together (the same checks as OpenVPN's
    startup), and check_protected() with the networks the running container
    protects. Raises ConfigError, so nothing is written for a bad pool.
    """
    if name in existing_raw["pools"]:
        raise vpnlib.ConfigError(f"pool {name!r} already exists")
    raw = {"pools": {**existing_raw["pools"], name: pool}}
    cfg = vpnlib.parse_pools(raw)
    vpnlib.check_protected(cfg, protected)
    return cfg


def insert_pool(cur, name, pool):
    """Write a validated pool (raw format) into the three pool tables."""
    cur.execute("INSERT INTO vpn_pools (name, cidr, gateway, cidr6, gateway6, redirect_gateway) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (name, pool["cidr"], pool["gateway"], pool.get("cidr6"), pool.get("gateway6"),
                 1 if pool.get("redirect_gateway") else 0))
    for prefix in pool["push_routes"]:
        cur.execute("INSERT INTO vpn_pool_routes (pool_name, prefix) VALUES (%s, %s)", (name, prefix))
    if pool["dns"]:
        cur.execute("INSERT INTO vpn_settings (pool_name, name, value) VALUES (%s, 'dns', %s)",
                    (name, " ".join(pool["dns"])))
    if pool["domain"]:
        cur.execute("INSERT INTO vpn_settings (pool_name, name, value) VALUES (%s, 'domain', %s)",
                    (name, pool["domain"]))


def groups_using(cur, name):
    """Groups whose Framed-Pool names this pool (radgroupreply)."""
    cur.execute("SELECT DISTINCT groupname FROM radgroupreply "
                "WHERE attribute = 'Framed-Pool' AND value = %s ORDER BY groupname", (name,))
    return [r[0] for r in cur.fetchall()]


def lease_counts(cur):
    """Live leases per pool (vpn_leases view)."""
    cur.execute("SELECT pool_name, COUNT(*) FROM vpn_leases GROUP BY pool_name")
    return dict(cur.fetchall())


def load_snapshot(path=None):
    """The raw pools OpenVPN loaded at its last start ({} if unknown)."""
    try:
        with open(path or vpnlib.POOLS_FILE) as f:
            return json.load(f).get("pools", {})
    except (OSError, ValueError):
        return {}


def pool_status(name, pool, snapshot):
    """'active', or what restarting openvpn would change for this pool."""
    if name not in snapshot:
        return "new: restart openvpn"
    return "active" if snapshot[name] == pool else "changed: restart openvpn"


def describe(name, p, status=None, groups=None, leases=None):
    """Human-readable lines for one pool (raw format)."""
    lines = [f"{name}" + (f"  [{status}]" if status else ""),
             f"  IPv4     {p['cidr']}  gateway {p.get('gateway') or '(first host)'}",
             f"  IPv6     {p['cidr6']}  gateway {p.get('gateway6') or '(::1)'}" if p.get("cidr6")
             else "  IPv6     -",
             f"  tunnel   {'full (all traffic)' if p.get('redirect_gateway') else 'split'}",
             f"  dns      {' '.join(p.get('dns') or []) or '-'}",
             f"  domain   {p.get('domain') or '-'}",
             f"  routes   {' '.join(p.get('push_routes') or []) or '-'}"]
    if groups is not None:
        lines.append(f"  groups   {' '.join(groups) or '- (no group uses it)'}")
    if leases is not None:
        lines.append(f"  leases   {leases} addresses in use")
    return lines


def ask(prompt, default=None, check=None):
    """Prompt on the terminal until check(value) passes; return the value.

    An empty answer gives the default. check raises ValueError /
    ConfigError with the reason, which is shown before asking again.
    """
    while True:
        try:
            value = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
        except EOFError:
            raise Abort()
        value = value or (default or "")
        try:
            if check:
                check(value)
            return value
        except (ValueError, vpnlib.ConfigError) as e:
            print(f"  {e}")


def _net_check(version, optional=False):
    """A check for ask(): value is an IPv4 / IPv6 network (or empty if optional)."""
    def check(value):
        if not value and optional:
            return
        if ipaddress.ip_network(value).version != version:
            raise ValueError(f"not an IPv{version} network")
    return check


def interactive_add(existing_raw, protected):
    """Ask for a new pool's values; return (name, raw pool) after confirmation."""
    print("New pool. Press Enter to accept a [default]; Ctrl-D cancels.")

    def check_name(value):
        if not value:
            raise ValueError("a name is required")
        if value in existing_raw["pools"]:
            raise ValueError(f"pool {value!r} already exists")
        vpnlib.parse_pools({"pools": {value: {"cidr": "192.0.2.0/24"}}})   # name format only
    name = ask("Name (the groups' Framed-Pool value)", check=check_name)
    # Every answer is validated at once, together with the answers so far
    # (overlaps, gateway in its subnet, IPv6 settings need cidr6, ...).
    v = {}

    def valid(key, net_version=None, optional=False, transform=lambda x: x):
        """A check for ask(): the pool with v[key] = value must validate."""
        def check(value):
            if net_version:
                _net_check(net_version, optional)(value)
            trial = {**v, key: transform(value) if value else None}
            validate_new(existing_raw, name, new_pool_raw(**trial), protected)
        return check

    v["cidr"] = ask("IPv4 subnet, /16 to /30 (e.g. 10.30.0.0/24)", check=valid("cidr", 4))
    v["gateway"] = ask("IPv4 gateway", str(next(ipaddress.ip_network(v["cidr"]).hosts())), check=valid("gateway"))
    v["cidr6"] = ask("IPv6 subnet, /64 to /124 (empty = IPv4-only)",
                     check=valid("cidr6", 6, optional=True)) or None
    if v["cidr6"]:
        v["gateway6"] = ask("IPv6 gateway", str(ipaddress.ip_network(v["cidr6"]).network_address + 1),
                            check=valid("gateway6"))
    v["full_tunnel"] = ask("Full tunnel, all traffic through the VPN? (y/N)", "n").lower().startswith("y")
    v["dns"] = ask("Resolvers, space-separated (empty = none)", check=valid("dns")) or ()
    v["domain"] = ask("DNS domain (empty = none)", check=valid("domain")) or None
    v["routes"] = ask("Routes for everyone in the pool, space-separated (empty = none)",
                      check=valid("routes", transform=str.split)).split()
    pool = new_pool_raw(**v)
    validate_new(existing_raw, name, pool, protected)
    print()
    print("\n".join(describe(name, pool)))
    if not ask("Add this pool? (y/N)", "n").lower().startswith("y"):
        raise Abort()
    return name, pool


def read_protected():
    """The protected networks saved by entrypoint.sh (empty if not running)."""
    try:
        with open(vpnlib.PROTECTED_FILE) as f:
            return [line.strip() for line in f if line.strip()]
    except OSError:
        return []


def main(argv=None):
    """Parse the command line, run one command; return the exit code."""
    ap = argparse.ArgumentParser(prog="vpn-pool.py", description="Manage the VPN's address pools.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="all pools, with their status")
    sp = sub.add_parser("show", help="one pool in detail")
    sp.add_argument("name")
    sp = sub.add_parser("add", help="add a pool (without arguments: interactive)")
    sp.add_argument("name", nargs="?")
    sp.add_argument("--cidr", help="IPv4 subnet, /16 to /30")
    sp.add_argument("--gateway", help="IPv4 gateway (default: first host)")
    sp.add_argument("--cidr6", help="IPv6 subnet, /64 to /124")
    sp.add_argument("--gateway6", help="IPv6 gateway (default: ::1 of cidr6)")
    sp.add_argument("--full-tunnel", action="store_true", help="push redirect-gateway (default: split tunnel)")
    sp.add_argument("--dns", action="append", default=[], help="resolvers (space-separated or repeated)")
    sp.add_argument("--domain", help="DNS domain")
    sp.add_argument("--route", action="append", default=[], help="pushed route (repeatable)")
    sp = sub.add_parser("remove", help="remove a pool no group uses")
    sp.add_argument("name")
    args = ap.parse_args(argv)

    try:
        conn = vpnlib.sql_connect(os.environ, wait=0, user_var="SQL_ADMIN_USER",
                                  password_var="SQL_ADMIN_PASSWORD", default_user="root")
    except vpnlib.ConfigError as e:
        print(f"vpn-pool: {e}", file=sys.stderr)
        return 1
    try:
        with conn.cursor() as cur:
            existing = vpnlib.read_pools_raw(cur)
            if args.cmd == "list":
                snapshot, leases = load_snapshot(), lease_counts(cur)
                print(f"{'POOL':<16}{'IPv4':<20}{'IPv6':<24}{'TUNNEL':<8}{'LEASES':>7}  STATUS")
                for name, p in existing["pools"].items():
                    print(f"{name:<16}{p['cidr']:<20}{p.get('cidr6') or '-':<24}"
                          f"{'full' if p.get('redirect_gateway') else 'split':<8}{leases.get(name, 0):>7}  "
                          f"{pool_status(name, p, snapshot)}")
                for name in snapshot:
                    if name not in existing["pools"]:
                        print(f"{name:<16}{snapshot[name]['cidr']:<20}{'':<24}{'':<8}{'':>7}  "
                              f"removed: restart openvpn")
            elif args.cmd == "show":
                if args.name not in existing["pools"]:
                    print(f"vpn-pool: no pool {args.name!r}", file=sys.stderr)
                    return 1
                p = existing["pools"][args.name]
                print("\n".join(describe(args.name, p, pool_status(args.name, p, load_snapshot()),
                                         groups_using(cur, args.name), lease_counts(cur).get(args.name, 0))))
            elif args.cmd == "add":
                protected = read_protected()
                if args.name is None:
                    if not sys.stdin.isatty():
                        print("vpn-pool: add without a name is interactive and needs a terminal", file=sys.stderr)
                        return 2
                    name, pool = interactive_add(existing, protected)
                else:
                    if not args.cidr:
                        print("vpn-pool: add <name> needs --cidr", file=sys.stderr)
                        return 2
                    name = args.name
                    pool = new_pool_raw(args.cidr, args.gateway, args.cidr6, args.gateway6, args.full_tunnel,
                                        args.dns, args.domain, args.route)
                    validate_new(existing, name, pool, protected)
                insert_pool(cur, name, pool)
                conn.commit()
                print(f"vpn-pool: added pool {name}. Next:")
                print("  - restart openvpn, then vpn-routes on the host (host/vpn-pool.sh --apply does both);")
                print(f"  - route {pool['cidr']}" + (f" and {pool['cidr6']}" if pool.get("cidr6") else "")
                      + " to this host on the upstream firewall, and add its rules;")
                print(f"  - point a group at it: radgroupreply (<group>, 'Framed-Pool', ':=', '{name}').")
            elif args.cmd == "remove":
                if args.name not in existing["pools"]:
                    print(f"vpn-pool: no pool {args.name!r}", file=sys.stderr)
                    return 1
                groups = groups_using(cur, args.name)
                if groups:
                    print(f"vpn-pool: pool {args.name} is used by group(s) {', '.join(groups)}: "
                          f"move them to another pool first", file=sys.stderr)
                    return 1
                if len(existing["pools"]) == 1:
                    print("vpn-pool: this is the last pool; OpenVPN needs at least one", file=sys.stderr)
                    return 1
                # Routes, settings and vpn_ippool rows go with it (foreign keys).
                cur.execute("DELETE FROM vpn_pools WHERE name = %s", (args.name,))
                conn.commit()
                print(f"vpn-pool: removed pool {args.name}. Restart openvpn, then vpn-routes on the host "
                      f"(host/vpn-pool.sh --apply does both), and remove its route on the upstream firewall.")
    except vpnlib.ConfigError as e:
        print(f"vpn-pool: {e}; nothing changed", file=sys.stderr)
        return 1
    except Abort:
        print("\nvpn-pool: cancelled; nothing changed", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
