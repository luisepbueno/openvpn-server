#!/usr/bin/python3
"""Shared helpers for the OpenVPN hook scripts.

The hook scripts (auth.py, connect.py, disconnect.py) are deliberately thin;
all real logic lives here so it can be unit-tested without OpenVPN or RADIUS:

- pool definitions: read from MySQL at startup (sync-pools), validated and
  saved as a snapshot (pools.json) that the hooks read
- the address pool table vpn_ippool, from which FreeRADIUS (sqlippool)
  assigns every client's addresses
- session registry (JSON file guarded by an flock, keyed by the VPN IPv4
  address; the session's IPv6 address is stored in the same entry)
- hand-off of RADIUS reply attributes from auth -> client-connect
- RADIUS authentication / accounting (pyrad, imported lazily)

Login flow and where each piece is used:

    auth.py        authenticate()  -> save_session()   (FreeRADIUS assigns
                                                         the addresses here)
    connect.py     pop_session()   -> resolve_pool() -> assigned_addresses()
                   -> register() -> build_client_config() -> accounting("Start")
    disconnect.py  release()       -> accounting("Stop")  (frees the addresses)

CLI (used by entrypoint.sh and for troubleshooting):
    vpnlib.py sync-pools       read the pools from MySQL, validate them, write
                               the snapshot and fill vpn_ippool (needs SQL_* env)
    vpnlib.py check            validate the snapshot
    vpnlib.py server-args      print "<gateway> <netmask> [<gateway6>/<len> <remote6>]"
                               of the first (IPv6) pool for --ifconfig / --ifconfig-ipv6
    vpnlib.py tun-addrs        print "<4|6> <gateway>/<len>" for every pool (tun-up.sh)
    vpnlib.py write-settings   write RADIUS settings from env to settings.json
    vpnlib.py leases           print the current sessions (local registry)
"""
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import secrets
import sys
import time

# Paths can be overridden through the environment so the unit tests can point
# everything at a temporary directory. Note: OpenVPN does not pass the
# container environment to hook scripts, so in production the defaults apply.
# POOLS_FILE is the snapshot of the pool tables written by sync-pools; it is
# on a bind mount (data/vpn/) so the host's vpn-routes.sh can read it too.
POOLS_FILE = os.environ.get("VPN_POOLS_FILE", "/var/lib/vpn/pools.json")
RUN_DIR = os.environ.get("VPN_RUN_DIR", "/run/openvpn")
DICTIONARY = os.environ.get("VPN_RADIUS_DICT", "/etc/openvpn/radius/dictionary")
# Networks VPN clients may never reach, one per line (written by entrypoint.sh).
PROTECTED_FILE = os.path.join(RUN_DIR, "protected")

# How long (seconds) an Access-Accept saved by auth.py stays valid while it
# waits for client-connect. Older entries are treated as missing and pruned.
SESSION_MAX_AGE = 300

# OpenVPN's hand-window (seconds; its default, server.conf doesn't change it):
# a deferred login without a decision by then fails. settings_from_env keeps
# the worst-case RADIUS wait below it.
HAND_WINDOW = 60


# Largest IPv4 pool: sync-pools creates one vpn_ippool row per address (and
# as many IPv6 rows), so a /16 (65534 hosts) is the practical limit.
MAX_POOL_PREFIX = 16


class ConfigError(Exception):
    """The pool definitions or the RADIUS / SQL settings are missing or invalid."""


class AddressConflict(Exception):
    """An address FreeRADIUS assigned is already used by another local session."""


def log(script, msg):
    """Write a log line prefixed with the hook name to stderr.

    Hook scripts inherit OpenVPN's stderr, so these lines end up in
    `docker compose logs openvpn` next to OpenVPN's own messages.
    """
    print(f"[{script}] {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# pools.json
# --------------------------------------------------------------------------
def _network(value, version, what):
    """Parse value as an IPv4 (version 4) or IPv6 (version 6) network.

    Raises ConfigError naming `what` when it isn't one, so pools.json errors
    say which setting is wrong.
    """
    try:
        net = ipaddress.ip_network(value)
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{what}: {e}")
    if net.version != version:
        raise ConfigError(f"{what}: {value} is not an IPv{version} network")
    return net


# A DNS domain name: dot-separated labels of letters, digits and inner
# hyphens. Strict on purpose: the value ends up inside a pushed option string.
_DOMAIN_RE = re.compile(r"(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*")


def _parse_dns(values, what):
    """Split a list of resolver addresses into (ipv4, ipv6) string lists.

    what prefixes the error message. Raises ConfigError on a bad entry.
    """
    if not isinstance(values, list):
        raise ConfigError(f"{what}: dns must be a list of addresses")
    dns, dns6 = [], []
    for d in values:
        try:
            a = ipaddress.ip_address(d)
        except ValueError as e:
            raise ConfigError(f"{what}: {e}")
        (dns if a.version == 4 else dns6).append(str(a))
    return dns, dns6


def _parse_domain(value, what):
    """Validate a DNS domain name (or None/"" for none); return it or None."""
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not _DOMAIN_RE.fullmatch(value):
        raise ConfigError(f"{what}: invalid domain {value!r}")
    return value.lower()


def load_pools(path=None):
    """Load and validate the pool snapshot written by sync-pools.

    The snapshot has the raw format parse_pools() takes; it is validated
    again on every load, so a hand-edited or stale file can't slip through.
    Raises ConfigError when the file is missing or invalid.
    """
    path = path or POOLS_FILE
    try:
        with open(path) as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read {path}: {e} (OpenVPN writes it at startup from MySQL)")
    return parse_pools(raw)


def parse_pools(raw):
    """Validate raw pool definitions; return the parsed configuration.

    raw is what pools_from_rows() builds from the MySQL pool tables:
        {"pools": {name: {"cidr", "gateway", "cidr6", "gateway6",
                          "redirect_gateway", "push_routes", "dns", "domain"}}}
    Every key except "cidr" is optional.

    Every pool is its own subnet with its own gateway: the gateway is an
    address of the server's tun0 inside that subnet, and clients of the pool
    get the pool's netmask and that gateway. Pools may come from unrelated
    address ranges; there is no common supernet.

    Validation is strict because a bad pool definition could hand out
    overlapping or unreachable addresses. Checks performed:
      - pool names are simple identifiers (they are used as RADIUS values
        and in log text)
      - cidr is an IPv4 network from /16 (MAX_POOL_PREFIX: every address
        becomes a vpn_ippool row) to /30; gateway (default: its first host)
        is a host address inside it
      - cidr6 (optional; pools without it are IPv4-only) is an IPv6 network
        from /64 to /124, OpenVPN's limits on a tun device; gateway6
        (default: its first address after the subnet-router anycast) lies
        inside it and is not that anycast address, which serves as the
        formal "remote" of --ifconfig-ipv6
      - no two pools overlap, in either family
      - push_routes / dns entries parse as networks / addresses; IPv6 ones
        are only allowed in pools that have a cidr6
      - domain is a valid DNS name
      - every pool has its own "dns" and "domain"; there are no defaults
        (a missing key, an empty list or null means none)

    Traffic policy is enforced by the upstream firewall (OPNsense), which sees
    the clients' real addresses because VPN traffic is routed, not NATed.

    Returns a dict:
        {"pools": {name: {"network", "gateway", "network6", "gateway6",
                          "push_routes", "push_routes6", "dns", "dns6",
                          "domain", "redirect_gateway"}}}
    Pools keep their order: the first one (and the first one with IPv6) is
    configured on tun0 through OpenVPN's --ifconfig / --ifconfig-ipv6, the
    others are added by tun-up.sh (see server-args and tun-addrs).

    Raises ConfigError with a human-readable message on any problem.
    """
    if not isinstance(raw, dict):
        raise ConfigError("pool definitions must be an object")

    pools = {}
    for name, p in (raw.get("pools") or {}).items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            raise ConfigError(f"invalid pool name {name!r}")

        if not p.get("cidr"):
            raise ConfigError(f"pool {name}: invalid cidr: missing")
        net = _network(p["cidr"], 4, f"pool {name}: invalid cidr")
        # A gateway plus at least one client: /30 or smaller prefix.
        if net.prefixlen > 30:
            raise ConfigError(f"pool {name}: {net} is too small (at most /30)")
        if net.prefixlen < MAX_POOL_PREFIX:
            raise ConfigError(f"pool {name}: {net} is too large (at least /{MAX_POOL_PREFIX})")
        try:
            gateway = ipaddress.IPv4Address(p.get("gateway") or next(net.hosts()))
        except ValueError as e:
            raise ConfigError(f"pool {name}: invalid gateway: {e}")
        if gateway not in net or gateway in (net.network_address, net.broadcast_address):
            raise ConfigError(f"pool {name}: gateway {gateway} is not a host address of {net}")

        net6 = gateway6 = None
        if p.get("cidr6"):
            net6 = _network(p["cidr6"], 6, f"pool {name}: invalid cidr6")
            # OpenVPN accepts IPv6 prefix lengths /64../124 on a tun device.
            if not 64 <= net6.prefixlen <= 124:
                raise ConfigError(f"pool {name}: {net6} must be /64 to /124 (OpenVPN's limits)")
            try:
                gateway6 = ipaddress.IPv6Address(p.get("gateway6") or net6.network_address + 1)
            except ValueError as e:
                raise ConfigError(f"pool {name}: invalid gateway6: {e}")
            if gateway6 not in net6 or gateway6 == net6.network_address:
                raise ConfigError(f"pool {name}: gateway6 {gateway6} is not usable in {net6}")
        elif p.get("gateway6"):
            raise ConfigError(f"pool {name}: gateway6 needs a cidr6")

        for other_name, other in pools.items():
            if net.overlaps(other["network"]):
                raise ConfigError(f"pool {name}: {net} overlaps pool {other_name}")
            if net6 and other["network6"] and net6.overlaps(other["network6"]):
                raise ConfigError(f"pool {name}: {net6} overlaps pool {other_name}")

        # Routes and DNS servers may mix IPv4 and IPv6 entries.
        routes, routes6 = [], []
        try:
            for c in p.get("push_routes") or []:
                r = ipaddress.ip_network(c)
                (routes if r.version == 4 else routes6).append(r)
        except ValueError as e:
            raise ConfigError(f"pool {name}: {e}")
        dns, dns6 = _parse_dns(p.get("dns") or [], f"pool {name}")
        if (routes6 or dns6) and net6 is None:
            raise ConfigError(f"pool {name}: IPv6 routes or DNS servers need a cidr6")
        domain = _parse_domain(p.get("domain"), f"pool {name}")

        pools[name] = {
            "network": net,
            "gateway": gateway,
            "network6": net6,
            "gateway6": gateway6,
            "push_routes": routes,
            "push_routes6": routes6,
            "dns": dns,
            "dns6": dns6,
            "domain": domain,
            # Split tunnel unless the pool asks for everything to go through
            # the VPN.
            "redirect_gateway": bool(p.get("redirect_gateway", False)),
        }

    if not pools:
        raise ConfigError("no pools defined (table vpn_pools is empty)")

    return {"pools": pools}


def pool_networks(cfg, version):
    """All pool networks of one IP version (4 or 6), in pool order.

    These are the VPN's address space: the firewall, the RADIUS route filter
    and the host routes all work on this list.
    """
    key = "network" if version == 4 else "network6"
    return [p[key] for p in cfg["pools"].values() if p[key] is not None]


def check_protected(cfg, protected):
    """Raise ConfigError if any pool overlaps a protected network.

    protected are the networks VPN clients may never reach: the container's
    Docker network and the RADIUS server (entrypoint.sh works them out and
    saves them in PROTECTED_FILE). A pool inside one could never work and
    would undermine the firewall's deny rules. Used by nft-gen.py at startup
    and by vpn-pool.py before it adds a pool.
    """
    for d in protected:
        d = ipaddress.ip_network(d, strict=False)
        for net in pool_networks(cfg, d.version):
            if net.overlaps(d):
                raise ConfigError(f"pool {net} overlaps the protected network {d}")


def tun_addresses(cfg):
    """Every gateway address tun0 needs, as (version, "address/prefixlen").

    One per pool and family: clients reach their pool's gateway on-link, so
    the server's tun0 must own it. OpenVPN itself only configures one IPv4
    and one IPv6 address (--ifconfig / --ifconfig-ipv6); tun-up.sh adds the
    rest from this list.
    """
    addrs = []
    for p in cfg["pools"].values():
        addrs.append((4, f"{p['gateway']}/{p['network'].prefixlen}"))
        if p["network6"] is not None:
            addrs.append((6, f"{p['gateway6']}/{p['network6'].prefixlen}"))
    return addrs


def resolve_pool(cfg, framed_pool):
    """Map a RADIUS Framed-Pool value to a defined pool name, or None.

    None means "refuse the client" (fail-closed: users without a group, or
    whose group names an unknown pool, never get on the network).
    """
    if framed_pool and framed_pool in cfg["pools"]:
        return framed_pool
    return None


def assigned_addresses(cfg, pool_name, attrs, warn=None):
    """Check the addresses FreeRADIUS assigned; return (ipv4, ipv6_or_None).

    FreeRADIUS (sqlippool) puts them into the Access-Accept as
    Framed-IP-Address and Framed-IPv6-Address. They are checked against the
    snapshot, so a vpn_ippool that is out of step with the pool table can
    never put a client outside its pool or onto a gateway:
      - IPv4 is mandatory: missing, or not a host address of the pool other
        than its gateway, raises ConfigError (the caller refuses the client);
      - IPv6 is optional: it is dropped, with a warning, when the pool has
        no cidr6 or the address is not usable in it. The client then
        continues IPv4-only (and full-tunnel pools push block-ipv6).
    """
    pool = cfg["pools"][pool_name]
    value = first(attrs.get("Framed-IP-Address"))
    if not value:
        raise ConfigError(f"no Framed-IP-Address from RADIUS (pool {pool_name} exhausted "
                          f"or vpn_ippool not filled)")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ConfigError(f"invalid Framed-IP-Address {value!r}")
    net = pool["network"]
    if ip not in net or ip in (net.network_address, net.broadcast_address, pool["gateway"]):
        raise ConfigError(f"Framed-IP-Address {ip} is not a client address of pool {pool_name} ({net})")

    ip6 = None
    value6 = first(attrs.get("Framed-IPv6-Address"))
    net6 = pool["network6"]
    if net6 is not None and not value6:
        if warn:
            warn(f"no Framed-IPv6-Address from RADIUS for pool {pool_name}: IPv4 only")
    elif value6:
        try:
            ip6 = ipaddress.IPv6Address(value6)
        except ValueError:
            ip6 = None
        if net6 is None or ip6 is None or ip6 not in net6 or ip6 in (net6.network_address, pool["gateway6"]):
            if warn:
                warn(f"ignoring Framed-IPv6-Address {value6!r}: not a client address of pool {pool_name}")
            ip6 = None
    return str(ip), (str(ip6) if ip6 else None)


def parse_framed_route(value, version=4):
    """Parse a RADIUS route value and return its destination network.

    Handles Framed-Route (version 4, RFC 2865) and Framed-IPv6-Route
    (version 6, RFC 3162). Both use the form
    "<prefix>[/<len>] [<gateway> [<metric> ...]]", e.g.
    "10.255.255.1/32 0.0.0.0 1" or "2001:db8:ffff::1/128 :: 1".
    Only the destination is used: the route always points into the tunnel,
    so the gateway and metrics are ignored. A prefix without a length is a
    host route (/32 or /128). Host bits are masked off ("10.1.2.3/24" ->
    10.1.2.0/24) instead of being rejected, because RADIUS servers commonly
    send routes that way.

    Raises ValueError for anything that is not a prefix of that IP version.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("empty route")
    dest = value.split()[0]
    if "/" not in dest:
        dest += "/32" if version == 4 else "/128"
    net = ipaddress.ip_network(dest, strict=False)
    if net.version != version:
        raise ValueError(f"not an IPv{version} prefix")
    return net


def client_routes(cfg, pool_name, attrs, warn=None):
    """Return (ipv4_routes, ipv6_routes) to push to a client.

    Each list starts with the pool's push_routes of that family and adds the
    user's RADIUS routes (Framed-Route for IPv4, Framed-IPv6-Route for IPv6),
    without duplicates. RADIUS routes are skipped (and reported through
    warn(msg)) when they:
      - can't be parsed;
      - are a default route (0.0.0.0/0 or ::/0): full tunneling is the pool's
        "redirect_gateway" setting, and a plain default route would also
        steal the route to the VPN server itself;
      - overlap any pool of their family: VPN client addresses are never a
        route destination (clients can't reach each other anyway), and a
        route over the client's own subnet could break its gateway;
      - are IPv6 while the pool has no cidr6: the client would have no IPv6
        address in the tunnel to use them with.
    A bad route never refuses the login; the client just doesn't get it.
    """
    pool = cfg["pools"][pool_name]
    result = {4: list(pool["push_routes"]), 6: list(pool["push_routes6"])}
    for attr, version in (("Framed-Route", 4), ("Framed-IPv6-Route", 6)):
        vpn_nets = pool_networks(cfg, version)
        for value in attrs.get(attr, []):
            try:
                net = parse_framed_route(value, version)
            except ValueError as e:
                reason = f"invalid ({e})"
            else:
                if version == 6 and pool["network6"] is None:
                    reason = "the pool has no IPv6 (cidr6)"
                elif net.prefixlen == 0:
                    reason = "default route; set the pool's redirect_gateway instead"
                elif any(net.overlaps(v) for v in vpn_nets):
                    reason = "overlaps a VPN pool"
                else:
                    if net not in result[version]:
                        result[version].append(net)
                    continue
            if warn:
                warn(f"ignoring {attr} {value!r}: {reason}")
    return result[4], result[6]


def build_client_config(cfg, pool_name, ip, attrs, warn=None, ip6=None):
    """Build the lines client-connect writes to OpenVPN's dynamic config file.

    - ifconfig-push uses the pool's netmask, and route-gateway the pool's
      gateway (an address of the server's tun0 inside the pool), so every
      pool looks like an ordinary subnet with its own gateway to its
      clients. ifconfig-ipv6-push does the same for IPv6, when the client
      got an address (ip6). route-gateway is pushed per client: there is no
      global one.
    - redirect_gateway pools send all traffic through the VPN, IPv6 included.
      Pools without IPv6 get "block-ipv6" as well: the client's IPv6 traffic
      is then rejected instead of leaking past the VPN.
    - Routes are the pool's push_routes plus the user's RADIUS Framed-Route /
      Framed-IPv6-Route values (see client_routes; warn receives messages
      about skipped ones).
    - DNS servers are pushed as DNS (IPv4) or DNS6 (IPv6) options, and the
      domain as DOMAIN (the client's DNS suffix / search domain). In a split
      tunnel, each resolver that no other route covers also gets a host route
      into the tunnel: otherwise an internal resolver would be unreachable,
      and a public one would be queried outside the VPN.
    - A RADIUS Session-Timeout becomes OpenVPN's per-client session-timeout,
      which disconnects the client after that many seconds.

    attrs is the RADIUS reply attribute dict produced by authenticate().
    Returns a list of config lines (without trailing newlines).
    """
    pool = cfg["pools"][pool_name]
    lines = [f"ifconfig-push {ip} {pool['network'].netmask}",
             f'push "route-gateway {pool["gateway"]}"']
    if ip6:
        lines.append(f"ifconfig-ipv6-push {ip6}/{pool['network6'].prefixlen} {pool['gateway6']}")
    if pool["redirect_gateway"]:
        lines.append('push "redirect-gateway def1 ipv6 bypass-dhcp"')
        if not ip6:
            lines.append('push "block-ipv6"')
    routes4, routes6 = client_routes(cfg, pool_name, attrs, warn)
    if not pool["redirect_gateway"]:
        routes4 += _resolver_routes(pool["dns"], pool["network"], routes4)
        if ip6:
            routes6 += _resolver_routes(pool["dns6"], pool["network6"], routes6)
    for net in routes4:
        lines.append(f'push "route {net.network_address} {net.netmask}"')
    if ip6:
        for net in routes6:
            lines.append(f'push "route-ipv6 {net}"')
    for d in pool["dns"]:
        lines.append(f'push "dhcp-option DNS {d}"')
    if ip6:
        for d in pool["dns6"]:
            lines.append(f'push "dhcp-option DNS6 {d}"')
    if pool["domain"]:
        lines.append(f'push "dhcp-option DOMAIN {pool["domain"]}"')
    timeout = first(attrs.get("Session-Timeout"))
    if timeout:
        lines.append(f"session-timeout {int(timeout)}")
    return lines


def _resolver_routes(resolvers, own_net, routes):
    """Host routes for resolvers not already reached through the tunnel.

    A resolver inside the client's own pool subnet is on-link, and one inside
    a pushed route is covered by it; every other one gets a /32 (or /128).
    """
    extra = []
    for d in resolvers:
        addr = ipaddress.ip_address(d)
        if addr in own_net or any(addr in r for r in routes):
            continue
        extra.append(ipaddress.ip_network(addr))
    return extra


def first(values):
    """Return the first element of a RADIUS attribute value list, or None.

    RADIUS attributes may repeat, so authenticate() stores every attribute
    as a list; most callers only care about the first value.
    """
    return values[0] if values else None


# --------------------------------------------------------------------------
# Session registry: {"10.8.1.7": {"pool": ..., "ipv6": "2001:db8:8:1::a3f1", ...}}
#
# FreeRADIUS assigns the addresses (vpn_ippool); this local registry only
# remembers the sessions of this server: disconnect.py needs the username,
# Acct-Session-Id and NAS-Port-Id of a session to send its Accounting-Stop,
# and register() refuses an address that is already in use here.
#
# One JSON file shared by all hook invocations. OpenVPN may run several hook
# scripts at nearly the same time, so every read-modify-write happens under an
# exclusive flock on a separate lock file. Each session has one entry, keyed
# by its IPv4 address; its IPv6 address (if any) is stored inside it.
# --------------------------------------------------------------------------
@contextlib.contextmanager
def _leases(run_dir=None):
    """Context manager giving exclusive, read-modify-write access to the registry.

    Yields the dict (VPN IPv4 address -> session metadata). On normal exit
    of the `with` block the dict is written back atomically (temp file +
    rename, so a crash never leaves a half-written file). If the block
    raises, nothing is written, so a failed operation leaves the store
    unchanged. The lock is released when the lock file is closed.
    """
    run_dir = run_dir or RUN_DIR
    path = os.path.join(run_dir, "leases.json")
    with open(os.path.join(run_dir, "leases.lock"), "a+") as lockf:
        fcntl.flock(lockf, fcntl.LOCK_EX)
        try:
            with open(path) as f:
                leases = json.load(f)
        except FileNotFoundError:
            leases = {}
        yield leases
        # Only reached when the body did not raise.
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(leases, f, indent=1)
        os.replace(tmp, path)


def register(pool_name, ip, ip6, meta, run_dir=None):
    """Record a new session that uses ip (and ip6, or None).

    meta (username, session id, NAS-Port-Id, ...) is stored with it so
    disconnect.py can send accounting for it later.
    Raises AddressConflict when another session here already uses either
    address. That can only happen when vpn_ippool handed out an address
    that is still in use (e.g. a lease expired during a session); refusing
    is safer than putting two clients on one address.
    """
    with _leases(run_dir) as leases:
        if ip in leases:
            raise AddressConflict(f"{ip} is already used by {leases[ip].get('username')!r}")
        if ip6:
            other = next((l for l in leases.values() if l.get("ipv6") == ip6), None)
            if other is not None:
                raise AddressConflict(f"{ip6} is already used by {other.get('username')!r}")
        leases[ip] = {"pool": pool_name, "ipv6": ip6, **meta}


def release(ip, run_dir=None):
    """Forget the session using a VPN IP. Returns its metadata, or None if unknown."""
    with _leases(run_dir) as leases:
        return leases.pop(ip, None)


def list_leases(run_dir=None):
    """Return a snapshot copy of all current sessions (for the CLI and tests)."""
    with _leases(run_dir) as leases:
        return dict(leases)


# --------------------------------------------------------------------------
# auth -> client-connect hand-off
#
# OpenVPN runs auth-user-pass-verify and client-connect as separate processes,
# so auth.py saves the RADIUS reply to a small file that connect.py picks up.
# Both sides find the file through the client's real ip:port.
# --------------------------------------------------------------------------
def session_key(env, prefix):
    """Build the hand-off key from the client's real address and port.

    OpenVPN names the same values differently per hook: auth sees
    untrusted_ip/untrusted_port (not yet authenticated), client-connect sees
    trusted_ip/trusted_port. IPv6 clients get *_ip6 instead of *_ip.
    Characters unsafe in file names (e.g. the ':' in IPv6) become '-'.
    """
    ip = env.get(f"{prefix}_ip") or env.get(f"{prefix}_ip6") or ""
    port = env.get(f"{prefix}_port") or ""
    key = f"{ip}_{port}"
    return re.sub(r"[^A-Za-z0-9_.-]", "-", key)


def port_id(env, prefix):
    """The client's real "ip:port" ("[ip6]:port" for IPv6), sent as NAS-Port-Id.

    It identifies one connection for its whole life: OpenVPN keys its client
    instances by it, and it stays the same across the hourly TLS
    renegotiations. FreeRADIUS uses User-Name + NAS-Port-Id as the lease key
    (pool_key) in vpn_ippool, so every re-authentication renews the same
    addresses, and Accounting-Stop (which carries it too) frees them.
    prefix is "untrusted" (auth) or "trusted" (connect / disconnect).
    """
    port = env.get(f"{prefix}_port") or ""
    if env.get(f"{prefix}_ip"):
        return f"{env[f'{prefix}_ip']}:{port}"
    if env.get(f"{prefix}_ip6"):
        return f"[{env[f'{prefix}_ip6']}]:{port}"
    return ""


def _session_path(key, run_dir=None):
    """Path of the hand-off file for a session key."""
    return os.path.join(run_dir or RUN_DIR, "sessions", key + ".json")


def save_session(key, data, run_dir=None):
    """Store auth results for client-connect, stamped with the current time.

    Written atomically (temp file + rename) so connect.py never reads a
    partial file. A newer login from the same ip:port simply overwrites it.
    """
    path = _session_path(key, run_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump({**data, "time": time.time()}, f)
    os.replace(tmp, path)


def pop_session(key, run_dir=None):
    """Read and delete the hand-off file for a session key.

    Returns the saved data, or None if there is no file or it is older than
    SESSION_MAX_AGE. The file is always removed, so each Access-Accept can
    be used for exactly one client-connect.
    """
    path = _session_path(key, run_dir)
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return None
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)
    if time.time() - data.get("time", 0) > SESSION_MAX_AGE:
        return None
    return data


def prune_sessions(run_dir=None):
    """Delete hand-off files older than SESSION_MAX_AGE.

    Files are left behind when an authenticated client never reaches
    client-connect, and on TLS renegotiation (auth runs again but connect
    does not). Called from auth.py; errors are ignored because pruning is
    only housekeeping.
    """
    d = os.path.join(run_dir or RUN_DIR, "sessions")
    now = time.time()
    with contextlib.suppress(FileNotFoundError):
        for name in os.listdir(d):
            p = os.path.join(d, name)
            with contextlib.suppress(OSError):
                if now - os.path.getmtime(p) > SESSION_MAX_AGE:
                    os.remove(p)


# --------------------------------------------------------------------------
# Background work (deferred auth, accounting)
# --------------------------------------------------------------------------
# OpenVPN is single-threaded and waits for every hook script to exit; while
# it waits, no client's traffic moves. Hooks therefore do RADIUS round trips
# in a detached process and exit at once.

def in_background(script, fn):
    """Run fn() in a detached process; return at once in the caller.

    Double fork: the hook's direct child exits immediately (and is reaped
    here), so the worker is reparented to PID 1, which is tini (compose
    `init: true`) and reaps it when it ends. setsid() detaches it from
    OpenVPN's process group. fork() rather than a new program, so data such
    as a password stays in memory and never appears in argv or the
    environment. Any exception in fn is logged; the worker never returns
    into the hook's code.
    """
    pid = os.fork()
    if pid:
        os.waitpid(pid, 0)
        return
    try:
        os.setsid()
        if os.fork():
            os._exit(0)
        try:
            fn()
        except BaseException as e:  # even SystemExit: the worker must never fall through
            log(script, f"background task failed: {e!r}")
    finally:
        os._exit(0)


def write_control(path, accept):
    """Write OpenVPN's deferred-decision file: "1" = accept, "0" = reject.

    OpenVPN polls the file named in auth_control_file; it is created by
    OpenVPN (as nobody, in tmp-dir), so the hooks can write it. Written in
    one call, after everything the decision depends on (the hand-off for
    client-connect) is in place.
    """
    with open(path, "w") as f:
        f.write("1" if accept else "0")


# --------------------------------------------------------------------------
# RADIUS
# --------------------------------------------------------------------------
def settings_from_env(env):
    """Build the RADIUS settings dict from container environment variables.

    Called once by entrypoint.sh (`vpnlib.py write-settings`); the result is
    saved to settings.json because hook scripts do not see the container env.
    RADIUS_SECRET is mandatory; everything else has a default. Bad numbers
    raise ConfigError, so the container refuses to start (fail-closed) rather
    than every login failing later.
    """
    secret = env.get("RADIUS_SECRET")
    if not secret:
        raise ConfigError("RADIUS_SECRET is not set")

    def number(name, default, minimum):
        """Read an integer setting, at least `minimum`."""
        raw = env.get(name) or default
        try:
            value = int(raw)
        except ValueError:
            raise ConfigError(f"{name} is not a number: {raw!r}") from None
        if value < minimum:
            raise ConfigError(f"{name} must be at least {minimum}: {value}")
        return value

    timeout = number("RADIUS_TIMEOUT", "3", 1)
    retries = number("RADIUS_RETRIES", "2", 0)
    # The deferred auth worker must decide before OpenVPN's hand-window
    # (server.conf, 60 s) runs out; otherwise every slow login just fails.
    if timeout * (retries + 1) >= HAND_WINDOW:
        raise ConfigError(f"RADIUS_TIMEOUT x (RADIUS_RETRIES + 1) must stay below {HAND_WINDOW} s "
                          f"(OpenVPN's hand-window): {timeout} x {retries + 1}")
    return {
        "server": env.get("RADIUS_SERVER", "freeradius"),
        "auth_port": number("RADIUS_AUTH_PORT", "1812", 1),
        "acct_port": number("RADIUS_ACCT_PORT", "1813", 1),
        "secret": secret,
        "timeout": timeout,
        "retries": retries,
        "nas_identifier": env.get("NAS_IDENTIFIER", "openvpn"),
        "message_authenticator": env.get("RADIUS_MESSAGE_AUTHENTICATOR", "yes").lower() in ("1", "yes", "true"),
    }


def load_settings(run_dir=None):
    """Load the RADIUS settings written by `vpnlib.py write-settings`."""
    with open(os.path.join(run_dir or RUN_DIR, "settings.json")) as f:
        return json.load(f)


def _client(settings):
    """Create a pyrad RADIUS client from the settings.

    pyrad is imported here rather than at module level so the rest of this
    module (and its unit tests) works on machines without pyrad installed.
    """
    from pyrad.client import Client
    from pyrad.dictionary import Dictionary

    c = Client(
        server=settings["server"],
        authport=settings["auth_port"],
        acctport=settings["acct_port"],
        secret=settings["secret"].encode(),
        dict=Dictionary(DICTIONARY),
    )
    # Worst-case wait per request is timeout * (retries + 1) seconds.
    c.timeout = settings["timeout"]
    c.retries = settings["retries"]
    return c


def _add_msg_auth(settings, pkt):
    """Add a Message-Authenticator attribute to a request when enabled.

    Recommended since the BlastRADIUS vulnerability (CVE-2024-3596); newer
    FreeRADIUS versions can require it. Skipped silently on pyrad versions that
    lack support, so the setting can stay on everywhere.
    """
    if settings.get("message_authenticator") and hasattr(pkt, "add_message_authenticator"):
        pkt.add_message_authenticator()


def authenticate(settings, username, password, calling_station=None, nas_port_id=None):
    """Send an Access-Request (PAP) and return (accepted, attrs).

    calling_station is the client's public IP, sent as Calling-Station-Id so
    RADIUS policies and logs can see where the login came from.
    nas_port_id is the connection's port_id(). FreeRADIUS only assigns
    addresses (Framed-IP-Address / Framed-IPv6-Address in the reply) when it
    is present, because it keys the lease; radtest.py leaves it out.

    attrs maps each reply attribute name to a list of values. Octet values
    (e.g. Class) are hex strings so the dict is JSON-serialisable for the
    auth -> connect hand-off. Attributes missing from our dictionary and
    Message-Authenticator are dropped.

    Raises on network errors and timeouts (pyrad.client.Timeout); the
    caller treats that as a rejection.
    """
    import pyrad.packet

    c = _client(settings)
    req = c.CreateAuthPacket(code=pyrad.packet.AccessRequest, User_Name=username)
    # PAP: the password is obfuscated with the shared secret (RFC 2865 5.2).
    req["User-Password"] = req.PwCrypt(password)
    req["NAS-Identifier"] = settings["nas_identifier"]
    req["NAS-Port-Type"] = "Virtual"
    req["Service-Type"] = "Framed-User"
    if calling_station:
        req["Calling-Station-Id"] = calling_station
    if nas_port_id:
        req["NAS-Port-Id"] = nas_port_id
    _add_msg_auth(settings, req)

    reply = c.SendPacket(req)
    attrs = {}
    for k in reply.keys():
        if not isinstance(k, str) or k == "Message-Authenticator":
            continue  # unknown/vendor attributes are ignored
        attrs[k] = [v.hex() if isinstance(v, bytes) else v for v in reply[k]]
    return reply.code == pyrad.packet.AccessAccept, attrs


def accounting(settings, status, username, session_id, framed_ip=None,
               calling_station=None, class_hex=(), stats=None, framed_ip6=None,
               nas_port_id=None):
    """Send an Accounting-Request.

    status      'Start' (from connect.py) or 'Stop' (from disconnect.py, or
                from connect.py when it refuses a client after FreeRADIUS
                assigned it addresses)
    session_id  Acct-Session-Id; Start and Stop of one session must match
    nas_port_id the connection's port_id(), as sent in the Access-Request:
                FreeRADIUS finds the session's vpn_ippool leases by it
                (Start renews them, Stop frees them)
    framed_ip   VPN IPv4 address assigned to the client
    framed_ip6  VPN IPv6 address, if any (Framed-IPv6-Address, RFC 6911)
    class_hex   Class values from the Access-Accept (hex); RFC 2865 says
                they must be echoed back unchanged in accounting
    stats       only for Stop: {"bytes_received", "bytes_sent", "duration"}

    Raises on network errors; callers log and continue, because accounting
    problems must never block a login or logout.
    """
    c = _client(settings)
    req = c.CreateAcctPacket(User_Name=username)
    req["Acct-Status-Type"] = status
    req["Acct-Session-Id"] = session_id
    req["Acct-Authentic"] = "RADIUS"
    req["NAS-Identifier"] = settings["nas_identifier"]
    req["NAS-Port-Type"] = "Virtual"
    req["Service-Type"] = "Framed-User"
    if framed_ip:
        req["Framed-IP-Address"] = framed_ip
    if framed_ip6:
        req["Framed-IPv6-Address"] = framed_ip6
    if calling_station:
        req["Calling-Station-Id"] = calling_station
    if nas_port_id:
        req["NAS-Port-Id"] = nas_port_id
    for h in class_hex:
        req.AddAttribute("Class", bytes.fromhex(h))
    if stats:
        # From the NAS's point of view "input" is what the user sent to us.
        # Octet counters are 32-bit; the overflow goes into the Gigawords
        # attributes (RFC 2869), so >4 GiB sessions are reported correctly.
        rx, tx = stats["bytes_received"], stats["bytes_sent"]
        req["Acct-Input-Octets"] = rx & 0xFFFFFFFF
        req["Acct-Input-Gigawords"] = rx >> 32
        req["Acct-Output-Octets"] = tx & 0xFFFFFFFF
        req["Acct-Output-Gigawords"] = tx >> 32
        req["Acct-Session-Time"] = stats["duration"]
        req["Acct-Terminate-Cause"] = "User-Request"
    _add_msg_auth(settings, req)
    c.SendPacket(req)


# --------------------------------------------------------------------------
# Pools in MySQL
#
# The pool definitions live in the tables vpn_pools, vpn_pool_routes and
# vpn_settings (mysql/init/02-pools.sql). At startup, entrypoint.sh runs
# `vpnlib.py sync-pools` (as root, with the SQL_* environment):
#   1. read the tables and validate them with parse_pools();
#   2. write the snapshot POOLS_FILE that the hooks, tun-up.sh, nft-gen.py
#      and the host's vpn-routes.sh read (none of them talk to MySQL);
#   3. fill vpn_ippool, the table FreeRADIUS (sqlippool) assigns addresses
#      from: one row per IPv4 client address, and as many random IPv6
#      addresses for dual-stack pools; then mark every row free, because no
#      session survives an OpenVPN restart.
# pymysql is imported lazily, like pyrad, so the tests run without it.
# --------------------------------------------------------------------------
# The setting names a pool may have in vpn_settings.
POOL_SETTINGS = ("dns", "domain")


def pools_from_rows(setting_rows, pool_rows, route_rows):
    """Build the raw pool definitions (parse_pools' input) from table rows.

    setting_rows  (pool_name, name, value) from vpn_settings, per pool:
                  "dns" (space-separated resolvers, IPv4 or IPv6) and
                  "domain" (the DNS domain)
    pool_rows     dicts from vpn_pools, in the order to use
    route_rows    (pool_name, prefix) from vpn_pool_routes
    There are no defaults: a pool without a "dns" or "domain" row (or with
    an empty value) pushes none. Raises ConfigError for an unknown setting
    name, so a typo isn't silently ignored.
    """
    raw = {"pools": {}}
    for row in pool_rows:
        p = {"cidr": row["cidr"], "push_routes": [], "dns": [], "domain": None}
        for key in ("gateway", "cidr6", "gateway6"):
            if row.get(key):
                p[key] = row[key]
        if row.get("redirect_gateway"):
            p["redirect_gateway"] = True
        raw["pools"][row["name"]] = p
    # The foreign keys guarantee every pool_name exists.
    for pool_name, name, value in setting_rows:
        if name == "dns":
            raw["pools"][pool_name]["dns"] = (value or "").split()
        elif name == "domain":
            raw["pools"][pool_name]["domain"] = value or None
        else:
            raise ConfigError(f"vpn_settings: pool {pool_name}: unknown setting {name!r} "
                              f"(known: {', '.join(POOL_SETTINGS)})")
    for pool_name, prefix in route_rows:
        raw["pools"][pool_name]["push_routes"].append(prefix)
    return raw


# IPv6 prefixes with at most this many addresses are filled in order; larger
# ones (e.g. a /64) get random addresses.
_SEQUENTIAL_LIMIT = 4096


def ipv6_addresses(net6, gateway6, count, taken=()):
    """Return up to count new client addresses in net6, as strings.

    Large prefixes (a /64 has 2^64 addresses) get random interface IDs, so
    addresses are not guessable and not derived from the IPv4 address. Small
    prefixes are filled in order. Never returns the subnet-router anycast
    address (the prefix's first address), the reserved anycast range at the
    top of the prefix (RFC 2526, last 128 addresses), gateway6, or anything
    in taken. A small prefix may yield fewer than count addresses.
    """
    taken = set(taken) | {str(gateway6)}
    size = net6.num_addresses
    result = []
    if size > _SEQUENTIAL_LIMIT:
        while len(result) < count:
            candidate = str(net6.network_address + 1 + secrets.randbelow(size - 129))
            if candidate not in taken:   # collisions are practically impossible
                taken.add(candidate)
                result.append(candidate)
        return result
    last = size - 129 if size > 256 else size - 1
    for offset in range(1, last + 1):
        if len(result) >= count:
            break
        candidate = str(net6.network_address + offset)
        if candidate not in taken:
            result.append(candidate)
    return result


def plan_ippool(cfg, rows):
    """Work out how vpn_ippool must change to match the pools.

    rows are the table's current (id, pool_name, family, address) tuples.
    Returns (delete_ids, inserts), inserts being (pool_name, family, address):
      - IPv4: exactly the pool's host addresses, minus its gateway;
      - IPv6 (pools with a cidr6): as many addresses as the pool has IPv4
        rows (every client needs an IPv4 address, so more could never be
        used); existing valid rows are kept, missing ones are random;
      - rows of removed pools, removed families, addresses outside the pool
        or on a gateway, and extra IPv6 rows are deleted.
    """
    wanted4 = {}
    for name, p in cfg["pools"].items():
        wanted4[name] = [str(h) for h in p["network"].hosts() if h != p["gateway"]]
    keep4 = {name: set() for name in cfg["pools"]}
    keep6 = {name: [] for name in cfg["pools"]}
    delete = []
    for row_id, pool_name, family, address in rows:
        p = cfg["pools"].get(pool_name)
        ok = False
        if p is not None and int(family) == 4:
            ok = address in wanted4[pool_name] and address not in keep4[pool_name]
            if ok:
                keep4[pool_name].add(address)
        elif p is not None and int(family) == 6 and p["network6"] is not None:
            try:
                a = ipaddress.IPv6Address(address)
            except ValueError:
                a = None
            ok = (a is not None and a in p["network6"]
                  and a not in (p["network6"].network_address, p["gateway6"])
                  and len(keep6[pool_name]) < len(wanted4[pool_name]))
            if ok:
                keep6[pool_name].append(address)
        if not ok:
            delete.append(row_id)
    inserts = []
    for name, p in cfg["pools"].items():
        inserts += [(name, 4, a) for a in wanted4[name] if a not in keep4[name]]
        if p["network6"] is not None:
            missing = len(wanted4[name]) - len(keep6[name])
            if missing > 0:
                inserts += [(name, 6, a) for a in
                            ipv6_addresses(p["network6"], p["gateway6"], missing, keep6[name])]
    return delete, inserts


def sql_connect(env, wait=None, user_var="SQL_OPENVPN_USER", password_var="SQL_OPENVPN_PASSWORD",
                default_user="vpn_openvpn"):
    """Connect to the pool database with the SQL_* settings from env.

    SQL_HOST (default mysql), SQL_PORT (3306), SQL_DATABASE (radius), and the
    account from user_var / password_var: by default OpenVPN's own
    (SQL_OPENVPN_USER, default vpn_openvpn; SQL_OPENVPN_PASSWORD, required).
    The pool admin tool passes the admin account's variables instead.
    Retries for up to `wait` seconds (SQL_WAIT, default 60) while the server
    is unreachable, e.g. still starting; then raises ConfigError, and the
    container exits so Docker restarts it.
    """
    import pymysql

    password = env.get(password_var)
    if not password:
        raise ConfigError(f"{password_var} is not set")
    wait = int(env.get("SQL_WAIT", "60")) if wait is None else wait
    deadline = time.monotonic() + wait
    while True:
        try:
            return pymysql.connect(
                host=env.get("SQL_HOST", "mysql"), port=int(env.get("SQL_PORT", "3306")),
                user=env.get(user_var) or default_user, password=password,
                database=env.get("SQL_DATABASE", "radius"), connect_timeout=5, autocommit=False)
        except pymysql.err.OperationalError as e:
            if time.monotonic() >= deadline:
                raise ConfigError(f"cannot connect to MySQL: {e}")
            print(f"sync-pools: waiting for MySQL: {e}", file=sys.stderr, flush=True)
            time.sleep(3)


def write_snapshot(raw, path=None):
    """Write the validated raw pool definitions to the snapshot file.

    Atomic (temp file + rename) and world-readable (0644): the hooks run as
    nobody, and the host's vpn-routes.sh reads it too. It holds no secrets.
    """
    path = path or POOLS_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump(raw, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def read_pools_raw(cur):
    """Read the pool tables with a DB-API cursor; return the raw definitions.

    The result is pools_from_rows()' format, not yet validated. Used by the
    startup sync and by the pool admin tool (vpn-pool.py), so both see the
    tables the same way.
    """
    cur.execute("SELECT pool_name, name, value FROM vpn_settings ORDER BY pool_name, name")
    setting_rows = cur.fetchall()
    cur.execute("SELECT name, cidr, gateway, cidr6, gateway6, redirect_gateway "
                "FROM vpn_pools ORDER BY name")
    cols = [d[0] for d in cur.description]
    pool_rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    cur.execute("SELECT pool_name, prefix FROM vpn_pool_routes ORDER BY id")
    route_rows = cur.fetchall()
    return pools_from_rows(setting_rows, pool_rows, route_rows)


def sync_pools(conn, path=None):
    """Read and validate the pool tables, write the snapshot, fill vpn_ippool.

    Runs in one transaction: either vpn_ippool matches the new pools and
    every address is free, or nothing changes. Returns the parsed config and
    a summary {"deleted", "inserted", "rows"}. Raises ConfigError (nothing
    written) if the pool tables are invalid.
    """
    with conn.cursor() as cur:
        raw = read_pools_raw(cur)
        cfg = parse_pools(raw)

        cur.execute("SELECT id, pool_name, family, address FROM vpn_ippool FOR UPDATE")
        rows = cur.fetchall()
        delete, inserts = plan_ippool(cfg, rows)
        for i in range(0, len(delete), 1000):
            chunk = delete[i:i + 1000]
            cur.execute("DELETE FROM vpn_ippool WHERE id IN (%s)" % ",".join(["%s"] * len(chunk)), chunk)
        for i in range(0, len(inserts), 1000):
            cur.executemany("INSERT INTO vpn_ippool (pool_name, family, address) VALUES (%s, %s, %s)",
                            inserts[i:i + 1000])
        # No session survives an OpenVPN restart: every address is free. One
        # second in the past, because sqlippool takes rows with
        # expiry_time < NOW().
        cur.execute("UPDATE vpn_ippool SET nas = '', pool_key = '', username = '', "
                    "expiry_time = NOW() - INTERVAL 1 SECOND")
        cur.execute("SELECT COUNT(*) FROM vpn_ippool")
        total = cur.fetchone()[0]
    write_snapshot(raw, path)
    conn.commit()
    return cfg, {"deleted": len(delete), "inserted": len(inserts), "rows": total}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def main(argv):
    """Command-line entry point; see the module docstring for the commands.

    Returns the process exit code: 0 ok, 1 configuration error, 2 usage error.
    """
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        if cmd == "sync-pools":
            conn = sql_connect(os.environ)
            try:
                cfg, stats = sync_pools(conn)
            finally:
                conn.close()
            print(f"sync-pools: {len(cfg['pools'])} pools -> {POOLS_FILE}; vpn_ippool: "
                  f"{stats['rows']} addresses ({stats['inserted']} added, {stats['deleted']} removed), all free")
        elif cmd == "check":
            cfg = load_pools()
            for name, p in cfg["pools"].items():
                print(f"pool {name}: {p['network']} gw {p['gateway']}"
                      + (f", {p['network6']} gw {p['gateway6']}" if p["network6"] else "")
                      + (", full tunnel" if p["redirect_gateway"] else ", split tunnel")
                      + f", dns {' '.join(p['dns'] + p['dns6']) or '-'}, domain {p['domain'] or '-'}")
        elif cmd == "server-args":
            # "<gw> <netmask>" of the first pool for --ifconfig, plus
            # "<gw6>/<len> <remote6>" of the first IPv6 pool for --ifconfig-ipv6.
            # OpenVPN needs these to bring up tun0; the other pools' gateways
            # are added by tun-up.sh. The IPv6 "remote" is only a formality in
            # server mode: the pool's subnet-router anycast address, which is
            # never handed out.
            cfg = load_pools()
            first4 = next(iter(cfg["pools"].values()))
            out = [str(first4["gateway"]), str(first4["network"].netmask)]
            first6 = next((p for p in cfg["pools"].values() if p["network6"] is not None), None)
            if first6:
                out += [f"{first6['gateway6']}/{first6['network6'].prefixlen}",
                        str(first6["network6"].network_address)]
            print(*out)
        elif cmd == "tun-addrs":
            # "<4|6> <address>/<len>" per line: every pool gateway tun0 needs.
            for version, addr in tun_addresses(load_pools()):
                print(version, addr)
        elif cmd == "write-settings":
            settings = settings_from_env(os.environ)
            path = os.path.join(RUN_DIR, "settings.json")
            # Created with mode 0600 from the start: the file holds the RADIUS secret.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(settings, f)
        elif cmd == "leases":
            print(json.dumps(list_leases(), indent=1))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
