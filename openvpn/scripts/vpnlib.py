#!/usr/bin/python3
"""Shared helpers for the OpenVPN hook scripts.

The hook scripts (auth.py, connect.py, disconnect.py) are deliberately thin;
all real logic lives here so it can be unit-tested without OpenVPN or RADIUS:

- pools.json loading/validation
- IP lease store (JSON file guarded by an flock, keyed by the VPN IPv4
  address; the session's IPv6 address is stored in the same lease)
- hand-off of RADIUS reply attributes from auth -> client-connect
- RADIUS authentication / accounting (pyrad, imported lazily)

Login flow and where each piece is used:

    auth.py        authenticate()  -> save_session()
    connect.py     pop_session()   -> resolve_pool() -> allocate()
                   -> build_client_config() -> accounting("Start")
    disconnect.py  release()       -> accounting("Stop")

CLI (used by entrypoint.sh and for troubleshooting):
    vpnlib.py check            validate pools.json
    vpnlib.py server-args      print "<gateway> <netmask> [<gateway6>/<len> <remote6> [<supernet6>]]"
                               for --ifconfig / --ifconfig-ipv6 / --route-ipv6
    vpnlib.py write-settings   write RADIUS settings from env to settings.json
    vpnlib.py leases           print the current IP leases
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
POOLS_FILE = os.environ.get("VPN_POOLS_FILE", "/etc/openvpn/pools.json")
RUN_DIR = os.environ.get("VPN_RUN_DIR", "/run/openvpn")
DICTIONARY = os.environ.get("VPN_RADIUS_DICT", "/etc/openvpn/radius/dictionary")

# How long (seconds) an Access-Accept saved by auth.py stays valid while it
# waits for client-connect. Older entries are treated as missing and pruned.
SESSION_MAX_AGE = 300


class ConfigError(Exception):
    """pools.json or the RADIUS settings are missing or invalid."""


class PoolExhausted(Exception):
    """Every address in the requested pool is already leased."""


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
    """Load and validate pools.json; return the parsed configuration.

    Validation is strict because a bad pool definition could hand out
    overlapping or unreachable addresses. Checks performed:
      - supernet is a valid IPv4 network and the gateway lies inside it
        (gateway defaults to the first host of the supernet)
      - the same for supernet6 / gateway6 when IPv6 is configured
      - pool names are simple identifiers (they are used as RADIUS values
        and in log text)
      - every pool lies inside the supernet, does not contain the gateway and
        does not overlap another pool; the same for cidr6 against supernet6
        (a pool's cidr6 is optional: pools without it are IPv4-only)
      - push_routes / dns entries parse as networks / addresses; IPv6 ones
        are only allowed in pools that have a cidr6
      - domain is a valid DNS name
      - the top-level "dns" and "domain" are the defaults for every pool; a
        pool's own "dns" / "domain" key replaces them (an empty list or null
        means none). Top-level IPv6 resolvers are left out for IPv4-only
        pools, which could not reach them.
      - default_pool refers to a defined pool
      - the removed "allow" / "peers" keys are not used (see below)

    Traffic policy is enforced by the upstream firewall (OPNsense), which sees
    the clients' real addresses because VPN traffic is routed, not NATed. The
    container only enforces client isolation. Configs that still contain the
    old per-pool "allow" / "peers" filtering keys are rejected rather than
    silently ignored, so nobody believes a filter is active when it isn't.

    Returns a dict:
        {"supernet": IPv4Network, "gateway": IPv4Address,
         "supernet6": IPv6Network | None, "gateway6": IPv6Address | None,
         "default_pool": str | None,
         "pools": {name: {"network", "network6", "push_routes",
                          "push_routes6", "dns", "dns6", "domain",
                          "redirect_gateway"}}}

    Raises ConfigError with a human-readable message on any problem.
    """
    path = path or POOLS_FILE
    try:
        with open(path) as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read {path}: {e}")

    if "supernet" not in raw:
        raise ConfigError("invalid supernet: missing")
    supernet = _network(raw["supernet"], 4, "invalid supernet")
    try:
        gateway = ipaddress.IPv4Address(raw.get("gateway") or next(supernet.hosts()))
    except ValueError as e:
        raise ConfigError(f"invalid gateway: {e}")
    if gateway not in supernet:
        raise ConfigError(f"gateway {gateway} is outside supernet {supernet}")

    # IPv6 is optional: without supernet6 the VPN is IPv4-only.
    supernet6 = gateway6 = None
    if raw.get("supernet6"):
        supernet6 = _network(raw["supernet6"], 6, "invalid supernet6")
        try:
            gateway6 = ipaddress.IPv6Address(raw.get("gateway6") or supernet6.network_address + 1)
        except ValueError as e:
            raise ConfigError(f"invalid gateway6: {e}")
        if gateway6 not in supernet6:
            raise ConfigError(f"gateway6 {gateway6} is outside supernet6 {supernet6}")

    # Resolvers and search domain pushed to every pool that doesn't set its own.
    default_dns, default_dns6 = _parse_dns(raw.get("dns", []), "dns")
    default_domain = _parse_domain(raw.get("domain"), "domain")

    pools = {}
    for name, p in (raw.get("pools") or {}).items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            raise ConfigError(f"invalid pool name {name!r}")
        for removed in ("allow", "peers"):
            if removed in p:
                raise ConfigError(f"pool {name}: {removed!r} is no longer supported; traffic "
                                  f"policy belongs on the upstream firewall (remove the key)")

        if "cidr" not in p:
            raise ConfigError(f"pool {name}: invalid cidr: missing")
        net = _network(p["cidr"], 4, f"pool {name}: invalid cidr")
        if not net.subnet_of(supernet):
            raise ConfigError(f"pool {name}: {net} is not inside supernet {supernet}")
        if gateway in net:
            raise ConfigError(f"pool {name}: {net} contains the gateway {gateway}")

        net6 = None
        if p.get("cidr6"):
            if supernet6 is None:
                raise ConfigError(f"pool {name}: cidr6 needs a top-level supernet6")
            net6 = _network(p["cidr6"], 6, f"pool {name}: invalid cidr6")
            if not net6.subnet_of(supernet6):
                raise ConfigError(f"pool {name}: {net6} is not inside supernet6 {supernet6}")
            # OpenVPN accepts IPv6 prefix lengths /64../124 on a tun device.
            if net6.prefixlen > 124:
                raise ConfigError(f"pool {name}: {net6} is too small (at most /124)")
            # gateway6 + 1 is the server's ifconfig-ipv6 "remote" address.
            for reserved in (gateway6, gateway6 + 1):
                if reserved in net6:
                    raise ConfigError(f"pool {name}: {net6} contains the reserved address {reserved}")

        for other_name, other in pools.items():
            if net.overlaps(other["network"]):
                raise ConfigError(f"pool {name}: {net} overlaps pool {other_name}")
            if net6 and other["network6"] and net6.overlaps(other["network6"]):
                raise ConfigError(f"pool {name}: {net6} overlaps pool {other_name}")

        # Routes and DNS servers may mix IPv4 and IPv6 entries.
        routes, routes6 = [], []
        try:
            for c in p.get("push_routes", []):
                r = ipaddress.ip_network(c)
                (routes if r.version == 4 else routes6).append(r)
        except ValueError as e:
            raise ConfigError(f"pool {name}: {e}")
        if "dns" in p:
            dns, dns6 = _parse_dns(p["dns"] or [], f"pool {name}")
        else:
            # Inherited resolvers: IPv6 ones only if the pool has IPv6.
            dns, dns6 = list(default_dns), list(default_dns6) if net6 else []
        if (routes6 or dns6) and net6 is None:
            raise ConfigError(f"pool {name}: IPv6 routes or DNS servers need a cidr6")
        domain = (_parse_domain(p["domain"], f"pool {name}") if "domain" in p
                  else default_domain)

        pools[name] = {
            "network": net,
            "network6": net6,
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
        raise ConfigError("no pools defined")

    default = raw.get("default_pool")
    if default is not None and default not in pools:
        raise ConfigError(f"default_pool {default!r} is not a defined pool")

    return {"supernet": supernet, "gateway": gateway,
            "supernet6": supernet6, "gateway6": gateway6,
            "default_pool": default, "pools": pools}


def resolve_pool(cfg, framed_pool):
    """Map a RADIUS Framed-Pool value to the pool name to allocate from.

    Returns framed_pool if it names a defined pool; otherwise falls back to
    cfg["default_pool"], which may be None. None means "refuse the client"
    (fail-closed: users without a valid group never get an address).
    The same pool supplies both the IPv4 and (if configured) IPv6 address.
    """
    if framed_pool and framed_pool in cfg["pools"]:
        return framed_pool
    return cfg["default_pool"]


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
      - overlap the VPN supernet of their family: those addresses are on-link
        already, and pushing them could break the client's route to the gateway;
      - are IPv6 while the pool has no cidr6: the client would have no IPv6
        address in the tunnel to use them with.
    A bad route never refuses the login; the client just doesn't get it.
    """
    pool = cfg["pools"][pool_name]
    result = {4: list(pool["push_routes"]), 6: list(pool["push_routes6"])}
    for attr, version, supernet in (("Framed-Route", 4, cfg["supernet"]),
                                    ("Framed-IPv6-Route", 6, cfg["supernet6"])):
        for value in attrs.get(attr, []):
            try:
                net = parse_framed_route(value, version)
            except ValueError as e:
                reason = f"invalid ({e})"
            else:
                if version == 6 and pool["network6"] is None:
                    reason = "the pool has no IPv6 (cidr6)"
                elif net.prefixlen == 0:
                    reason = "default route; use redirect_gateway in pools.json instead"
                elif supernet is not None and net.overlaps(supernet):
                    reason = f"overlaps the VPN supernet {supernet}"
                else:
                    if net not in result[version]:
                        result[version].append(net)
                    continue
            if warn:
                warn(f"ignoring {attr} {value!r}: {reason}")
    return result[4], result[6]


def ipv6_netbits(net):
    """Prefix length to put on a tun device for an address in net.

    OpenVPN only accepts IPv6 prefix lengths from /64 to /124 in
    --ifconfig-ipv6 (and in pushed ifconfig-ipv6), so a larger supernet6 such
    as a /48 can't be on-link the way the IPv4 /16 is. The prefix length is
    clamped into that range; what lies outside it is reached through an
    explicit route-ipv6 instead (see build_client_config and server-args).
    """
    return min(max(net.prefixlen, 64), 124)


def build_client_config(cfg, pool_name, ip, attrs, warn=None, ip6=None):
    """Build the lines client-connect writes to OpenVPN's dynamic config file.

    - ifconfig-push uses the *supernet* netmask (not the pool's /24) so the
      client always has an on-link route to the gateway, whatever pool it is
      in. For IPv6 (when the client got an address, ip6) that is not
      possible beyond a /64 (see ipv6_netbits): ifconfig-ipv6-push uses the
      pool's prefix length, and a route-ipv6 for supernet6 reaches the
      gateway.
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
    lines = [f"ifconfig-push {ip} {cfg['supernet'].netmask}"]
    if ip6:
        bits = ipv6_netbits(pool["network6"])
        lines.append(f"ifconfig-ipv6-push {ip6}/{bits} {cfg['gateway6']}")
        if cfg["supernet6"].prefixlen < bits:
            lines.append(f'push "route-ipv6 {cfg["supernet6"]}"')
    if pool["redirect_gateway"]:
        lines.append('push "redirect-gateway def1 ipv6 bypass-dhcp"')
        if not ip6:
            lines.append('push "block-ipv6"')
    routes4, routes6 = client_routes(cfg, pool_name, attrs, warn)
    if not pool["redirect_gateway"]:
        routes4 += _resolver_routes(pool["dns"], cfg["supernet"], routes4)
        if ip6:
            routes6 += _resolver_routes(pool["dns6"], cfg["supernet6"], routes6)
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


def _resolver_routes(resolvers, supernet, routes):
    """Host routes for resolvers not already reached through the tunnel.

    A resolver inside the VPN supernet is on-link, and one inside a pushed
    route is covered by it; every other one gets a /32 (or /128).
    """
    extra = []
    for d in resolvers:
        addr = ipaddress.ip_address(d)
        if (supernet is not None and addr in supernet) or any(addr in r for r in routes):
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
# Lease store: {"10.8.1.1": {"pool": ..., "ipv6": "2001:db8:8:1::a3f1", ...}}
#
# One JSON file shared by all hook invocations. OpenVPN may run several hook
# scripts at nearly the same time, so every read-modify-write happens under an
# exclusive flock on a separate lock file. Each session has one lease, keyed
# by its IPv4 address; its IPv6 address (if any) is stored inside it, so a
# disconnect always frees both.
# --------------------------------------------------------------------------
@contextlib.contextmanager
def _leases(run_dir=None):
    """Context manager giving exclusive, read-modify-write access to the leases.

    Yields the lease dict (VPN IPv4 address -> lease metadata). On normal exit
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


# Prefixes with at most this many addresses are scanned in order; larger ones
# (e.g. a /64) get random addresses.
_SEQUENTIAL_LIMIT = 4096


def _pick_ipv6(net, used):
    """Choose a free IPv6 address in net, independently of the IPv4 address.

    Large prefixes (a /64 has 2^64 addresses) get a random interface ID, so
    addresses are unique per session and not guessable. Small prefixes are
    scanned in order. Never returns the subnet-router anycast address (the
    prefix's first address) or the reserved anycast range at the top of the
    prefix (RFC 2526, last 128 addresses). Returns None when nothing is free.
    """
    size = net.num_addresses
    if size > _SEQUENTIAL_LIMIT:
        for _ in range(100):  # collisions are practically impossible
            candidate = str(net.network_address + 1 + secrets.randbelow(size - 129))
            if candidate not in used:
                return candidate
        return None
    last = size - 129 if size > 256 else size - 1
    for offset in range(1, last + 1):
        candidate = str(net.network_address + offset)
        if candidate not in used:
            return candidate
    return None


def allocate(cfg, pool_name, meta, run_dir=None):
    """Lease addresses for a new session and return (ipv4, ipv6_or_None).

    IPv4: the lowest free address of the pool (the network and broadcast
    addresses are never handed out; ipaddress.hosts() skips them).
    IPv6: only for pools with a cidr6, chosen independently by _pick_ipv6.
    meta (username, session id, ...) is stored with the lease so disconnect.py
    can send accounting for it later.
    Raises PoolExhausted when either family has no free address left; then
    nothing is leased.
    """
    pool = cfg["pools"][pool_name]
    net, net6 = pool["network"], pool["network6"]
    with _leases(run_dir) as leases:
        ip = next((str(h) for h in net.hosts() if str(h) not in leases), None)
        if ip is None:
            raise PoolExhausted(f"pool {pool_name} ({net}) has no free addresses")
        ip6 = None
        if net6 is not None:
            ip6 = _pick_ipv6(net6, {l.get("ipv6") for l in leases.values()})
            if ip6 is None:
                raise PoolExhausted(f"pool {pool_name} ({net6}) has no free IPv6 addresses")
        leases[ip] = {"pool": pool_name, "ipv6": ip6, **meta}
        return ip, ip6


def release(ip, run_dir=None):
    """Free the lease for a VPN IP. Returns its metadata, or None if not leased."""
    with _leases(run_dir) as leases:
        return leases.pop(ip, None)


def list_leases(run_dir=None):
    """Return a snapshot copy of all current leases (for the CLI and tests)."""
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
# RADIUS
# --------------------------------------------------------------------------
def settings_from_env(env):
    """Build the RADIUS settings dict from container environment variables.

    Called once by entrypoint.sh (`vpnlib.py write-settings`); the result is
    saved to settings.json because hook scripts do not see the container env.
    RADIUS_SECRET is mandatory; everything else has a default.
    """
    secret = env.get("RADIUS_SECRET")
    if not secret:
        raise ConfigError("RADIUS_SECRET is not set")
    return {
        "server": env.get("RADIUS_SERVER", "freeradius"),
        "auth_port": int(env.get("RADIUS_AUTH_PORT", "1812")),
        "acct_port": int(env.get("RADIUS_ACCT_PORT", "1813")),
        "secret": secret,
        "timeout": int(env.get("RADIUS_TIMEOUT", "3")),
        "retries": int(env.get("RADIUS_RETRIES", "2")),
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


def authenticate(settings, username, password, calling_station=None):
    """Send an Access-Request (PAP) and return (accepted, attrs).

    calling_station is the client's public IP, sent as Calling-Station-Id so
    RADIUS policies and logs can see where the login came from.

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
    _add_msg_auth(settings, req)

    reply = c.SendPacket(req)
    attrs = {}
    for k in reply.keys():
        if not isinstance(k, str) or k == "Message-Authenticator":
            continue  # unknown/vendor attributes are ignored
        attrs[k] = [v.hex() if isinstance(v, bytes) else v for v in reply[k]]
    return reply.code == pyrad.packet.AccessAccept, attrs


def accounting(settings, status, username, session_id, framed_ip=None,
               calling_station=None, class_hex=(), stats=None, framed_ip6=None):
    """Send an Accounting-Request.

    status      'Start' (from connect.py) or 'Stop' (from disconnect.py)
    session_id  Acct-Session-Id; Start and Stop of one session must match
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
# CLI
# --------------------------------------------------------------------------
def main(argv):
    """Command-line entry point; see the module docstring for the commands.

    Returns the process exit code: 0 ok, 1 configuration error, 2 usage error.
    """
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        if cmd == "check":
            cfg = load_pools()
            for name, p in cfg["pools"].items():
                print(f"pool {name}: {p['network']}" + (f", {p['network6']}" if p["network6"] else "")
                      + (", full tunnel" if p["redirect_gateway"] else ", split tunnel")
                      + f", dns {' '.join(p['dns'] + p['dns6']) or '-'}, domain {p['domain'] or '-'}")
            print(f"gateway {cfg['gateway']}/{cfg['supernet'].prefixlen}"
                  + (f", gateway6 {cfg['gateway6']}/{cfg['supernet6'].prefixlen}" if cfg["supernet6"] else "")
                  + f", default_pool={cfg['default_pool']}")
        elif cmd == "server-args":
            # "<gw> <netmask>" for --ifconfig, plus "<gw6>/<len> <remote6>" for
            # --ifconfig-ipv6 when IPv6 is configured, plus "<supernet6>" for
            # --route-ipv6 when the supernet is larger than what can be put
            # on tun0 (see ipv6_netbits). The remote address (gateway6 + 1)
            # is only a formality of the option in server mode; load_pools
            # keeps it out of every pool.
            cfg = load_pools()
            out = [str(cfg["gateway"]), str(cfg["supernet"].netmask)]
            if cfg["supernet6"]:
                bits = ipv6_netbits(cfg["supernet6"])
                out += [f"{cfg['gateway6']}/{bits}", str(cfg["gateway6"] + 1)]
                if cfg["supernet6"].prefixlen < bits:
                    out.append(str(cfg["supernet6"]))
            print(*out)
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
