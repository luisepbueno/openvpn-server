#!/usr/bin/python3
"""Shared helpers for the OpenVPN hook scripts.

The hook scripts (auth.py, connect.py, disconnect.py) are deliberately thin;
all real logic lives here so it can be unit-tested without OpenVPN or RADIUS:

- pools.json loading/validation
- IP lease store (JSON file guarded by an flock, keyed by VPN IP)
- hand-off of RADIUS reply attributes from auth -> client-connect
- RADIUS authentication / accounting (pyrad, imported lazily)

Login flow and where each piece is used:

    auth.py        authenticate()  -> save_session()
    connect.py     pop_session()   -> resolve_pool() -> allocate()
                   -> build_client_config() -> accounting("Start")
    disconnect.py  release()       -> accounting("Stop")

CLI (used by entrypoint.sh and for troubleshooting):
    vpnlib.py check            validate pools.json
    vpnlib.py server-args      print "<gateway> <netmask>" for --ifconfig
    vpnlib.py write-settings   write RADIUS settings from env to settings.json
    vpnlib.py leases           print the current IP leases
"""
import contextlib
import fcntl
import ipaddress
import json
import os
import re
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
def load_pools(path=None):
    """Load and validate pools.json; return the parsed configuration.

    Validation is strict because a bad pool definition could hand out
    overlapping or unreachable addresses. Checks performed:
      - supernet is a valid IPv4 network and the gateway lies inside it
        (gateway defaults to the first host of the supernet)
      - pool names are simple identifiers (they are used as RADIUS values
        and in log text)
      - every pool lies inside the supernet, does not contain the gateway and
        does not overlap another pool
      - push_routes / dns entries parse as networks / addresses
      - default_pool refers to a defined pool
      - the removed "allow" / "peers" keys are not used (see below)

    Traffic policy is enforced by the upstream firewall (OPNsense), which sees
    the clients' real addresses because VPN traffic is routed, not NATed. The
    container only enforces client isolation. Configs that still contain the
    old per-pool "allow" / "peers" filtering keys are rejected rather than
    silently ignored, so nobody believes a filter is active when it isn't.

    Returns a dict:
        {"supernet": IPv4Network, "gateway": IPv4Address,
         "default_pool": str | None,
         "pools": {name: {"network", "push_routes", "dns", "redirect_gateway"}}}

    Raises ConfigError with a human-readable message on any problem.
    """
    path = path or POOLS_FILE
    try:
        with open(path) as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read {path}: {e}")

    try:
        supernet = ipaddress.IPv4Network(raw["supernet"])
    except (KeyError, ValueError) as e:
        raise ConfigError(f"invalid supernet: {e}")
    try:
        gateway = ipaddress.IPv4Address(raw.get("gateway") or next(supernet.hosts()))
    except ValueError as e:
        raise ConfigError(f"invalid gateway: {e}")
    if gateway not in supernet:
        raise ConfigError(f"gateway {gateway} is outside supernet {supernet}")

    pools = {}
    for name, p in (raw.get("pools") or {}).items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            raise ConfigError(f"invalid pool name {name!r}")
        try:
            net = ipaddress.IPv4Network(p["cidr"])
        except (KeyError, ValueError) as e:
            raise ConfigError(f"pool {name}: invalid cidr: {e}")
        if not net.subnet_of(supernet):
            raise ConfigError(f"pool {name}: {net} is not inside supernet {supernet}")
        if gateway in net:
            raise ConfigError(f"pool {name}: {net} contains the gateway {gateway}")
        for other_name, other in pools.items():
            if net.overlaps(other["network"]):
                raise ConfigError(f"pool {name}: {net} overlaps pool {other_name}")
        for removed in ("allow", "peers"):
            if removed in p:
                raise ConfigError(f"pool {name}: {removed!r} is no longer supported; traffic "
                                  f"policy belongs on the upstream firewall (remove the key)")
        try:
            # push_routes: kept as networks, build_client_config needs address + mask
            routes = [ipaddress.IPv4Network(c) for c in p.get("push_routes", [])]
            dns = [str(ipaddress.IPv4Address(d)) for d in p.get("dns", [])]
        except ValueError as e:
            raise ConfigError(f"pool {name}: {e}")
        pools[name] = {
            "network": net,
            "push_routes": routes,
            "dns": dns,
            "redirect_gateway": bool(p.get("redirect_gateway", False)),
        }

    if not pools:
        raise ConfigError("no pools defined")

    default = raw.get("default_pool")
    if default is not None and default not in pools:
        raise ConfigError(f"default_pool {default!r} is not a defined pool")

    return {"supernet": supernet, "gateway": gateway, "default_pool": default, "pools": pools}


def resolve_pool(cfg, framed_pool):
    """Map a RADIUS Framed-Pool value to the pool name to allocate from.

    Returns framed_pool if it names a defined pool; otherwise falls back to
    cfg["default_pool"], which may be None. None means "refuse the client"
    (fail-closed: users without a valid group never get an address).
    """
    if framed_pool and framed_pool in cfg["pools"]:
        return framed_pool
    return cfg["default_pool"]


def parse_framed_route(value):
    """Parse a RADIUS Framed-Route value and return its destination network.

    RFC 2865 format: "<prefix>[/<len>] [<gateway> [<metric> ...]]", e.g.
    "10.255.255.1/32 0.0.0.0 1". Only the destination is used: the route
    always points into the tunnel, so the gateway and metrics are ignored.
    A prefix without a length is a host route (/32). Host bits are masked
    off ("10.1.2.3/24" -> 10.1.2.0/24) instead of being rejected, because
    RADIUS servers commonly send routes that way.

    Raises ValueError for anything that is not an IPv4 prefix.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("empty Framed-Route")
    dest = value.split()[0]
    if "/" not in dest:
        dest += "/32"
    return ipaddress.IPv4Network(dest, strict=False)


def client_routes(cfg, pool_name, attrs, warn=None):
    """Return the routes to push to a client: pool routes + RADIUS routes.

    Combines the pool's "push_routes" from pools.json with every RADIUS
    Framed-Route the user received, without duplicates, in that order.
    RADIUS routes are skipped (and reported through warn(msg)) when they:
      - can't be parsed;
      - are a default route (0.0.0.0/0): full tunneling is the pool's
        "redirect_gateway" setting, and a plain default route would also
        steal the route to the VPN server itself;
      - overlap the VPN supernet: those addresses are on-link already, and
        pushing them could break the client's route to the gateway.
    A bad route never refuses the login; the client just doesn't get it.
    """
    routes = list(cfg["pools"][pool_name]["push_routes"])
    for value in attrs.get("Framed-Route", []):
        try:
            net = parse_framed_route(value)
        except ValueError as e:
            reason = f"invalid ({e})"
        else:
            if net.prefixlen == 0:
                reason = "default route; use redirect_gateway in pools.json instead"
            elif net.overlaps(cfg["supernet"]):
                reason = f"overlaps the VPN supernet {cfg['supernet']}"
            else:
                if net not in routes:
                    routes.append(net)
                continue
        if warn:
            warn(f"ignoring Framed-Route {value!r}: {reason}")
    return routes


def build_client_config(cfg, pool_name, ip, attrs, warn=None):
    """Build the lines client-connect writes to OpenVPN's dynamic config file.

    - ifconfig-push uses the *supernet* netmask (not the pool's /24) so the
      client always has an on-link route to the gateway, whatever pool it is in.
    - redirect-gateway and DNS pushes come from the pool's settings.
    - Routes are the pool's push_routes plus the user's RADIUS Framed-Route
      values (see client_routes; warn receives messages about skipped ones).
    - A RADIUS Session-Timeout becomes OpenVPN's per-client session-timeout,
      which disconnects the client after that many seconds.

    attrs is the RADIUS reply attribute dict produced by authenticate().
    Returns a list of config lines (without trailing newlines).
    """
    pool = cfg["pools"][pool_name]
    lines = [f"ifconfig-push {ip} {cfg['supernet'].netmask}"]
    if pool["redirect_gateway"]:
        lines.append('push "redirect-gateway def1 bypass-dhcp"')
    for net in client_routes(cfg, pool_name, attrs, warn):
        lines.append(f'push "route {net.network_address} {net.netmask}"')
    for d in pool["dns"]:
        lines.append(f'push "dhcp-option DNS {d}"')
    timeout = first(attrs.get("Session-Timeout"))
    if timeout:
        lines.append(f"session-timeout {int(timeout)}")
    return lines


def first(values):
    """Return the first element of a RADIUS attribute value list, or None.

    RADIUS attributes may repeat, so authenticate() stores every attribute
    as a list; most callers only care about the first value.
    """
    return values[0] if values else None


# --------------------------------------------------------------------------
# Lease store: {"10.8.1.1": {"pool": ..., "username": ..., ...}}
#
# One JSON file shared by all hook invocations. OpenVPN may run several hook
# scripts at nearly the same time, so every read-modify-write happens under an
# exclusive flock on a separate lock file.
# --------------------------------------------------------------------------
@contextlib.contextmanager
def _leases(run_dir=None):
    """Context manager giving exclusive, read-modify-write access to the leases.

    Yields the lease dict (VPN IP -> lease metadata). On normal exit of the
    `with` block the dict is written back atomically (temp file + rename, so a
    crash never leaves a half-written file). If the block raises, nothing is
    written, so a failed operation leaves the store unchanged.
    The lock is released when the lock file is closed.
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


def allocate(cfg, pool_name, meta, run_dir=None):
    """Lease the lowest free address of a pool and return it as a string.

    meta (username, session id, ...) is stored with the lease so disconnect.py
    can send accounting for it later. The network and broadcast addresses are
    never handed out (ipaddress.hosts() skips them).
    Raises PoolExhausted when every host address is taken.
    """
    net = cfg["pools"][pool_name]["network"]
    with _leases(run_dir) as leases:
        for host in net.hosts():
            ip = str(host)
            if ip not in leases:
                leases[ip] = {"pool": pool_name, **meta}
                return ip
    raise PoolExhausted(f"pool {pool_name} ({net}) has no free addresses")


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
               calling_station=None, class_hex=(), stats=None):
    """Send an Accounting-Request.

    status      'Start' (from connect.py) or 'Stop' (from disconnect.py)
    session_id  Acct-Session-Id; Start and Stop of one session must match
    framed_ip   VPN address assigned to the client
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
                print(f"pool {name}: {p['network']}")
            print(f"gateway {cfg['gateway']}/{cfg['supernet'].prefixlen}, default_pool={cfg['default_pool']}")
        elif cmd == "server-args":
            cfg = load_pools()
            print(cfg["gateway"], cfg["supernet"].netmask)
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
