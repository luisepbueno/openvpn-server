#!/usr/bin/python3
"""client-connect hook: assign the client an IP from its RADIUS group's pool.

OpenVPN calls this once per session, after auth.py accepted the login.

Input:
    argv[1]          dynamic config file that OpenVPN reads back after we exit
    common_name      the username (server.conf has username-as-common-name)
    trusted_ip / trusted_ip6 / trusted_port   client's public address
Output:
    argv[1] gets ifconfig-push and push lines (see vpnlib.build_client_config).
    exit 0 = let the client in, anything else = refuse it.

Because server.conf has no ifconfig-pool, this script is the only source of
client addresses: refusing here guarantees that users without a valid pool
never get on the network.
"""
import os
import sys
import time
import uuid

# Make vpnlib importable no matter what the current directory is.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402

NAME = "connect"


def main():
    """Allocate an address for the connecting client; return the exit code.

    Steps:
      1. pick up the RADIUS reply that auth.py saved for this ip:port
      2. map its Framed-Pool to a pool (or default_pool), else refuse
      3. lease a free IPv4 address in that pool, plus an IPv6 address if
         the pool has a cidr6
      4. write the client's config to argv[1]: addresses, pool routes plus
         RADIUS Framed-Route / Framed-IPv6-Route values, DNS, session timeout
      5. send Accounting-Start (failures are logged, never fatal)
    """
    env = os.environ
    out_file = sys.argv[1]
    username = env.get("common_name") or env.get("username") or ""
    peer = env.get("trusted_ip") or env.get("trusted_ip6") or "?"

    # No saved session means auth.py never accepted this ip:port, or the
    # acceptance is older than vpnlib.SESSION_MAX_AGE.
    session = vpnlib.pop_session(vpnlib.session_key(env, "trusted"))
    if session is None:
        vpnlib.log(NAME, f"refuse {username!r} from {peer}: no pending RADIUS authorization")
        return 1
    # Defence in depth: the saved session must belong to the same user.
    if session["username"] != username:
        vpnlib.log(NAME, f"refuse {username!r} from {peer}: username mismatch ({session['username']!r})")
        return 1

    cfg = vpnlib.load_pools()
    attrs = session["attrs"]
    framed_pool = vpnlib.first(attrs.get("Framed-Pool"))
    pool = vpnlib.resolve_pool(cfg, framed_pool)
    if pool is None:
        vpnlib.log(NAME, f"refuse {username!r}: Framed-Pool={framed_pool!r} unknown and no default_pool")
        return 1

    # Acct-Session-Id shared by Accounting-Start and -Stop; stored in the lease
    # so disconnect.py can reuse it.
    session_id = uuid.uuid4().hex[:16]
    meta = {
        "username": username,
        "peer": f"{peer}:{env.get('trusted_port', '')}",
        "session_id": session_id,
        "class": attrs.get("Class", []),
        "start": int(time.time()),
    }
    try:
        # ip6 is None for IPv4-only pools.
        ip, ip6 = vpnlib.allocate(cfg, pool, meta)
    except vpnlib.PoolExhausted as e:
        vpnlib.log(NAME, f"refuse {username!r}: {e}")
        return 1

    # If the config cannot be written the client is refused. OpenVPN still runs
    # client-disconnect, but without ifconfig_pool_remote_ip because no address
    # was pushed, so disconnect.py can't find this lease. Give it back here.
    try:
        with open(out_file, "w") as f:
            lines = vpnlib.build_client_config(
                cfg, pool, ip, attrs, warn=lambda msg: vpnlib.log(NAME, f"{username!r}: {msg}"), ip6=ip6)
            f.write("\n".join(lines) + "\n")
    except Exception:
        vpnlib.release(ip)
        raise

    vpnlib.log(NAME, f"{username!r} from {peer} -> pool {pool}, ip {ip}"
                     + (f", ipv6 {ip6}" if ip6 else "") + f", session {session_id}")

    try:
        vpnlib.accounting(vpnlib.load_settings(), "Start", username, session_id,
                          framed_ip=ip, framed_ip6=ip6, calling_station=peer, class_hex=meta["class"])
    except Exception as e:  # accounting must never block a login
        vpnlib.log(NAME, f"Accounting-Start failed for {username!r}: {e!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
