#!/usr/bin/python3
"""client-connect hook: give the client the addresses FreeRADIUS assigned.

OpenVPN calls this once per session, after auth.py accepted the login.
FreeRADIUS (sqlippool) already picked the addresses from the user's pool
during authentication; this script checks them against the pool snapshot and
pushes them with the pool's settings.

Input:
    argv[1]          dynamic config file that OpenVPN reads back after we exit
    common_name      the username (server.conf has username-as-common-name)
    trusted_ip / trusted_ip6 / trusted_port   client's public address
Output:
    argv[1] gets ifconfig-push and push lines (see vpnlib.build_client_config).
    exit 0 = let the client in, anything else = refuse it.

Everything here is local and fast; the only RADIUS traffic (accounting)
goes out from a background process, so this hook needs no deferral.

Because server.conf has no ifconfig-pool, this script is the only source of
client addresses: refusing here guarantees that users without a valid pool
or address never get on the network.
"""
import os
import sys
import time
import uuid

# Make vpnlib importable no matter what the current directory is.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402

NAME = "connect"


def free_radius_leases(username, session_id, port_id, peer, ip=None, ip6=None):
    """Send an Accounting-Stop so FreeRADIUS frees the session's addresses now.

    Used when the client is refused after FreeRADIUS assigned addresses;
    otherwise they would stay leased until the lease expires. Sent from a
    background process, so OpenVPN does not wait for RADIUS. Failures are
    only logged: the lease then expires on its own.
    """
    def send():
        """Send the Stop; log a failure."""
        try:
            vpnlib.accounting(vpnlib.load_settings(), "Stop", username, session_id,
                              framed_ip=ip, framed_ip6=ip6, calling_station=peer,
                              nas_port_id=port_id, stats={"bytes_received": 0, "bytes_sent": 0, "duration": 0})
        except Exception as e:
            vpnlib.log(NAME, f"Accounting-Stop (free addresses) failed for {username!r}: {e!r}")
    vpnlib.in_background(NAME, send)


def main():
    """Set up the connecting client; return the exit code.

    Steps:
      1. pick up the RADIUS reply that auth.py saved for this ip:port
      2. map its Framed-Pool to a pool in the snapshot, else refuse
      3. check the assigned Framed-IP-Address (mandatory) and
         Framed-IPv6-Address (dual-stack pools) against that pool
      4. register the session locally (refused if an address is in use)
      5. write the client's config to argv[1]: addresses, pool routes plus
         RADIUS Framed-Route / Framed-IPv6-Route values, DNS, session timeout
      6. send Accounting-Start from a background process (failures are
         logged, never fatal)
    Refusals after step 2 also send an Accounting-Stop, which frees the
    addresses in vpn_ippool at once.
    """
    env = os.environ
    out_file = sys.argv[1]
    username = env.get("common_name") or env.get("username") or ""
    peer = env.get("trusted_ip") or env.get("trusted_ip6") or "?"
    port_id = vpnlib.port_id(env, "trusted")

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

    # Acct-Session-Id shared by Accounting-Start and -Stop; stored in the
    # session registry so disconnect.py can reuse it.
    session_id = uuid.uuid4().hex[:16]
    cfg = vpnlib.load_pools()
    attrs = session["attrs"]
    framed_pool = vpnlib.first(attrs.get("Framed-Pool"))
    pool = vpnlib.resolve_pool(cfg, framed_pool)
    if pool is None:
        vpnlib.log(NAME, f"refuse {username!r}: Framed-Pool={framed_pool!r} is not a defined pool")
        if attrs.get("Framed-IP-Address") or attrs.get("Framed-IPv6-Address"):
            free_radius_leases(username, session_id, port_id, peer)
        return 1

    def warn(msg):
        """Log a non-fatal problem with this client's RADIUS reply."""
        vpnlib.log(NAME, f"{username!r}: {msg}")

    try:
        # ip6 is None for IPv4-only pools.
        ip, ip6 = vpnlib.assigned_addresses(cfg, pool, attrs, warn=warn)
    except vpnlib.ConfigError as e:
        vpnlib.log(NAME, f"refuse {username!r}: {e}")
        free_radius_leases(username, session_id, port_id, peer)
        return 1

    meta = {
        "username": username,
        "peer": f"{peer}:{env.get('trusted_port', '')}",
        "port_id": port_id,
        "session_id": session_id,
        "class": attrs.get("Class", []),
        "start": int(time.time()),
    }
    try:
        vpnlib.register(pool, ip, ip6, meta)
    except vpnlib.AddressConflict as e:
        vpnlib.log(NAME, f"refuse {username!r}: {e}")
        # Not freed in vpn_ippool: the address belongs to the other session.
        return 1

    # If the config cannot be written the client is refused. OpenVPN still runs
    # client-disconnect, but without ifconfig_pool_remote_ip because no address
    # was pushed, so disconnect.py can't find this session. Clean up here.
    try:
        with open(out_file, "w") as f:
            lines = vpnlib.build_client_config(cfg, pool, ip, attrs, warn=warn, ip6=ip6)
            f.write("\n".join(lines) + "\n")
    except Exception:
        vpnlib.release(ip)
        free_radius_leases(username, session_id, port_id, peer, ip, ip6)
        raise

    vpnlib.log(NAME, f"{username!r} from {peer} -> pool {pool}, ip {ip}"
                     + (f", ipv6 {ip6}" if ip6 else "") + f", session {session_id}")

    def start():
        """Send Accounting-Start; a failure is only logged (never blocks a login)."""
        try:
            vpnlib.accounting(vpnlib.load_settings(), "Start", username, session_id,
                              framed_ip=ip, framed_ip6=ip6, calling_station=peer, class_hex=meta["class"],
                              nas_port_id=port_id)
        except Exception as e:
            vpnlib.log(NAME, f"Accounting-Start failed for {username!r}: {e!r}")
    # In the background: OpenVPN would otherwise wait for RADIUS, with every
    # tunnel stalled (see auth.py).
    vpnlib.in_background(NAME, start)
    return 0


if __name__ == "__main__":
    sys.exit(main())
