#!/usr/bin/python3
"""client-disconnect hook: forget the session and send Accounting-Stop.

The Accounting-Stop also makes FreeRADIUS free the session's addresses in
vpn_ippool (it finds them by User-Name + NAS-Port-Id).

OpenVPN calls this when a session ends: the client quit, a ping timeout, a
session-timeout, or a newer login of the same user replaced it. It is also
called for clients that connect.py refused. Those have no VPN address, so
there is nothing to release (connect.py already freed their addresses).

Input (environment set by OpenVPN):
    ifconfig_pool_remote_ip   VPN address of the client (the registry key)
    common_name               the username
    bytes_received / bytes_sent / time_duration   session statistics
The exit code is ignored by OpenVPN; this script always returns 0.
"""
import os
import sys

# Make vpnlib importable no matter what the current directory is.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402

NAME = "disconnect"


def main():
    """Forget the disconnecting client's session and report it.

    Steps:
      1. find and remove the session by the client's VPN IPv4 address (its
         IPv6 address is stored in the same entry)
      2. log the session statistics
      3. send Accounting-Stop with the session id and Class saved at connect
         time, from a background process (failures are logged, never fatal)
    """
    env = os.environ
    # OpenVPN sets ifconfig_pool_remote_ip for any client that has a VPN
    # address, including addresses set with ifconfig-push (not only pools).
    ip = env.get("ifconfig_pool_remote_ip")
    username = env.get("common_name") or env.get("username") or ""
    if not ip:
        vpnlib.log(NAME, f"{username!r}: no VPN address in environment, nothing to release")
        return 0

    lease = vpnlib.release(ip)
    if lease is None:
        vpnlib.log(NAME, f"{username!r}: no lease for {ip}")
        return 0
    # Should never happen; logged so an inconsistency would be visible.
    if lease.get("username") != username:
        vpnlib.log(NAME, f"warning: lease {ip} belonged to {lease.get('username')!r}, released by {username!r}")

    stats = {
        "bytes_received": int(env.get("bytes_received", 0)),
        "bytes_sent": int(env.get("bytes_sent", 0)),
        "duration": int(env.get("time_duration", 0)),
    }
    vpnlib.log(NAME, f"{username!r} released {ip}"
                     + (f" and {lease['ipv6']}" if lease.get("ipv6") else "") + f" (pool {lease.get('pool')}), "
                     f"rx={stats['bytes_received']} tx={stats['bytes_sent']} t={stats['duration']}s")
    peer = env.get("trusted_ip") or env.get("trusted_ip6")
    port_id = lease.get("port_id") or vpnlib.port_id(env, "trusted")

    def stop():
        """Send Accounting-Stop; a failure is only logged."""
        try:
            # The username and session id stored in the lease, so Stop
            # matches the Start that connect.py sent.
            vpnlib.accounting(vpnlib.load_settings(), "Stop", lease["username"], lease["session_id"],
                              framed_ip=ip, framed_ip6=lease.get("ipv6"), calling_station=peer,
                              class_hex=lease.get("class", []), stats=stats, nas_port_id=port_id)
        except Exception as e:
            vpnlib.log(NAME, f"Accounting-Stop failed for {username!r}: {e!r}")
    # In the background, so OpenVPN does not wait for RADIUS (see auth.py).
    vpnlib.in_background(NAME, stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
