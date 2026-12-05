#!/usr/bin/python3
"""auth-user-pass-verify hook (via-file): check the credentials against RADIUS.

OpenVPN calls this once per login and again on every TLS renegotiation
(hourly by default), so a user disabled in RADIUS is dropped at the next
renegotiation.

Input:
    argv[1]          temp file: line 1 = username, line 2 = password
    untrusted_ip / untrusted_ip6 / untrusted_port   client's public address
Output:
    exit 0 = accept, anything else = reject.
    On Access-Accept the reply attributes (Framed-Pool, Framed-IP-Address,
    Framed-IPv6-Address, Class, Session-Timeout, ...) are saved for
    client-connect, keyed by the client's real ip:port (see
    vpnlib.save_session).

The Access-Request carries NAS-Port-Id = the client's ip:port, the key of the
session's address lease in FreeRADIUS. On renegotiation it is the same, so
FreeRADIUS renews the same addresses instead of assigning new ones.

Note: OpenVPN waits for this script to finish, so the RADIUS timeout/retries
bound how long a slow RADIUS server can stall the server.
"""
import os
import sys

# Make vpnlib importable no matter what the current directory is.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402

NAME = "auth"


def main():
    """Authenticate one login attempt and return the exit code (0 = accept).

    Steps:
      1. read username/password from the file OpenVPN passed in argv[1]
      2. reject obviously malformed input without contacting RADIUS
      3. send an Access-Request; any error (timeout, bad config) is a reject
      4. on Access-Accept, save the reply attributes for connect.py
    The password itself is never logged.
    """
    env = os.environ
    try:
        # errors="replace": a client sending invalid UTF-8 gets rejected by
        # RADIUS instead of crashing the script.
        with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except (IndexError, OSError) as e:
        vpnlib.log(NAME, f"cannot read credentials file: {e}")
        return 1

    username = lines[0] if lines else ""
    password = lines[1] if len(lines) > 1 else ""
    peer = env.get("untrusted_ip") or env.get("untrusted_ip6") or "?"

    # 253 is the maximum length of a RADIUS string attribute; control
    # characters would only be useful for log injection.
    if not username or not password or len(username) > 253 or any(ord(c) < 32 for c in username):
        vpnlib.log(NAME, f"reject {username!r} from {peer}: malformed credentials")
        return 1

    try:
        settings = vpnlib.load_settings()
        accepted, attrs = vpnlib.authenticate(settings, username, password, peer,
                                              nas_port_id=vpnlib.port_id(env, "untrusted"))
    except Exception as e:  # timeout, bad config, ...
        vpnlib.log(NAME, f"reject {username!r} from {peer}: RADIUS error: {e!r}")
        return 1

    if not accepted:
        vpnlib.log(NAME, f"reject {username!r} from {peer}: Access-Reject")
        return 1

    # Housekeeping first, so the hand-off directory cannot grow without bound.
    vpnlib.prune_sessions()
    vpnlib.save_session(vpnlib.session_key(env, "untrusted"), {"username": username, "attrs": attrs})
    vpnlib.log(NAME, f"accept {username!r} from {peer}, Framed-Pool={vpnlib.first(attrs.get('Framed-Pool'))}, "
                     f"ip {vpnlib.first(attrs.get('Framed-IP-Address'))}, "
                     f"ipv6 {vpnlib.first(attrs.get('Framed-IPv6-Address'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
