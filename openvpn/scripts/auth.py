#!/usr/bin/python3
"""auth-user-pass-verify hook (via-file): check the credentials against RADIUS.

OpenVPN calls this once per login and again on every TLS renegotiation
(hourly by default), so a user disabled in RADIUS is dropped at the next
renegotiation.

Input:
    argv[1]          temp file: line 1 = username, line 2 = password
    untrusted_ip / untrusted_ip6 / untrusted_port   client's public address
    auth_control_file   set by OpenVPN 2.6: enables deferred authentication
Output:
    exit 2 = decision deferred: a background process asks RADIUS and then
    writes "1" (accept) or "0" (reject) into auth_control_file. Without
    auth_control_file the check runs inline: exit 0 = accept, else reject.
    Malformed credentials are rejected at once (exit 1) either way.
    On Access-Accept the reply attributes (Framed-Pool, Framed-IP-Address,
    Framed-IPv6-Address, Class, Session-Timeout, ...) are saved for
    client-connect, keyed by the client's real ip:port (see
    vpnlib.save_session).

The Access-Request carries NAS-Port-Id = the client's ip:port, the key of the
session's address lease in FreeRADIUS. On renegotiation it is the same, so
FreeRADIUS renews the same addresses instead of assigning new ones.

Deferred, because OpenVPN is single-threaded: while a hook runs, no
client's traffic moves, and a slow or unreachable RADIUS server (up to
timeout x (retries + 1) seconds per request) would stall every tunnel, on
every login and every hourly renegotiation. A background process that never
writes its decision (crash, hang) leaves the client to hand-window (60 s),
after which the handshake fails: still fail-closed.
"""
import os
import sys

# Make vpnlib importable no matter what the current directory is.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402

NAME = "auth"


def check(env, username, password):
    """Ask RADIUS about one login; return True to accept.

    Any error (timeout, bad config) is a reject. On Access-Accept the reply
    attributes are saved for connect.py before returning, so the hand-off
    is in place before OpenVPN learns the decision.
    """
    peer = env.get("untrusted_ip") or env.get("untrusted_ip6") or "?"
    try:
        settings = vpnlib.load_settings()
        accepted, attrs = vpnlib.authenticate(settings, username, password, peer,
                                              nas_port_id=vpnlib.port_id(env, "untrusted"))
    except Exception as e:  # timeout, bad config, ...
        vpnlib.log(NAME, f"reject {username!r} from {peer}: RADIUS error: {e!r}")
        return False

    if not accepted:
        vpnlib.log(NAME, f"reject {username!r} from {peer}: Access-Reject")
        return False

    # Housekeeping first, so the hand-off directory cannot grow without bound.
    vpnlib.prune_sessions()
    vpnlib.save_session(vpnlib.session_key(env, "untrusted"), {"username": username, "attrs": attrs})
    vpnlib.log(NAME, f"accept {username!r} from {peer}, Framed-Pool={vpnlib.first(attrs.get('Framed-Pool'))}, "
                     f"ip {vpnlib.first(attrs.get('Framed-IP-Address'))}, "
                     f"ipv6 {vpnlib.first(attrs.get('Framed-IPv6-Address'))}")
    return True


def decide(env, username, password, control_file):
    """Background part of a deferred login: check, then write the decision.

    The decision file is written in all cases, "0" when anything fails, so
    the client is told at once instead of waiting for hand-window.
    """
    accept = False
    try:
        accept = check(env, username, password)
    finally:
        vpnlib.write_control(control_file, accept)


def main(env=None):
    """Validate one login attempt and start its RADIUS check; return the exit code.

    env defaults to os.environ (tests pass a dict).

    Steps:
      1. read username/password from the file OpenVPN passed in argv[1]
         (OpenVPN deletes it when this script exits, so before deferring)
      2. reject obviously malformed input without contacting RADIUS
      3. with auth_control_file: run decide() in a background process and
         return 2 (deferred); otherwise check inline (0 = accept, 1 = reject)
    The password itself is never logged.
    """
    env = os.environ if env is None else env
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

    control_file = env.get("auth_control_file")
    if not control_file:
        return 0 if check(env, username, password) else 1
    # A copy of the environment: the worker must not depend on the hook's.
    snapshot = dict(env)
    vpnlib.in_background(NAME, lambda: decide(snapshot, username, password, control_file))
    return 2


if __name__ == "__main__":
    sys.exit(main())
