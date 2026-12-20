#!/usr/bin/python3
"""Test RADIUS from inside the running openvpn container:

    docker compose exec openvpn radtest.py alice 'alice-password'

Sends the same Access-Request auth.py would send, prints the decision, every
reply attribute and the pool the user would get. Exit 0 on Access-Accept.
It sends no NAS-Port-Id, so FreeRADIUS assigns no addresses (and leases
nothing): addresses only come with a real connection.
Needs the container to be running (it reads /run/openvpn/settings.json).
"""
import os
import sys

# Installed as a symlink in /usr/local/bin, so dirname() of this file is not
# the scripts directory: add the real location explicitly.
sys.path.insert(0, "/etc/openvpn/scripts")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402

if len(sys.argv) != 3:
    sys.exit(__doc__)
ok, attrs = vpnlib.authenticate(vpnlib.load_settings(), sys.argv[1], sys.argv[2], "radtest")
print("Access-Accept" if ok else "Access-Reject")
for k, v in attrs.items():
    print(f"  {k} = {v}")
cfg = vpnlib.load_pools()
if ok:
    pool = vpnlib.resolve_pool(cfg, vpnlib.first(attrs.get("Framed-Pool")))
    print(f"-> would be assigned pool: {pool}" + ("" if pool else " (refused at connect)"))
sys.exit(0 if ok else 1)
