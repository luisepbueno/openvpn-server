#!/bin/sh
# OpenVPN --up script (server.conf): put every pool's gateway on tun0.
#
# Each pool is its own subnet with its own gateway on the server's tun0.
# OpenVPN only configures one IPv4 and one IPv6 address itself (--ifconfig /
# --ifconfig-ipv6, the first pools of the snapshot that entrypoint.sh wrote
# from MySQL); this adds all of them, so
# the kernel has a connected route for every pool and answers on every
# gateway. "replace" makes it idempotent (the first pools' addresses already
# exist).
#
# Runs as root, before OpenVPN drops privileges. Arguments from OpenVPN:
#   $1  tun device name (tun0); the rest is unused.
set -eu

DEV=$1
python3 /etc/openvpn/scripts/vpnlib.py tun-addrs | while read -r fam addr; do
    if [ "$fam" = 6 ]; then
        # nodad: no other host shares this tun link, skip duplicate address
        # detection so the address is usable at once.
        ip -6 addr replace "$addr" dev "$DEV" nodad
    else
        ip -4 addr replace "$addr" dev "$DEV"
    fi
    echo "tun-up: $addr on $DEV"
done
