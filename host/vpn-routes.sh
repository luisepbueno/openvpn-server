#!/bin/sh
# Host-side routing for the VPN. Run as root on the Docker host:
#
#   host/vpn-routes.sh up       install the routes (idempotent)
#   host/vpn-routes.sh down     remove them
#   host/vpn-routes.sh status   show what is installed
#
# VPN traffic is routed, not NATed, so the upstream firewall (OPNsense) sees
# each client's real address. Two pieces of host routing make that work:
#
#  1. Return route: the VPN supernet (from openvpn/pools.json) is reachable
#     via the openvpn container on the Docker bridge "br-vpn". Without it,
#     replies to VPN clients would follow the host's default route.
#  2. Optional uplink policy route: traffic *from* the VPN supernet leaves
#     via UPLINK_GATEWAY (the OPNsense next hop) instead of the host's default
#     route. Addresses on the host itself (e.g. a loopback service address)
#     are still delivered locally, because the kernel's local table is
#     consulted before any policy rule.
#
# Settings, read from the project's .env (all optional):
#   UPLINK_GATEWAY    next hop for VPN traffic (OPNsense); unset = host default route
#   UPLINK_INTERFACE  interface towards UPLINK_GATEWAY (only needed if the
#                     kernel can't work it out from the connected routes)
#   UPLINK_TABLE      routing table number for the policy route (default 100)
#   VPN_CONTAINER_IP  openvpn container address (default 172.30.0.10, as in
#                     docker-compose.yml)
#
# The routes disappear when the br-vpn bridge is deleted, e.g. by
# "docker compose down". Run "vpn-routes.sh up" (or restart the
# vpn-routes systemd unit) after recreating the network.
set -eu

DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BRIDGE=br-vpn
PRIORITY=1000

# envval <NAME>: value of NAME from .env (last occurrence, quotes stripped).
envval() {
    [ -f "$DIR/.env" ] || return 0
    sed -n "s/^$1=//p" "$DIR/.env" | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

SUPERNET=$(sed -n 's/.*"supernet"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DIR/openvpn/pools.json" | head -n 1)
[ -n "$SUPERNET" ] || { echo "vpn-routes: no supernet in $DIR/openvpn/pools.json" >&2; exit 1; }
VPN_IP=$(envval VPN_CONTAINER_IP); VPN_IP=${VPN_IP:-172.30.0.10}
GATEWAY=$(envval UPLINK_GATEWAY)
UPLINK_DEV=$(envval UPLINK_INTERFACE)
TABLE=$(envval UPLINK_TABLE); TABLE=${TABLE:-100}

# wait_for_bridge: Docker creates br-vpn when it starts or when compose
# creates the network; give it up to 60 s at boot.
wait_for_bridge() {
    n=60
    while ! ip link show "$BRIDGE" >/dev/null 2>&1; do
        n=$((n - 1))
        [ "$n" -gt 0 ] || { echo "vpn-routes: bridge $BRIDGE not found (is the stack deployed?)" >&2; exit 1; }
        sleep 1
    done
}

# remove_rule: delete our policy rule if present (ignore "not found").
remove_rule() {
    ip rule del from "$SUPERNET" lookup "$TABLE" priority "$PRIORITY" 2>/dev/null || true
}

case "${1:-}" in
up)
    wait_for_bridge
    # "onlink": accept the next hop even while the bridge is still link-down
    # (no containers running yet).
    ip route replace "$SUPERNET" via "$VPN_IP" dev "$BRIDGE" onlink
    echo "vpn-routes: $SUPERNET via $VPN_IP dev $BRIDGE"
    remove_rule
    if [ -n "$GATEWAY" ]; then
        # shellcheck disable=SC2086
        ip route replace default via "$GATEWAY" ${UPLINK_DEV:+dev "$UPLINK_DEV"} table "$TABLE"
        ip rule add from "$SUPERNET" lookup "$TABLE" priority "$PRIORITY"
        echo "vpn-routes: traffic from $SUPERNET -> $GATEWAY${UPLINK_DEV:+ dev $UPLINK_DEV} (table $TABLE)"
    else
        ip route flush table "$TABLE" 2>/dev/null || true
        echo "vpn-routes: UPLINK_GATEWAY not set, VPN traffic follows the host's default route"
    fi
    ;;
down)
    remove_rule
    ip route flush table "$TABLE" 2>/dev/null || true
    ip route del "$SUPERNET" via "$VPN_IP" dev "$BRIDGE" 2>/dev/null || true
    echo "vpn-routes: removed"
    ;;
status)
    echo "return route:"; ip route show "$SUPERNET" || true
    echo "policy rule:";  ip rule show | grep -F "from $SUPERNET" || echo "  (none)"
    echo "table $TABLE:"; ip route show table "$TABLE" 2>/dev/null || echo "  (empty)"
    ;;
*)
    echo "usage: $0 up|down|status" >&2
    exit 2
    ;;
esac
