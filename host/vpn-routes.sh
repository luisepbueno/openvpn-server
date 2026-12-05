#!/bin/sh
# Host-side routing for the VPN. Run as root on the Docker host:
#
#   host/vpn-routes.sh up       install the routes (idempotent)
#   host/vpn-routes.sh down     remove them
#   host/vpn-routes.sh status   show what is installed
#
# VPN traffic is routed, not NATed, so the upstream firewall (OPNsense) sees
# each client's real address. Two pieces of host routing make that work, for
# IPv4 and (when pools.json has a supernet6) IPv6:
#
#  1. Return route: the VPN prefix (from openvpn/pools.json) is reachable
#     via the openvpn container on the Docker bridge "br-vpn". Without it,
#     replies to VPN clients would follow the host's default route.
#  2. Optional uplink policy route: traffic *from* the VPN prefix leaves via
#     UPLINK_GATEWAY / UPLINK_GATEWAY6 (the OPNsense next hop) instead of the
#     host's default route. Addresses on the host itself (e.g. a loopback
#     service address) are still delivered locally, because the kernel's
#     local table is consulted before any policy rule.
#
# For IPv6 the script also turns on IPv6 forwarding, and warns about
# interfaces where that would make the kernel ignore router advertisements.
#
# Settings, read from the project's .env (all optional):
#   UPLINK_GATEWAY     IPv4 next hop for VPN traffic; unset = host default route
#   UPLINK_INTERFACE   interface towards UPLINK_GATEWAY, only if the kernel
#                      can't work it out from the connected routes
#   UPLINK_GATEWAY6    IPv6 next hop; unset = host default route
#   UPLINK_INTERFACE6  interface towards UPLINK_GATEWAY6 (required when the
#                      next hop is a link-local fe80:: address)
#   UPLINK_TABLE       routing table number for the policy routes (default 100)
#   VPN_CONTAINER_IP   openvpn container address (default 172.30.0.10)
#   VPN_CONTAINER_IP6  its IPv6 address (default fd00:172:30::10)
#   (both defaults match docker-compose.yml)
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

# poolval <key>: a top-level string value from pools.json (e.g. "supernet").
poolval() {
    sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$DIR/openvpn/pools.json" | head -n 1
}

SUPERNET=$(poolval supernet)
[ -n "$SUPERNET" ] || { echo "vpn-routes: no supernet in $DIR/openvpn/pools.json" >&2; exit 1; }
SUPERNET6=$(poolval supernet6)
VPN_IP=$(envval VPN_CONTAINER_IP); VPN_IP=${VPN_IP:-172.30.0.10}
VPN_IP6=$(envval VPN_CONTAINER_IP6); VPN_IP6=${VPN_IP6:-fd00:172:30::10}
GATEWAY=$(envval UPLINK_GATEWAY)
UPLINK_DEV=$(envval UPLINK_INTERFACE)
GATEWAY6=$(envval UPLINK_GATEWAY6)
UPLINK_DEV6=$(envval UPLINK_INTERFACE6)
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

# remove_rules: delete our policy rules if present (ignore "not found").
remove_rules() {
    ip -4 rule del from "$SUPERNET" lookup "$TABLE" priority "$PRIORITY" 2>/dev/null || true
    [ -z "$SUPERNET6" ] || ip -6 rule del from "$SUPERNET6" lookup "$TABLE" priority "$PRIORITY" 2>/dev/null || true
}

# setup_family <4|6> <prefix> <container ip> <gateway> <interface>:
# return route, plus the policy route when a gateway is configured.
setup_family() {
    fam=$1 prefix=$2 via=$3 gw=$4 dev=$5
    # "onlink": accept the next hop even while the bridge is still link-down
    # (no containers running yet).
    ip "-$fam" route replace "$prefix" via "$via" dev "$BRIDGE" onlink
    echo "vpn-routes: $prefix via $via dev $BRIDGE"
    if [ -n "$gw" ]; then
        # shellcheck disable=SC2086
        ip "-$fam" route replace default via "$gw" ${dev:+dev "$dev"} table "$TABLE"
        ip "-$fam" rule add from "$prefix" lookup "$TABLE" priority "$PRIORITY"
        echo "vpn-routes: traffic from $prefix -> $gw${dev:+ dev $dev} (table $TABLE)"
    else
        ip "-$fam" route flush table "$TABLE" 2>/dev/null || true
        echo "vpn-routes: no IPv$fam uplink gateway set, VPN traffic follows the host's default route"
    fi
}

# enable_ipv6_forwarding: needed to route the VPN's IPv6 prefix. With
# forwarding on, the kernel ignores router advertisements on interfaces
# with accept_ra=1, which can silently drop a SLAAC default route later.
# (systemd-networkd handles RAs itself and sets accept_ra=0: not affected.)
enable_ipv6_forwarding() {
    if [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" != "1" ]; then
        sysctl -qw net.ipv6.conf.all.forwarding=1
        echo "vpn-routes: enabled IPv6 forwarding"
    fi
    for f in /proc/sys/net/ipv6/conf/*/accept_ra; do
        iface=$(basename "$(dirname "$f")")
        case "$iface" in all|default|lo) continue ;; esac
        if [ "$(cat "$f")" = "1" ] && ip -6 route show dev "$iface" proto ra 2>/dev/null | grep -q .; then
            echo "vpn-routes: WARNING: $iface learns IPv6 routes from router advertisements with accept_ra=1;" \
                 "with forwarding on they stop being refreshed. Set net.ipv6.conf.$iface.accept_ra=2." >&2
        fi
    done
}

case "${1:-}" in
up)
    wait_for_bridge
    remove_rules
    setup_family 4 "$SUPERNET" "$VPN_IP" "$GATEWAY" "$UPLINK_DEV"
    if [ -n "$SUPERNET6" ]; then
        enable_ipv6_forwarding
        setup_family 6 "$SUPERNET6" "$VPN_IP6" "$GATEWAY6" "$UPLINK_DEV6"
    fi
    ;;
down)
    remove_rules
    ip -4 route flush table "$TABLE" 2>/dev/null || true
    ip -4 route del "$SUPERNET" via "$VPN_IP" dev "$BRIDGE" 2>/dev/null || true
    if [ -n "$SUPERNET6" ]; then
        ip -6 route flush table "$TABLE" 2>/dev/null || true
        ip -6 route del "$SUPERNET6" via "$VPN_IP6" dev "$BRIDGE" 2>/dev/null || true
    fi
    echo "vpn-routes: removed"
    ;;
status)
    for fam in 4 6; do
        if [ "$fam" = 4 ]; then prefix=$SUPERNET; else prefix=$SUPERNET6; fi
        [ -n "$prefix" ] || { echo "IPv6: not configured (no supernet6)"; continue; }
        echo "IPv$fam return route:"; ip "-$fam" route show "$prefix" || true
        echo "IPv$fam policy rule:";  ip "-$fam" rule show | grep -F "from $prefix" || echo "  (none)"
        echo "IPv$fam table $TABLE:"; ip "-$fam" route show table "$TABLE" 2>/dev/null || echo "  (empty)"
    done
    echo "IPv6 forwarding: $(cat /proc/sys/net/ipv6/conf/all/forwarding)"
    ;;
*)
    echo "usage: $0 up|down|status" >&2
    exit 2
    ;;
esac
