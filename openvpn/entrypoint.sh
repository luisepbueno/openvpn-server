#!/bin/sh
set -eu

PKI=/etc/openvpn/pki
SCRIPTS=/etc/openvpn/scripts
RUN=/run/openvpn

for f in ca.crt server.crt server.key tls-crypt.key; do
    if [ ! -f "$PKI/$f" ]; then
        echo "entrypoint: missing $PKI/$f - run: docker compose run --rm pki init-pki.sh" >&2
        exit 1
    fi
done

# Fresh runtime state: leases and pending auth sessions do not survive a restart
# (every client reconnects and re-authenticates anyway).
rm -rf "$RUN"
mkdir -p "$RUN/sessions" "$RUN/tmp"

# Pools come from MySQL (vpn_pools, vpn_pool_routes, vpn_settings): validate
# them, write the snapshot the hooks read (/var/lib/vpn/pools.json) and fill
# vpn_ippool, from which FreeRADIUS assigns the addresses. Waits for the
# database; a bad pool table stops the container here.
python3 "$SCRIPTS/vpnlib.py" sync-pools
python3 "$SCRIPTS/vpnlib.py" check
python3 "$SCRIPTS/vpnlib.py" write-settings

# Firewall: client isolation only; no NAT (the upstream firewall sees real
# client addresses and enforces policy). VPN clients can never reach the
# container's own Docker network (where FreeRADIUS lives), IPv4 and IPv6, or
# the RADIUS server, even when it is external.
# All addresses of the RADIUS server; skip IPv4-mapped IPv6 duplicates.
RADIUS_IPS=$(getent ahosts "${RADIUS_SERVER:-freeradius}" | awk '$1 !~ /^::ffff:/ {print $1}' | sort -u) || true
PROTECTED="$(ip -4 route show dev eth0 scope link | awk '{print $1}')
$(ip -6 route show dev eth0 proto kernel | awk '$1 !~ /^fe80:/ {print $1}')
$RADIUS_IPS"
# Saved for vpn-pool.py, which checks new pools against the same list.
echo "$PROTECTED" | grep . > "$RUN/protected" || true
DENY=""
for net in $PROTECTED; do DENY="$DENY --deny $net"; done
# shellcheck disable=SC2086
python3 "$SCRIPTS/nft-gen.py" $DENY > "$RUN/ruleset.nft"
nft -f "$RUN/ruleset.nft"

# chmod before chown: changing the mode of a file you don't own needs
# CAP_FOWNER, which the container doesn't have (docker-compose.yml).
chmod 700 "$RUN"
chown -R nobody:nogroup "$RUN"

# "<gw> <netmask> [<gw6>/<len> <remote6>]" of the first (IPv6) pool: OpenVPN
# needs one address per family to bring up tun0. Every other pool gateway is
# added by the --up script tun-up.sh (server.conf).
set -- $(python3 "$SCRIPTS/vpnlib.py" server-args)
GATEWAY=$1
NETMASK=$2
IPV6_ARGS=""
if [ $# -ge 4 ]; then
    # IPv6 in the tunnel needs IPv6 enabled and forwarding on in this
    # container (compose sets both through sysctls).
    if [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" != "1" ]; then
        echo "entrypoint: a pool has a cidr6 but IPv6 forwarding is off in the container" >&2
        exit 1
    fi
    IPV6_ARGS="--ifconfig-ipv6 $3 $4"
fi
echo "entrypoint: tun0 gateways: $(python3 "$SCRIPTS/vpnlib.py" tun-addrs | awk '{print $2}' | tr '\n' ' ')"
echo "entrypoint: RADIUS ${RADIUS_SERVER:-freeradius} ($(echo $RADIUS_IPS)), blocked for clients:${DENY:- nothing}"

# No global route-gateway: connect.py pushes each client its own pool gateway.
# shellcheck disable=SC2086
exec openvpn --config /etc/openvpn/server.conf --ifconfig "$GATEWAY" "$NETMASK" $IPV6_ARGS
