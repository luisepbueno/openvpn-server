#!/bin/sh
set -eu

PKI=/etc/openvpn/pki
SCRIPTS=/etc/openvpn/scripts
RUN=/run/openvpn

for f in ca.crt server.crt server.key tls-crypt.key; do
    if [ ! -f "$PKI/$f" ]; then
        echo "entrypoint: missing $PKI/$f - run: docker compose run --rm --no-deps --entrypoint init-pki.sh openvpn" >&2
        exit 1
    fi
done

# Fresh runtime state: leases and pending auth sessions do not survive a restart
# (every client reconnects and re-authenticates anyway).
rm -rf "$RUN"
mkdir -p "$RUN/sessions" "$RUN/tmp"

python3 "$SCRIPTS/vpnlib.py" check
python3 "$SCRIPTS/vpnlib.py" write-settings

# Firewall: client isolation only; no NAT (the upstream firewall sees real
# client addresses and enforces policy). VPN clients can never reach the
# container's own Docker network (where FreeRADIUS lives) or the RADIUS
# server, even when it is external.
DENY=""
DOCKER_NET=$(ip -4 route show dev eth0 scope link | awk 'NR==1{print $1}') || true
[ -n "$DOCKER_NET" ] && DENY="--deny $DOCKER_NET"
RADIUS_IP=$(getent ahostsv4 "${RADIUS_SERVER:-freeradius}" | awk 'NR==1{print $1}') || true
[ -n "$RADIUS_IP" ] && DENY="$DENY --deny $RADIUS_IP/32"
# shellcheck disable=SC2086
python3 "$SCRIPTS/nft-gen.py" $DENY > "$RUN/ruleset.nft"
nft -f "$RUN/ruleset.nft"

chown -R nobody:nogroup "$RUN"
chmod 700 "$RUN"

set -- $(python3 "$SCRIPTS/vpnlib.py" server-args)
GATEWAY=$1
NETMASK=$2
echo "entrypoint: tun0 $GATEWAY/$NETMASK, RADIUS ${RADIUS_SERVER:-freeradius} (${RADIUS_IP:-unresolved}), blocked for clients:${DENY:- nothing}"

exec openvpn --config /etc/openvpn/server.conf \
    --ifconfig "$GATEWAY" "$NETMASK" \
    --push "route-gateway $GATEWAY"
