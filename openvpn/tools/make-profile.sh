#!/bin/sh
# Print the client profile (identical for every user; credentials are asked at connect):
#   docker compose exec -T openvpn make-profile.sh > client.ovpn
set -eu

PKI=/etc/openvpn/pki

# This script runs inside the openvpn container, not on the host.
if [ ! -f /etc/openvpn/server.conf ] || [ ! -f "$PKI/ca.crt" ] || [ ! -f "$PKI/tls-crypt.key" ]; then
    echo "make-profile.sh must run inside the openvpn container, after init-pki.sh. From the project directory:" >&2
    echo "  docker compose exec -T openvpn make-profile.sh > client.ovpn" >&2
    exit 1
fi
HOST=${VPN_PUBLIC_HOST:?set VPN_PUBLIC_HOST in .env}
PORT=${VPN_PORT:-1194}

cat <<EOF
client
dev tun
proto udp
remote $HOST $PORT
resolv-retry infinite
nobind
persist-key
persist-tun
explicit-exit-notify 2
remote-cert-tls server
verify-x509-name server name
auth-user-pass
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-version-min 1.2
verb 3
<ca>
$(cat "$PKI/ca.crt")
</ca>
<tls-crypt>
$(cat "$PKI/tls-crypt.key")
</tls-crypt>
EOF
