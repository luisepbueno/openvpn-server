#!/bin/sh
# Create the CA, the server certificate and the tls-crypt key in /etc/openvpn/pki
# (bind-mounted to ./data/pki). Run once:
#   docker compose run --rm pki init-pki.sh
# (the "pki" service: the tools image, which has easy-rsa; the server image has not).
# Use --force to throw away an existing PKI (all client profiles must be re-issued).
set -eu

OUT=/etc/openvpn/pki
export EASYRSA_PKI="$OUT/easyrsa"
export EASYRSA_BATCH=1
export EASYRSA_ALGO=ec
export EASYRSA_CURVE=secp384r1
export EASYRSA_CA_EXPIRE=3650
export EASYRSA_CERT_EXPIRE=1825
EASYRSA=/usr/share/easy-rsa/easyrsa

# This script runs inside the openvpn container, not on the host.
if [ ! -x "$EASYRSA" ] || [ ! -d "$OUT" ]; then
    echo "init-pki.sh must run in the pki tools container. From the project directory:" >&2
    echo "  docker compose run --rm pki init-pki.sh" >&2
    exit 1
fi

if [ -f "$OUT/ca.crt" ] && [ "${1:-}" != "--force" ]; then
    echo "PKI already exists in $OUT (use --force to recreate)" >&2
    exit 1
fi

rm -rf "$EASYRSA_PKI"
"$EASYRSA" init-pki
EASYRSA_REQ_CN="OpenVPN CA" "$EASYRSA" build-ca nopass
"$EASYRSA" build-server-full server nopass

cp "$EASYRSA_PKI/ca.crt" "$OUT/ca.crt"
cp "$EASYRSA_PKI/issued/server.crt" "$OUT/server.crt"
cp "$EASYRSA_PKI/private/server.key" "$OUT/server.key"
openvpn --genkey tls-crypt "$OUT/tls-crypt.key"
chmod 600 "$OUT/server.key" "$OUT/tls-crypt.key"

echo "PKI created in ./data/pki on the host."
echo "Keep the CA key data/pki/easyrsa/private/ca.key safe (ideally offline): the server does not need it."
