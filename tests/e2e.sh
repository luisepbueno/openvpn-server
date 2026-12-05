#!/bin/sh
# End-to-end test of a running stack, using the sample users and pools
# (freeradius/authorize, openvpn/pools.json as shipped).
#
# Run on the Docker host, from the project directory, as a user that can run
# docker compose there (root on a hardened host):
#
#   sh tests/e2e.sh
#
# It starts throw-away OpenVPN client containers (alice, bob, carol, dave)
# that connect to the server through the host's published UDP port, checks
# addresses, client isolation, RADIUS routes, routed (non-NAT) forwarding,
# disconnect handling and accounting, then removes them.
#   E2E_REMOTE        address the test clients connect to
#                     (default: this host's primary IPv4 address)
#   E2E_ROUTE_TARGET  destination of the sample Framed-Route; pinged when it
#                     is configured on this host (default 10.255.255.1)
# Exit code 0 = all checks passed.
set -u

DC="docker compose"
IMAGE=local/openvpn-radius
PREFIX=vpn-e2e
ROUTE_TARGET=${E2E_ROUTE_TARGET:-10.255.255.1}   # sample Framed-Route destination
WORK=$(mktemp -d)
FAILS=0

# Clean up the client containers and temp files on any exit.
cleanup() {
    for u in alice bob carol dave; do docker rm -f "$PREFIX-$u" >/dev/null 2>&1; done
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

# check <description> <command...>: run a command, print PASS/FAIL.
check() {
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then echo "PASS  $desc"; else echo "FAIL  $desc"; FAILS=$((FAILS + 1)); fi
}

# not <command...>: succeed when the command fails (for "must be blocked" checks).
not() { ! "$@"; }

# ping_from <user> <dst> [iface]: two pings from a test client.
ping_from() { docker exec "$PREFIX-$1" ping -c2 -W2 ${3:+-I "$3"} "$2"; }

# vpn_ip <user>: the client's tun0 address (empty while not connected).
vpn_ip() { docker exec "$PREFIX-$1" ip -4 -o addr show tun0 2>/dev/null | awk '{split($4,a,"/"); print a[1]}'; }

# lease_users: usernames that currently hold a lease on the server.
lease_users() {
    $DC exec -T openvpn python3 -c "import sys; sys.path.insert(0, '/etc/openvpn/scripts'); import vpnlib; print(' '.join(l['username'] for l in vpnlib.list_leases().values()))"
}

# wait_for <seconds> <command...>: retry a command once per second until it succeeds.
wait_for() {
    n=$1; shift
    while [ "$n" -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; n=$((n - 1)); done
    return 1
}

has_lease() { lease_users | grep -qw "$1"; }
no_lease() { ! has_lease "$1"; }
in_pool() { vpn_ip "$1" | grep -q "^$2"; }

# skip <description> <reason>: report a check that could not run here.
skip() { echo "SKIP  $1 ($2)"; }

echo "== preconditions"
$DC ps --status running --services 2>/dev/null | grep -qx openvpn || { echo "openvpn is not running (docker compose up -d)"; exit 1; }
$DC ps --status running --services 2>/dev/null | grep -qx freeradius || { echo "freeradius is not running"; exit 1; }
SUPERNET=$(sed -n 's/.*"supernet"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' openvpn/pools.json | head -n 1)
check "host return route $SUPERNET via br-vpn (host/vpn-routes.sh up)" sh -c "ip route show $SUPERNET | grep -q br-vpn"

echo "== RADIUS"
check "alice accepted, pool staff"       sh -c "$DC exec -T openvpn radtest.py alice alice-password | grep -q 'pool: staff'"
check "wrong password rejected"          not $DC exec -T openvpn radtest.py alice wrong

echo "== connect test clients"
REMOTE=${E2E_REMOTE:-$(ip -4 route get 1.1.1.1 | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}')}
PORT=$($DC exec -T openvpn sh -c 'echo ${VPN_PORT:-1194}')
$DC exec -T openvpn make-profile.sh | sed "s/^remote .*/remote $REMOTE $PORT/" > "$WORK/client.ovpn"
for u in alice bob carol dave; do printf '%s\n%s-password\n' "$u" "$u" > "$WORK/$u.txt"; done
chmod 755 "$WORK"; chmod 644 "$WORK"/*
echo "      clients connect to $REMOTE:$PORT"
for u in alice bob carol dave; do
    docker rm -f "$PREFIX-$u" >/dev/null 2>&1
    docker run -d --name "$PREFIX-$u" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK:/c:ro" \
        --entrypoint openvpn "$IMAGE" --config /c/client.ovpn --auth-user-pass "/c/$u.txt" >/dev/null
done
for u in alice bob carol; do wait_for 30 in_pool "$u" 10.8. ; done

check "alice gets an IP in staff (10.8.1.0/24)"         in_pool alice 10.8.1.
check "bob gets an IP in contractors (10.8.2.0/24)"     in_pool bob 10.8.2.
check "carol gets an IP in admins (10.8.10.0/24)"       in_pool carol 10.8.10.
check "dave (no Framed-Pool) is refused"                wait_for 20 sh -c "docker logs $PREFIX-dave 2>&1 | grep -q AUTH_FAILED"

echo "== client isolation"
A=$(vpn_ip alice); B=$(vpn_ip bob); C=$(vpn_ip carol)
check "alice -> gateway"                 ping_from alice 10.8.0.1
check "bob -> gateway"                   ping_from bob 10.8.0.1
check "alice -> bob blocked"             not ping_from alice "$B"
check "bob -> alice blocked"             not ping_from bob "$A"
check "alice -> carol blocked"           not ping_from alice "$C"
check "carol -> alice blocked"           not ping_from carol "$A"
check "carol -> bob blocked"             not ping_from carol "$B"
check "alice -> RADIUS server blocked"   not ping_from alice 172.30.0.20
check "alice -> Docker network blocked"  not ping_from alice 172.30.0.1

echo "== RADIUS routes (Framed-Route $ROUTE_TARGET in freeradius/authorize)"
# bob is split-tunnel, so this route can only come from RADIUS.
check "bob has a route to $ROUTE_TARGET via tun0" sh -c "docker exec $PREFIX-bob ip route get $ROUTE_TARGET | grep -q 'dev tun0'"
if ip -4 -o addr show | grep -q " $ROUTE_TARGET/"; then
    for u in alice bob carol; do check "$u -> $ROUTE_TARGET (on this host)" ping_from "$u" "$ROUTE_TARGET"; done
    # Routed, not NATed: the host must see bob's VPN address as the source.
    if command -v tcpdump >/dev/null 2>&1; then
        timeout 10 tcpdump -ni br-vpn -c 1 "icmp and src host $B" >"$WORK/tcpdump.txt" 2>/dev/null &
        TCPDUMP=$!; sleep 1; ping_from bob "$ROUTE_TARGET" >/dev/null 2>&1; wait "$TCPDUMP" 2>/dev/null
        check "host sees bob's real address $B (no NAT)" grep -q "$B" "$WORK/tcpdump.txt"
    else
        skip "host sees real client address (no NAT)" "tcpdump not installed"
    fi
else
    skip "ping $ROUTE_TARGET" "address not configured on this host"
fi

echo "== disconnect and accounting"
check "bob holds a lease"                has_lease bob
# Acct-Session-Id of bob's current session, so older records can't match.
SID=$($DC exec -T openvpn python3 -c "import sys; sys.path.insert(0, '/etc/openvpn/scripts'); import vpnlib; print(''.join(l['session_id'] for l in vpnlib.list_leases().values() if l['username'] == 'bob'))")
docker stop -t 10 "$PREFIX-bob" >/dev/null
check "bob's lease released on disconnect"  wait_for 15 no_lease bob
check "Accounting-Stop for bob's session recorded" wait_for 10 sh -c "$DC exec -T freeradius sh -c 'cat /var/log/freeradius/radacct/*/detail-*' | grep -B2 'Acct-Session-Id = \"$SID\"' | grep -q 'Acct-Status-Type = Stop'"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$FAILS CHECK(S) FAILED"; fi
exit "$FAILS"
