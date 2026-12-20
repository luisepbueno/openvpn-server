#!/bin/sh
# End-to-end test of a running stack, using the sample users, groups and
# pools in the bundled MySQL (mysql/init/04-sample-data.sh).
#
# Needs the bundled FreeRADIUS and database (COMPOSE_PROFILES=mysql,freeradius) loaded with the sample
# data (SQL_SAMPLE_DATA=true on its first start).
#
# Run on the Docker host, from the project directory, as a user that can run
# docker compose there (root on a hardened host):
#
#   sh tests/e2e.sh
#
# It starts throw-away OpenVPN client containers (alice, bob, carol, dave)
# that connect to the server through the host's published UDP port, checks
# IPv4 and IPv6 addresses (assigned by FreeRADIUS from vpn_ippool), lease
# renewal on re-authentication, client isolation, RADIUS routes, routed
# (non-NAT) forwarding, disconnect handling (leases freed), accounting and
# IPv6 transport, then removes
# them. The clients run on a throw-away dual-stack Docker network (containers
# on IPv4-only networks have IPv6 disabled).
#   E2E_REMOTE         IPv4 address the test clients connect to
#                      (default: this host's primary IPv4 address)
#   E2E_REMOTE6        IPv6 address for the IPv6-transport check
#                      (default: this host's primary global IPv6 address)
#   E2E_ROUTE_TARGET   destination of the sample Framed-Route; pinged when it
#                      is configured on this host (default 10.255.255.1)
#   E2E_ROUTE_TARGET6  the same for Framed-IPv6-Route (default 2001:db8:ffff::1)
# Exit code 0 = all checks passed.
set -u

DC="docker compose"
IMAGE=local/openvpn-tools   # the server image plus ping (Dockerfile target "tools")
PREFIX=vpn-e2e
NET=vpn-e2e-net
ROUTE_TARGET=${E2E_ROUTE_TARGET:-10.255.255.1}        # sample Framed-Route destination
ROUTE_TARGET6=${E2E_ROUTE_TARGET6:-2001:db8:ffff::1}  # sample Framed-IPv6-Route destination
WORK=$(mktemp -d)
FAILS=0

# Clean up the client containers and temp files on any exit.
cleanup() {
    for u in alice bob carol dave; do docker rm -f "$PREFIX-$u" >/dev/null 2>&1; done
    docker network rm "$NET" >/dev/null 2>&1
    # Never leave FreeRADIUS frozen (deferred-authentication section).
    $DC unpause freeradius >/dev/null 2>&1
    # The pool-admin section's temporary pool, if a check failed midway.
    sql_root "DELETE FROM vpn_pools WHERE name = 'e2etest'" >/dev/null 2>&1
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

# ping_from <user> <dst>: two pings from a test client (IPv4 or IPv6 dst).
ping_from() { docker exec "$PREFIX-$1" ping -c2 -W2 "$2"; }
# ping_steady <user> <dst>: 8 pings, one per second, every one answered,
# none slower than 1 s. A stalled OpenVPN loses nothing (the kernel queues the
# packets) but answers late, so the slowest round trip is what shows a stall.
ping_steady() {
    docker exec "$PREFIX-$1" ping -c8 -i1 -w10 "$2" >"$WORK/ping.txt" || return 1
    awk -F/ '/^rtt/ { exit !($6 + 0 < 1000) }' "$WORK/ping.txt"
}

# ping_tunnel <user> <dst>: ping sent into tun0 whatever the client's routes
# say. Split-tunnel clients would otherwise reach Docker addresses over their
# own network, and the check would not test the VPN's firewall at all.
ping_tunnel() { docker exec "$PREFIX-$1" ping -c2 -W2 -I tun0 "$2"; }

# vpn_ip <user> / vpn_ip6 <user>: the client's tun0 address (empty if none).
vpn_ip() { docker exec "$PREFIX-$1" ip -4 -o addr show tun0 2>/dev/null | awk '{split($4,a,"/"); print a[1]}'; }
vpn_ip6() { docker exec "$PREFIX-$1" ip -6 -o addr show dev tun0 scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}'; }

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

# sql <query>: run a query on the bundled database as FreeRADIUS' restricted
# user; sql_root as root. Tab-separated output without headers.
sql() { echo "$1" | $DC exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_PASSWORD" mysql -N -B -u"$MYSQL_USER" "$MYSQL_DATABASE" 2>&1'; }
sql_root() { echo "$1" | $DC exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -N -B -uroot "$MYSQL_DATABASE" 2>/dev/null'; }

# user_row <user> <expected>: "group<TAB>pool" of a user in the vpn_users view.
user_row() { [ "$(sql_root "SELECT groupname, pool FROM vpn_users WHERE username = '$1'")" = "$2" ]; }
# no_passwords_logged: radpostauth has rows, none with a password.
no_passwords_logged() {
    [ "$(sql_root "SELECT COUNT(*) FROM radpostauth WHERE pass <> ''")" = 0 ] &&
    [ "$(sql_root "SELECT COUNT(*) FROM radpostauth")" -gt 0 ]
}
# db_user_is_read_only: FreeRADIUS' database user can't modify users.
db_user_is_read_only() { sql "DELETE FROM radcheck WHERE username = 'e2e-nobody'" | grep -q "command denied"; }
# acct_stopped <session id>: radacct has the session closed, with both addresses.
acct_stopped() {
    [ "$(sql "SELECT COUNT(*) FROM radacct WHERE acctsessionid = '$1' AND acctstoptime IS NOT NULL AND framedipaddress <> '' AND framedipv6address <> ''")" = 1 ]
}

has_lease() { lease_users | grep -qw "$1"; }
no_lease() { ! has_lease "$1"; }
in_pool() { vpn_ip "$1" | grep -q "^$2"; }
in_pool6() { vpn_ip6 "$1" | grep -q "^$2"; }

# tun_matches <user> <4|6> <regex>: the client's tun0 "address/len" matches.
tun_matches() {
    docker exec "$PREFIX-$1" ip "-$2" -o addr show dev tun0 scope global 2>/dev/null | awk '{print $4}' | grep -q "$3"
}

# Sample pools (vpn_pools): every pool has its own subnet and gateway;
# contractors is deliberately outside 10.8.0.0/16.
STAFF_GW=10.8.1.1;       STAFF_GW6=2001:db8:8:1::1
CONTRACTORS_GW=10.20.2.1; CONTRACTORS_GW6=2001:db8:20:2::1
ADMINS_GW=10.8.10.1

# start_client <user> <profile> [openvpn options...]: run a throw-away
# OpenVPN client container.
start_client() {
    u=$1 profile=$2; shift 2
    docker rm -f "$PREFIX-$u" >/dev/null 2>&1
    docker run -d --name "$PREFIX-$u" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
        -v "$WORK:/c:ro" --entrypoint openvpn "$IMAGE" --config "/c/$profile" --auth-user-pass "/c/$u.txt" "$@" >/dev/null
}

# Address pool (vpn_ippool) helpers, queried as root.
# ippool_has <pool> <4|6> <count>: the pool has exactly <count> addresses.
ippool_has() { [ "$(sql_root "SELECT COUNT(*) FROM vpn_ippool WHERE pool_name = '$1' AND family = $2")" = "$3" ]; }
# no_gateway_in_ippool: no pool gateway is ever handed out.
no_gateway_in_ippool() {
    [ "$(sql_root "SELECT COUNT(*) FROM vpn_ippool i JOIN vpn_pools p ON p.name = i.pool_name
                   WHERE i.address IN (p.gateway, IFNULL(p.gateway6, ''))")" = 0 ]
}
# leased <user> <4|6> <address>: <address> is leased to <user> (vpn_leases view).
leased() {
    [ -n "$3" ] && [ "$(sql_root "SELECT COUNT(*) FROM vpn_leases WHERE username = '$1' AND family = $2 AND address = '$3'")" = 1 ]
}
# lease_count <user>: live leases of <user> in vpn_ippool.
lease_count() { sql_root "SELECT COUNT(*) FROM vpn_leases WHERE username = '$1'"; }
no_db_lease() { [ "$(lease_count "$1")" = 0 ]; }
# setting <pool> <name> [4|6]: a pool's vpn_settings value, or its first
# IPv4 / IPv6 entry.
setting() {
    v=$(sql_root "SELECT value FROM vpn_settings WHERE pool_name = '$1' AND name = '$2'")
    if [ $# -lt 3 ]; then echo "$v"; return; fi
    echo "$v" | tr ' ' '\n' | if [ "$3" = 6 ]; then grep ':'; else grep -v ':'; fi | head -n 1
}
# snapshot_complete: data/vpn/pools.json has as many pools as vpn_pools.
snapshot_complete() {
    [ "$(grep -c '"cidr"' data/vpn/pools.json)" = "$(sql_root "SELECT COUNT(*) FROM vpn_pools")" ]
}
# reauthenticated <user> <since>: the server accepted <user> at least twice
# since <since> (the first login and a TLS renegotiation).
reauthenticated() {
    [ "$($DC logs --since "$2" openvpn 2>/dev/null | grep -c "\[auth\] accept '$1'")" -ge 2 ]
}

# tcpdump_src <src> <filter> <user> <dst>: does the host see <src> on br-vpn
# while <user> pings <dst>? Proves the traffic is routed, not NATed.
tcpdump_src() {
    timeout 10 tcpdump -ni br-vpn -c 1 "$2 and src host $1" >"$WORK/tcpdump.txt" 2>/dev/null &
    pid=$!; sleep 2; ping_from "$3" "$4" >/dev/null 2>&1; wait "$pid" 2>/dev/null
    grep -q "$1" "$WORK/tcpdump.txt"
}

# spoof_dropped <user> <spoofed addr> <real addr> <4|6> <dst>: <user> pings
# <dst> once with <spoofed addr> as source (added to the client's tun0 for
# the test), then normally. Succeeds if the host saw the real source on
# br-vpn (so the capture worked) and never the spoofed one: a client may
# only send from its own VPN address (OpenVPN in user space, or the
# kernel's ovpn module with DCO).
spoof_dropped() {
    u=$1 spoof=$2 real=$3 fam=$4 dst=$5
    if [ "$fam" = 6 ]; then len=128 filter=icmp6 nodad=nodad; else len=32 filter=icmp nodad=""; fi
    # shellcheck disable=SC2086
    docker exec "$PREFIX-$u" ip "-$fam" addr add "$spoof/$len" dev tun0 $nodad >/dev/null 2>&1
    timeout 12 tcpdump -lni br-vpn "$filter and (src host $spoof or src host $real)" >"$WORK/spoof.txt" 2>/dev/null &
    pid=$!; sleep 2
    docker exec "$PREFIX-$u" ping "-$fam" -c3 -W1 -I "$spoof" "$dst" >/dev/null 2>&1
    # Remove it before the normal ping: while it is on tun0, the client's
    # source address selection may pick it (IPv6 /128) for that ping too.
    docker exec "$PREFIX-$u" ip "-$fam" addr del "$spoof/$len" dev tun0 >/dev/null 2>&1
    docker exec "$PREFIX-$u" ping "-$fam" -c2 -W1 "$dst" >/dev/null 2>&1
    sleep 1; kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    grep -q "$real" "$WORK/spoof.txt" && ! grep -q "$spoof" "$WORK/spoof.txt"
}

# skip <description> <reason>: report a check that could not run here.
skip() { echo "SKIP  $1 ($2)"; }

echo "== preconditions"
# The test clients run from the tools image (the server image has no ping).
$DC --profile tools build pki >/dev/null 2>&1 || { echo "cannot build the tools image (docker compose --profile tools build pki)"; exit 1; }
$DC ps --status running --services 2>/dev/null | grep -qx openvpn || { echo "openvpn is not running (docker compose up -d)"; exit 1; }
$DC ps --status running --services 2>/dev/null | grep -qx freeradius || { echo "the bundled freeradius is not running (COMPOSE_PROFILES=mysql,freeradius)"; exit 1; }
$DC ps --status running --services 2>/dev/null | grep -qx mysql || { echo "the bundled mysql is not running (COMPOSE_PROFILES=mysql)"; exit 1; }
# Every pool's cidr / cidr6 needs its own return route (host/vpn-routes.sh up).
for net in $(sql_root "SELECT cidr FROM vpn_pools"); do
    check "host return route $net via br-vpn" sh -c "ip -4 route show $net | grep -q br-vpn"
done
for net in $(sql_root "SELECT cidr6 FROM vpn_pools WHERE cidr6 IS NOT NULL"); do
    check "host return route $net via br-vpn" sh -c "ip -6 route show $net | grep -q br-vpn"
done
check "pool snapshot data/vpn/pools.json has every pool"  snapshot_complete
# Data channel offload: with the kernel's ovpn module loaded on the host,
# OpenVPN 2.7 must use it (tun0 is then an "ovpn" device, not a tun device).
if lsmod 2>/dev/null | grep -q '^ovpn '; then
    check "OpenVPN uses kernel DCO (tun0 is an ovpn device)" sh -c "$DC exec -T openvpn ip -d link show tun0 </dev/null | grep -qw ovpn"
else
    skip "kernel DCO" "the ovpn module is not loaded on this host"
fi
# Free the sample users' leftover leases from earlier runs. A login refused
# while RADIUS was frozen (deferred-authentication section) can leave a lease
# that FreeRADIUS assigned after the hook gave up; it would only expire after
# 2 hours and upset this run's exact lease counts.
sql_root "UPDATE vpn_ippool SET nas = '', pool_key = '', username = '', expiry_time = NOW() - INTERVAL 1 SECOND
          WHERE username IN ('alice', 'bob', 'carol', 'dave')" >/dev/null

echo "== address pool (vpn_ippool, filled by OpenVPN at startup)"
# The sample pools are /24s: 254 hosts minus the gateway, and as many IPv6
# addresses as IPv4 ones.
check "staff: 253 IPv4 addresses"                     ippool_has staff 4 253
check "staff: 253 IPv6 addresses"                     ippool_has staff 6 253
check "contractors: 253 IPv4 addresses"               ippool_has contractors 4 253
check "contractors: 253 IPv6 addresses"               ippool_has contractors 6 253
check "admins (IPv4-only): 253 IPv4 addresses"        ippool_has admins 4 253
check "admins (IPv4-only): no IPv6 addresses"         ippool_has admins 6 0
check "no pool gateway is in vpn_ippool"              no_gateway_in_ippool

echo "== RADIUS (users and groups from MySQL)"
check "vpn_users: alice in group staff, pool staff"  user_row alice "$(printf 'staff	staff')"
check "vpn_users: dave has no group"     user_row dave "$(printf 'NULL	NULL')"
check "alice accepted, pool staff"       sh -c "$DC exec -T openvpn radtest.py alice alice-password | grep -q 'pool: staff'"
check "alice gets her group's route"     sh -c "$DC exec -T openvpn radtest.py alice alice-password | grep -q '10.255.255.1/32'"
check "wrong password rejected"          not $DC exec -T openvpn radtest.py alice wrong
check "radpostauth logs logins without passwords"  no_passwords_logged
check "FreeRADIUS' DB user can't modify users"     db_user_is_read_only

echo "== connect test clients"
srcaddr() { ip "-$1" route get "$2" 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}'; }
REMOTE=${E2E_REMOTE:-$(srcaddr 4 1.1.1.1)}
REMOTE6=${E2E_REMOTE6:-$(srcaddr 6 2606:4700:4700::1111)}
PORT=$($DC exec -T openvpn sh -c 'echo ${VPN_PORT:-1194}')
$DC exec -T openvpn make-profile.sh | grep -v '^remote ' > "$WORK/base.ovpn"
{ echo "remote $REMOTE $PORT"; cat "$WORK/base.ovpn"; } > "$WORK/client.ovpn"
{ echo "remote $REMOTE6 $PORT"; cat "$WORK/base.ovpn"; } > "$WORK/client6.ovpn"
for u in alice bob carol dave; do printf '%s\n%s-password\n' "$u" "$u" > "$WORK/$u.txt"; done
chmod 755 "$WORK"; chmod 644 "$WORK"/*
docker network rm "$NET" >/dev/null 2>&1
docker network create --ipv6 --subnet fd00:e2e::/64 "$NET" >/dev/null || { echo "cannot create test network $NET"; exit 1; }
echo "      clients connect to $REMOTE:$PORT"
for u in alice bob carol dave; do start_client "$u" client.ovpn; done
wait_for 30 in_pool alice 10.8.1.; wait_for 30 in_pool bob 10.20.2.; wait_for 30 in_pool carol 10.8.10.
wait_for 10 in_pool6 alice 2001:; wait_for 10 in_pool6 bob 2001:

check "alice gets an IP in staff (10.8.1.0/24)"         in_pool alice 10.8.1.
check "bob gets an IP in contractors (10.20.2.0/24)"    in_pool bob 10.20.2.
check "carol gets an IP in admins (10.8.10.0/24)"       in_pool carol 10.8.10.
check "dave (no Framed-Pool) is refused"                wait_for 20 sh -c "docker logs $PREFIX-dave 2>&1 | grep -q AUTH_FAILED"
check "alice gets an IPv6 in staff (2001:db8:8:1::/64)"      in_pool6 alice 2001:db8:8:1:
check "bob gets an IPv6 in contractors (2001:db8:20:2::/64)" in_pool6 bob 2001:db8:20:2:
check "carol (IPv4-only pool) gets no IPv6"                  not in_pool6 carol 2
check "alice's tun0 is a /24 (her pool), not a supernet"      tun_matches alice 4 '^10\.8\.1\.[0-9]*/24$'
check "bob's tun0 is a /24 in his own range"                  tun_matches bob 4 '^10\.20\.2\.[0-9]*/24$'
check "bob's IPv6 is a /64 of his pool"                       tun_matches bob 6 '^2001:db8:20:2:.*/64$' 
check "alice is pushed her pool's gateway $STAFF_GW"          sh -c "docker logs $PREFIX-alice 2>&1 | grep PUSH_REPLY | grep -q 'route-gateway $STAFF_GW,'"
check "bob is pushed his pool's gateway $CONTRACTORS_GW"      sh -c "docker logs $PREFIX-bob 2>&1 | grep PUSH_REPLY | grep -q 'route-gateway $CONTRACTORS_GW,'"

echo "== leases in vpn_ippool (FreeRADIUS sqlippool)"
A=$(vpn_ip alice); A6=$(vpn_ip6 alice)
check "alice's $A is leased to her"           leased alice 4 "$A"
check "alice's $A6 is leased to her"          leased alice 6 "$A6"
check "bob's IPv4 and IPv6 are leased to him" sh -c "[ \"\$1\" = 2 ]" _ "$(lease_count bob)"
check "carol (IPv4-only pool) holds one lease" sh -c "[ \"\$1\" = 1 ]" _ "$(lease_count carol)"
check "dave (no group) holds no lease"        no_db_lease dave

echo "== split tunnel, resolvers and domain (vpn_settings, per pool)"
DNS4=$(setting staff dns 4); DNS6=$(setting staff dns 6); DOMAIN=$(setting staff domain)
C_DNS4=$(setting admins dns 4)
for u in alice bob carol; do
    check "$u: split tunnel (no redirect-gateway pushed)"  not sh -c "docker logs $PREFIX-$u 2>&1 | grep -q redirect-gateway"
done
check "alice: internet still via her own default route"   not sh -c "docker exec $PREFIX-alice ip route get 1.1.1.1 | grep -q tun0"
check "alice: pushed resolver $DNS4 and domain $DOMAIN"    sh -c "docker logs $PREFIX-alice 2>&1 | grep 'PUSH_REPLY' | grep 'dhcp-option DNS $DNS4' | grep -q 'dhcp-option DOMAIN $DOMAIN'"
check "alice: resolver $DNS4 routed into the tunnel"       sh -c "docker exec $PREFIX-alice ip route get $DNS4 | grep -q 'dev tun0'"
check "alice: IPv6 resolver $DNS6 pushed and routed"       sh -c "docker logs $PREFIX-alice 2>&1 | grep -q 'dhcp-option DNS6 $DNS6' && docker exec $PREFIX-alice ip -6 route get $DNS6 | grep -q 'dev tun0'"
check "carol (IPv4-only pool): her pool's resolver $C_DNS4, no IPv6 resolver" sh -c "docker logs $PREFIX-carol 2>&1 | grep 'PUSH_REPLY' | grep 'dhcp-option DNS $C_DNS4' | grep -vq 'DNS6'"
echo "== client isolation"
A=$(vpn_ip alice); B=$(vpn_ip bob); C=$(vpn_ip carol)
check "alice -> her gateway $STAFF_GW"        ping_from alice "$STAFF_GW"
check "bob -> his gateway $CONTRACTORS_GW"     ping_from bob "$CONTRACTORS_GW"
check "carol -> her gateway $ADMINS_GW"        ping_from carol "$ADMINS_GW"
check "alice -> bob blocked"             not ping_from alice "$B"
check "bob -> alice blocked"             not ping_from bob "$A"
check "alice -> carol blocked"           not ping_from alice "$C"
check "carol -> alice blocked"           not ping_from carol "$A"
check "carol -> bob blocked"             not ping_from carol "$B"
check "alice -> RADIUS server blocked"   not ping_tunnel alice 172.30.0.20
check "alice -> Docker network blocked"  not ping_tunnel alice 172.30.0.1
A6=$(vpn_ip6 alice); B6=$(vpn_ip6 bob)
check "alice -> her IPv6 gateway $STAFF_GW6"    ping_from alice "$STAFF_GW6"
check "bob -> his IPv6 gateway $CONTRACTORS_GW6" ping_from bob "$CONTRACTORS_GW6"
check "alice -> bob blocked (IPv6)"      not ping_from alice "$B6"
check "bob -> alice blocked (IPv6)"      not ping_from bob "$A6"
check "alice -> RADIUS server blocked (IPv6)"  not ping_tunnel alice fd00:172:30::20
check "alice -> Docker network blocked (IPv6)" not ping_tunnel alice fd00:172:30::1

echo "== RADIUS routes (the groups' Framed-Route / Framed-IPv6-Route)"
# bob is split-tunnel, so this route can only come from RADIUS.
check "bob has a route to $ROUTE_TARGET via tun0" sh -c "docker exec $PREFIX-bob ip route get $ROUTE_TARGET | grep -q 'dev tun0'"
check "bob has a route to $ROUTE_TARGET6 via tun0" sh -c "docker exec $PREFIX-bob ip -6 route get $ROUTE_TARGET6 | grep -q 'dev tun0'"
if ip -4 -o addr show | grep -q " $ROUTE_TARGET/"; then
    for u in alice bob carol; do check "$u -> $ROUTE_TARGET (on this host)" ping_from "$u" "$ROUTE_TARGET"; done
    # Routed, not NATed: the host must see bob's VPN address as the source.
    if command -v tcpdump >/dev/null 2>&1; then
        check "host sees bob's real address $B (no NAT)" tcpdump_src "$B" icmp bob "$ROUTE_TARGET"
        check "a spoofed source address from bob is dropped" spoof_dropped bob 10.20.2.250 "$B" 4 "$ROUTE_TARGET"
    else
        skip "host sees real client address (no NAT)" "tcpdump not installed"
    fi
else
    skip "ping $ROUTE_TARGET" "address not configured on this host"
fi
if ip -6 -o addr show | grep -q " $ROUTE_TARGET6/"; then
    for u in alice bob; do check "$u -> $ROUTE_TARGET6 (on this host)" ping_from "$u" "$ROUTE_TARGET6"; done
    if command -v tcpdump >/dev/null 2>&1; then
        check "host sees bob's real IPv6 address $B6 (no NAT)" tcpdump_src "$B6" icmp6 bob "$ROUTE_TARGET6"
        check "a spoofed IPv6 source address from bob is dropped" spoof_dropped bob 2001:db8:20:2::bad "$B6" 6 "$ROUTE_TARGET6"
    else
        skip "host sees real client IPv6 address (no NAT)" "tcpdump not installed"
    fi
else
    skip "ping $ROUTE_TARGET6" "address not configured on this host"
fi

echo "== disconnect and accounting"
check "bob holds a lease"                has_lease bob
# Acct-Session-Id of bob's current session, so older records can't match.
SID=$($DC exec -T openvpn python3 -c "import sys; sys.path.insert(0, '/etc/openvpn/scripts'); import vpnlib; print(''.join(l['session_id'] for l in vpnlib.list_leases().values() if l['username'] == 'bob'))")
docker stop -t 10 "$PREFIX-bob" >/dev/null
check "bob's lease released on disconnect"  wait_for 15 no_lease bob
check "bob's addresses freed in vpn_ippool" wait_for 10 no_db_lease bob
check "Accounting-Stop for bob's session in radacct (IPv4 + IPv6)" wait_for 10 acct_stopped "$SID"
check "bob's group Session-Timeout (28800) applied" sh -c "$DC logs openvpn 2>&1 | grep -q 'bob/.*session-timeout 28800'"

echo "== IPv6 transport"
if [ -n "$REMOTE6" ]; then
    echo "      bob reconnects to [$REMOTE6]:$PORT"
    start_client bob client6.ovpn
    check "bob connects over IPv6, gets an IPv4 in contractors"  wait_for 30 in_pool bob 10.20.2.
    check "... and an IPv6 in contractors"                       wait_for 10 in_pool6 bob 2001:db8:20:2:
    check "... and reaches his IPv6 gateway"                     ping_from bob "$CONTRACTORS_GW6"
else
    skip "IPv6 transport" "this host has no global IPv6 address (set E2E_REMOTE6)"
fi

echo "== lease renewal on re-authentication"
# A fresh connection for alice that renegotiates every 15 s, so the server
# re-authenticates her (hourly in production) while the test watches.
T1=$(date -u +%Y-%m-%dT%H:%M:%SZ)
start_client alice client.ovpn --reneg-sec 15
wait_for 30 in_pool alice 10.8.1.; wait_for 10 in_pool6 alice 2001:
A=$(vpn_ip alice); A6=$(vpn_ip6 alice)
check "alice reconnects with $A and $A6"       leased alice 4 "$A"
check "alice is re-authenticated (renegotiation)" wait_for 45 reauthenticated alice "$T1"
sleep 2
check "... keeps her IPv4 address"             sh -c "[ \"\$1\" = \"\$2\" ]" _ "$(vpn_ip alice)" "$A"
check "... keeps her IPv6 address"             sh -c "[ \"\$1\" = \"\$2\" ]" _ "$(vpn_ip6 alice)" "$A6"
check "... and holds exactly her two leases"   sh -c "[ \"\$1\" = 2 ]" _ "$(lease_count alice)"
check "... which are still hers in vpn_ippool" leased alice 6 "$A6"

echo "== deferred authentication (RADIUS down: logins fail, tunnels keep working)"
# FreeRADIUS is frozen while bob logs in. auth.py defers the decision, so
# OpenVPN keeps forwarding carol's traffic (connected since the start, default
# renegotiation) while bob's RADIUS request runs out of retries; a blocking
# hook would stall the whole server for that time. bob is then refused
# (fail-closed). alice is stopped first: her 15 s renegotiation would hit
# the frozen RADIUS too, and a client-side short reneg-sec switches keys
# before the server has authenticated them (an OpenVPN limitation).
docker rm -f "$PREFIX-alice" >/dev/null 2>&1
$DC pause freeradius >/dev/null 2>&1
start_client bob client.ovpn
sleep 1
check "carol's tunnel keeps working while bob's login waits" ping_steady carol "$ADMINS_GW"
check "bob is refused while RADIUS is down (fail-closed)" wait_for 20 sh -c "docker logs $PREFIX-bob 2>&1 | grep -q AUTH_FAILED"
$DC unpause freeradius >/dev/null 2>&1
zombies=$($DC exec -T openvpn sh -c 'cat /proc/[0-9]*/status 2>/dev/null' </dev/null | grep -c '^State:[[:space:]]*Z')
check "no zombie processes left by the hooks' workers" sh -c "[ \"\$1\" = 0 ]" _ "$zombies"

echo "== pool admin tool (host/vpn-pool.sh), without applying"
# Adds a temporary pool, checks it is validated and reported as pending, and
# removes it again; openvpn is not restarted, so no client notices.
POOL="sh host/vpn-pool.sh"
pool_listed() { $POOL list </dev/null | grep -q "^e2etest .*$1"; }
check "add a pool with flags"                    $POOL add e2etest --cidr 10.99.0.0/24 --cidr6 2001:db8:99::/64 --dns "10.99.0.53 2001:db8:99::53" --domain e2e.example.com --route 192.168.99.0/24
check "... stored with its gateways and settings" sh -c "[ \"\$1\" = '10.99.0.1 2001:db8:99::1 0' ] && [ \"\$2\" = 2 ]" _ \
      "$(sql_root "SELECT CONCAT_WS(' ', gateway, gateway6, redirect_gateway) FROM vpn_pools WHERE name = 'e2etest'")" \
      "$(sql_root "SELECT COUNT(*) FROM vpn_settings WHERE pool_name = 'e2etest'")"
check "... listed as waiting for a restart"      pool_listed "new: restart openvpn"
check "... while the running pools stay active"  sh -c "$POOL list </dev/null | grep -q '^staff .*active'"
check "a duplicate name is refused"              not $POOL add e2etest --cidr 10.98.0.0/24
check "an overlapping pool is refused"           not $POOL add e2eover --cidr 10.99.0.128/25
check "a pool in the Docker network is refused"  not $POOL add e2eover --cidr 172.30.0.64/28
check "... and nothing was written"              sh -c "[ \"\$1\" = 0 ]" _ "$(sql_root "SELECT COUNT(*) FROM vpn_pools WHERE name = 'e2eover'")"
check "a pool used by a group can't be removed"  not $POOL remove staff
check "remove the temporary pool"                $POOL remove e2etest
check "... gone, with its settings and routes"   sh -c "[ \"\$1\" = 0 ]" _ "$(sql_root "SELECT (SELECT COUNT(*) FROM vpn_pools WHERE name = 'e2etest') + (SELECT COUNT(*) FROM vpn_settings WHERE pool_name = 'e2etest') + (SELECT COUNT(*) FROM vpn_pool_routes WHERE pool_name = 'e2etest')")"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$FAILS CHECK(S) FAILED"; fi
exit "$FAILS"
