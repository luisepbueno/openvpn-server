#!/bin/sh
# Manage the VPN's address pools from the Docker host (as root, from anywhere):
#
#   host/vpn-pool.sh list
#   host/vpn-pool.sh show <name>
#   host/vpn-pool.sh add                       interactive: asks for every value
#   host/vpn-pool.sh add <name> --cidr 10.30.0.0/24 [--gateway ...] [--cidr6 ...]
#                [--gateway6 ...] [--full-tunnel] [--dns "a b"] [--domain ...] [--route ...]
#   host/vpn-pool.sh remove <name>
#   host/vpn-pool.sh --apply add|remove ...    and apply the change right away
#
# The work is done by vpn-pool.py inside the openvpn container, which
# validates a new pool against the existing ones with the same code OpenVPN
# uses at startup, before writing anything. This wrapper passes it the
# database admin account from .env: SQL_ADMIN_USER / SQL_ADMIN_PASSWORD if
# set (e.g. for an external database), otherwise root with
# SQL_ROOT_PASSWORD. The password goes through the environment, never the
# command line.
#
# A pool change takes effect when openvpn restarts, which disconnects every
# client (they reconnect on their own); after that, vpn-routes must
# reinstall the host routes. With --apply, or when you answer yes at the
# prompt, this script does both.
set -eu

DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

# envval <NAME>: value of NAME from .env (last occurrence, quotes stripped).
envval() {
    [ -f "$DIR/.env" ] || return 0
    sed -n "s/^$1=//p" "$DIR/.env" | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"
}

APPLY=0
if [ "${1:-}" = --apply ]; then APPLY=1; shift; fi
CMD=${1:-}
case "$CMD" in
list|show|add|remove) ;;
*) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac

ADMIN_USER=$(envval SQL_ADMIN_USER)
ADMIN_PASSWORD=$(envval SQL_ADMIN_PASSWORD)
if [ -z "$ADMIN_PASSWORD" ]; then
    ADMIN_USER=root
    ADMIN_PASSWORD=$(envval SQL_ROOT_PASSWORD)
fi
[ -n "$ADMIN_PASSWORD" ] || { echo "vpn-pool: set SQL_ROOT_PASSWORD (or SQL_ADMIN_PASSWORD) in $DIR/.env" >&2; exit 1; }
SQL_ADMIN_USER=${ADMIN_USER:-root}
SQL_ADMIN_PASSWORD=$ADMIN_PASSWORD
export SQL_ADMIN_USER SQL_ADMIN_PASSWORD

cd "$DIR"
# A terminal for the interactive mode; -T otherwise (scripts, pipes).
TTY=-T
if [ -t 0 ] && [ -t 1 ]; then TTY=""; fi
# shellcheck disable=SC2086
docker compose exec $TTY -e SQL_ADMIN_USER -e SQL_ADMIN_PASSWORD openvpn vpn-pool.py "$@" || exit $?

case "$CMD" in add|remove) ;; *) exit 0 ;; esac
if [ "$APPLY" = 0 ] && [ -t 0 ]; then
    printf 'Apply now? This restarts openvpn and disconnects every client. [y/N] '
    read -r answer || answer=""
    case "$answer" in y*|Y*) APPLY=1 ;; esac
fi
if [ "$APPLY" = 0 ]; then
    echo "vpn-pool: not applied yet. Later: host/vpn-pool.sh list shows what is pending;" \
         "docker compose restart openvpn && systemctl restart vpn-routes applies it."
    exit 0
fi

SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker compose restart openvpn
# Wait for OpenVPN to load the pools (and rewrite data/vpn/pools.json) before
# the host routes are rebuilt from that file.
n=60
until docker compose logs --since "$SINCE" openvpn 2>/dev/null | grep -q "Initialization Sequence Completed"; do
    n=$((n - 1))
    if [ "$n" -le 0 ]; then
        echo "vpn-pool: openvpn did not come up; see: docker compose logs openvpn" >&2
        exit 1
    fi
    sleep 1
done
if systemctl is-enabled --quiet vpn-routes 2>/dev/null; then
    systemctl restart vpn-routes
    echo "vpn-pool: openvpn restarted, host routes reinstalled (vpn-routes)"
else
    sh "$DIR/host/vpn-routes.sh" up
fi
