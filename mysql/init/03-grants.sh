#!/bin/sh
# Least privilege for the two database users.
#
# FreeRADIUS ($MYSQL_USER): the mysql image grants it ALL on $MYSQL_DATABASE.
# It only needs to read the user/group tables, write accounting and the login
# log, and lease addresses in vpn_ippool. Admins manage users and pools as
# root (or their own admin account).
#
# OpenVPN ($SQL_OPENVPN_USER, default vpn_openvpn): reads the pool tables at
# startup and fills vpn_ippool.
#
# Sourced by the mysql image's entrypoint on first start only. Safe to run
# again, e.g. after an upgrade (it also resets vpn_openvpn's password):
#   docker compose exec -T mysql sh < mysql/init/03-grants.sh
# For an external server, run the same statements by hand with your names.
# No "set -u" or "exit": the image sources non-executable init scripts into
# its own entrypoint shell.
set -e

OPENVPN_USER=${SQL_OPENVPN_USER:-vpn_openvpn}
if [ -z "${SQL_OPENVPN_PASSWORD:-}" ]; then
    echo "03-grants: SQL_OPENVPN_PASSWORD is not set" >&2
    false
fi

mysql --protocol=socket -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" <<SQL
-- This form removes every privilege at every level and, unlike
-- "REVOKE ALL ON db.*", doesn't fail when there is none: the script can run again.
REVOKE ALL PRIVILEGES, GRANT OPTION FROM '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radcheck      TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radreply      TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radgroupcheck TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radgroupreply TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radusergroup  TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.nas           TO '$MYSQL_USER'@'%';
GRANT SELECT, INSERT, UPDATE ON \`$MYSQL_DATABASE\`.radacct TO '$MYSQL_USER'@'%';
GRANT INSERT ON \`$MYSQL_DATABASE\`.radpostauth   TO '$MYSQL_USER'@'%';
GRANT SELECT, UPDATE ON \`$MYSQL_DATABASE\`.vpn_ippool TO '$MYSQL_USER'@'%';

CREATE USER IF NOT EXISTS '$OPENVPN_USER'@'%' IDENTIFIED BY '$SQL_OPENVPN_PASSWORD';
ALTER USER '$OPENVPN_USER'@'%' IDENTIFIED BY '$SQL_OPENVPN_PASSWORD';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM '$OPENVPN_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.vpn_pools       TO '$OPENVPN_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.vpn_pool_routes TO '$OPENVPN_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.vpn_settings    TO '$OPENVPN_USER'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON \`$MYSQL_DATABASE\`.vpn_ippool TO '$OPENVPN_USER'@'%';
SQL
echo "03-grants: $MYSQL_USER restricted to FreeRADIUS' needs, $OPENVPN_USER to OpenVPN's"
