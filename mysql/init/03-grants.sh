#!/bin/sh
# Least privilege for FreeRADIUS. The mysql image grants $MYSQL_USER ALL on
# $MYSQL_DATABASE; FreeRADIUS only needs to read the user/group tables and
# write accounting and the login log. Admins manage users as root (or their
# own admin account).
#
# Sourced by the mysql image's entrypoint on first start only.
# For an external server, run the same statements by hand with your names.
# No "set -u" or "exit": the image sources non-executable init scripts into
# its own entrypoint shell.
set -e

mysql --protocol=socket -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" <<SQL
REVOKE ALL PRIVILEGES ON \`$MYSQL_DATABASE\`.* FROM '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radcheck      TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radreply      TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radgroupcheck TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radgroupreply TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.radusergroup  TO '$MYSQL_USER'@'%';
GRANT SELECT ON \`$MYSQL_DATABASE\`.nas           TO '$MYSQL_USER'@'%';
GRANT SELECT, INSERT, UPDATE ON \`$MYSQL_DATABASE\`.radacct TO '$MYSQL_USER'@'%';
GRANT INSERT ON \`$MYSQL_DATABASE\`.radpostauth   TO '$MYSQL_USER'@'%';
SQL
echo "03-grants: $MYSQL_USER restricted to FreeRADIUS' needs"
