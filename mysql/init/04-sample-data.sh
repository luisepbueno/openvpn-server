#!/bin/sh
# Sample groups and users for testing (tests/e2e.sh depends on them).
# Loaded on first start only, and only when SQL_SAMPLE_DATA=true.
#
# Groups map to pools in openvpn/pools.json:
#   staff        -> pool staff,       sample routes
#   contractors  -> pool contractors, sample routes, 8 h Session-Timeout
#   admins       -> pool admins (IPv4-only: its IPv6 route is skipped), Class
# Users: alice (staff), bob (contractors), carol (admins), and dave, who has
# a password but no group and is therefore refused at connect.
# No "set -u" or "exit": the image sources non-executable init scripts into
# its own entrypoint shell.
set -e

case "${SQL_SAMPLE_DATA:-false}" in
    1|true|yes) LOAD_SAMPLES=1 ;;
    *) LOAD_SAMPLES=0; echo "04-sample-data: skipped (SQL_SAMPLE_DATA is not true)" ;;
esac

if [ "$LOAD_SAMPLES" = 1 ]; then
    mysql --protocol=socket -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" <<'SQL'
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES
  ('staff',       'Framed-Pool',       ':=', 'staff'),
  ('staff',       'Framed-Route',      '+=', '10.255.255.1/32'),
  ('staff',       'Framed-IPv6-Route', '+=', '2001:db8:ffff::1/128'),
  ('contractors', 'Framed-Pool',       ':=', 'contractors'),
  ('contractors', 'Framed-Route',      '+=', '10.255.255.1/32'),
  ('contractors', 'Framed-IPv6-Route', '+=', '2001:db8:ffff::1/128'),
  ('contractors', 'Session-Timeout',   ':=', '28800'),
  ('admins',      'Framed-Pool',       ':=', 'admins'),
  ('admins',      'Framed-Route',      '+=', '10.255.255.1/32'),
  ('admins',      'Framed-IPv6-Route', '+=', '2001:db8:ffff::1/128'),
  ('admins',      'Class',             ':=', 'admins');

-- Cleartext passwords for testing only; use Crypt-Password in production.
INSERT INTO radcheck (username, attribute, op, value) VALUES
  ('alice', 'Cleartext-Password', ':=', 'alice-password'),
  ('bob',   'Cleartext-Password', ':=', 'bob-password'),
  ('carol', 'Cleartext-Password', ':=', 'carol-password'),
  ('dave',  'Cleartext-Password', ':=', 'dave-password');

INSERT INTO radusergroup (username, groupname, priority) VALUES
  ('alice', 'staff', 1),
  ('bob',   'contractors', 1),
  ('carol', 'admins', 1);
SQL
    echo "04-sample-data: sample users loaded (alice, bob, carol, dave)"
fi
