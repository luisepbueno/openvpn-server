#!/bin/sh
# Sample groups and users for testing (tests/e2e.sh depends on them).
# Loaded on first start only, and only when SQL_SAMPLE_DATA=true.
#
# Pools (vpn_pools), each its own subnet and gateway:
#   staff        10.8.1.0/24  + 2001:db8:8:1::/64
#   contractors  10.20.2.0/24 + 2001:db8:20:2::/64 (outside 10.8/16 on
#                purpose), with a pool route 192.168.50.0/24
#   admins       10.8.10.0/24, IPv4-only
# each with its resolvers and domain (vpn_settings).
# Groups map to these pools:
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
INSERT INTO vpn_pools (name, cidr, gateway, cidr6, gateway6) VALUES
  ('staff',       '10.8.1.0/24',  '10.8.1.1',  '2001:db8:8:1::/64',  '2001:db8:8:1::1'),
  ('contractors', '10.20.2.0/24', '10.20.2.1', '2001:db8:20:2::/64', '2001:db8:20:2::1'),
  ('admins',      '10.8.10.0/24', '10.8.10.1', NULL,                 NULL);

-- Resolvers and domain per pool (admins is IPv4-only: no IPv6 resolver).
INSERT INTO vpn_settings (pool_name, name, value) VALUES
  ('staff',       'dns',    '10.255.255.53 2001:db8:ffff::53'),
  ('staff',       'domain', 'corp.example.com'),
  ('contractors', 'dns',    '10.255.255.53 2001:db8:ffff::53'),
  ('contractors', 'domain', 'corp.example.com'),
  ('admins',      'dns',    '10.255.255.53'),
  ('admins',      'domain', 'corp.example.com');

INSERT INTO vpn_pool_routes (pool_name, prefix) VALUES
  ('contractors', '192.168.50.0/24');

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
    echo "04-sample-data: sample pools and users loaded (alice, bob, carol, dave)"
fi
