# Managing users and groups

FreeRADIUS reads users and groups from MySQL with its standard schema, through [freeradius/sql](../freeradius/sql). Every user is in exactly **one group**. The group supplies the pool and the routes. Back to the [README](../README.md).

## Tables

| Table | Rows | Meaning |
|---|---|---|
| `radcheck` | `alice`, `Crypt-Password`, `:=`, `$6$…` | the user's password |
| `radusergroup` | `alice`, `staff` | the user's group (one per user, enforced by a unique key) |
| `radgroupreply` | `staff`, `Framed-Pool`, `:=`, `staff` | the group's pool: a `name` from `vpn_pools` |
| `radgroupreply` | `staff`, `Framed-Route`, `+=`, `10.255.255.1/32` | one row per IPv4 route |
| `radgroupreply` | `staff`, `Framed-IPv6-Route`, `+=`, `2001:db8:ffff::1/128` | one row per IPv6 route |
| `radgroupreply` | `contractors`, `Session-Timeout`, `:=`, `28800` | optional: maximum session length in seconds |
| `radgroupreply` | `admins`, `Class`, `:=`, `admins` | optional: echoed back in accounting |

How the attributes are used:
- **`Framed-Route`:** RFC 2865 form, `"<prefix>/<len> [<gateway> <metric>]"`. Only the prefix is used, since the route always points into the tunnel.
- **Bad routes are skipped, not fatal.** Routes that can't be parsed, a default route (`0.0.0.0/0`; use the pool's `redirect_gateway` instead), or routes overlapping the VPN subnet are skipped and logged. The login still succeeds.
- **`Framed-IPv6-Route`** works the same (RFC 3162). It is skipped, and logged, for groups whose pool has no `cidr6`.
- **A user without a group gets no pool** and is refused.
- **Routes only install paths.** Whether the user may actually reach a network is decided by the upstream firewall.

**Changes take effect at the user's next login.** No restart is needed. Connected users keep their pool and routes until they reconnect.

## Recipes

Open a MySQL shell as root:

```sh
docker compose exec mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" radius'
```

```sql
-- Overview: one row per user with group, pool, routes and timeout (NULL pool = refused)
SELECT * FROM vpn_users;

-- New group for an existing pool, with two routes
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES
  ('support', 'Framed-Pool',       ':=', 'contractors'),
  ('support', 'Framed-Route',      '+=', '10.20.0.0/16'),
  ('support', 'Framed-IPv6-Route', '+=', '2001:db8:20::/48');

-- New user in that group (hash generated as shown below)
INSERT INTO radcheck (username, attribute, op, value) VALUES ('erin', 'Crypt-Password', ':=', '$6$...');
INSERT INTO radusergroup (username, groupname) VALUES ('erin', 'support');

-- Move a user to another group
UPDATE radusergroup SET groupname = 'staff' WHERE username = 'erin';

-- Add or remove a route for a whole group
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES ('staff', 'Framed-Route', '+=', '192.0.2.0/24');
DELETE FROM radgroupreply WHERE groupname = 'staff' AND attribute = 'Framed-Route' AND value = '192.0.2.0/24';

-- Change a password, or disable / delete a user
UPDATE radcheck SET value = '$6$...' WHERE username = 'erin' AND attribute = 'Crypt-Password';
INSERT INTO radcheck (username, attribute, op, value) VALUES ('erin', 'Auth-Type', ':=', 'Reject');
DELETE FROM radcheck WHERE username = 'erin'; DELETE FROM radusergroup WHERE username = 'erin';
```

## Passwords

Store passwords as SHA-512 crypt hashes (`Crypt-Password`), not `Cleartext-Password`, which only the sample users use. To generate a hash, run this and enter the password at the prompt:

```sh
docker compose run --rm pki openssl passwd -6
```

(The server image has no openssl; the `pki` tools container does, and it never touches the running stack.)

## New pools

A new pool needs a row in `vpn_pools` and an OpenVPN restart first (see [Managing pools](pools.md)). A group whose `Framed-Pool` doesn't match a loaded pool is refused, and the refusal is logged.
