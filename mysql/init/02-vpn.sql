-- Project-specific additions to the FreeRADIUS schema (run after 01-schema.sql).
--
-- The VPN's data model on top of the standard tables:
--   radcheck       username -> password (Crypt-Password or Cleartext-Password)
--   radusergroup   username -> its one group
--   radgroupreply  group    -> Framed-Pool (a pool name from vpn_pools, see 02-pools.sql),
--                             Framed-Route / Framed-IPv6-Route (one row each),
--                             optional Session-Timeout and Class
--
-- For an external server: mysql radius < 02-vpn.sql

-- One group per user. FreeRADIUS would otherwise stop at the first group by
-- priority (no Fall-Through), so a second group would silently do nothing.
ALTER TABLE radusergroup ADD UNIQUE KEY one_group_per_user (username);

-- FreeRADIUS' stock post-auth query stores the User-Password in
-- radpostauth.pass, for successful and failed logins alike. Never keep it.
CREATE TRIGGER radpostauth_no_password BEFORE INSERT ON radpostauth
FOR EACH ROW SET NEW.pass = '';

-- Overview for admins: one row per user with group, pool, routes and
-- timeout. A NULL pool means the user is refused at connect.
CREATE OR REPLACE VIEW vpn_users AS
SELECT u.username,
       g.groupname,
       (SELECT r.value FROM radgroupreply r
         WHERE r.groupname = g.groupname AND r.attribute = 'Framed-Pool'
         ORDER BY r.id LIMIT 1) AS pool,
       (SELECT GROUP_CONCAT(r.value ORDER BY r.id SEPARATOR ' ') FROM radgroupreply r
         WHERE r.groupname = g.groupname AND r.attribute = 'Framed-Route') AS routes,
       (SELECT GROUP_CONCAT(r.value ORDER BY r.id SEPARATOR ' ') FROM radgroupreply r
         WHERE r.groupname = g.groupname AND r.attribute = 'Framed-IPv6-Route') AS routes6,
       (SELECT r.value FROM radgroupreply r
         WHERE r.groupname = g.groupname AND r.attribute = 'Session-Timeout'
         ORDER BY r.id LIMIT 1) AS session_timeout
FROM (SELECT DISTINCT username FROM radcheck) u
LEFT JOIN radusergroup g ON g.username = u.username;
