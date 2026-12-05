-- VPN address pools (run after 01-schema.sql). Every statement is
-- idempotent, so it can be run again. Databases created with an older
-- layout need the scripts in mysql/upgrade/ instead.
--
--   docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot "$MYSQL_DATABASE"' < mysql/init/02-pools.sql
--
-- A group's Framed-Pool (radgroupreply) names a row of vpn_pools. OpenVPN
-- reads these tables at startup, validates them and fills vpn_ippool, from
-- which FreeRADIUS (sqlippool, freeradius/sqlippool) assigns each client's
-- addresses. Change pools here, then restart openvpn (which also frees every
-- lease) and the host's vpn-routes service.

-- One row per pool. Every pool is its own subnet with its own gateway, an
-- address of the server's tun0. Pools must not overlap.
CREATE TABLE IF NOT EXISTS vpn_pools (
  name             varchar(64)   NOT NULL,           -- = the Framed-Pool value
  cidr             varchar(18)   NOT NULL,           -- IPv4 subnet, /16 to /30
  gateway          varchar(15)   NOT NULL,           -- host address inside cidr
  cidr6            varchar(43)   DEFAULT NULL,       -- IPv6 subnet, /64 to /124; NULL = IPv4-only
  gateway6         varchar(39)   DEFAULT NULL,       -- NULL = cidr6's first address (::1)
  redirect_gateway tinyint(1)    NOT NULL DEFAULT 0, -- 1 = full tunnel, 0 = split tunnel
  PRIMARY KEY (name)
) ENGINE = INNODB;

-- Routes pushed to every client of a pool (IPv4 or IPv6 prefixes), in
-- addition to the group's Framed-Route / Framed-IPv6-Route.
CREATE TABLE IF NOT EXISTS vpn_pool_routes (
  id        int unsigned NOT NULL AUTO_INCREMENT,
  pool_name varchar(64)  NOT NULL,
  prefix    varchar(43)  NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY pool_prefix (pool_name, prefix),
  CONSTRAINT vpn_pool_routes_pool FOREIGN KEY (pool_name) REFERENCES vpn_pools (name)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = INNODB;

-- Client settings per pool, one row per setting:
--   dns     resolvers pushed to the pool's clients, space-separated, IPv4
--           and/or IPv6 (IPv6 ones only in pools with a cidr6)
--   domain  the DNS domain (suffix / search domain) pushed to them
-- No defaults: a pool without a row (or with an empty value) pushes none.
CREATE TABLE IF NOT EXISTS vpn_settings (
  pool_name varchar(64)   NOT NULL,
  name      varchar(32)   NOT NULL,
  value     varchar(1024) NOT NULL DEFAULT '',
  PRIMARY KEY (pool_name, name),
  CONSTRAINT vpn_settings_name CHECK (name IN ('dns', 'domain')),
  CONSTRAINT vpn_settings_pool FOREIGN KEY (pool_name) REFERENCES vpn_pools (name)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = INNODB;

-- The addresses FreeRADIUS hands out: one row per address, IPv4 and IPv6.
-- Maintained by OpenVPN at startup (vpnlib.py sync-pools); don't edit by
-- hand. A row is leased while expiry_time is in the future; the lease key is
-- nas (NAS-Identifier) + pool_key (User-Name/NAS-Port-Id, one connection).
CREATE TABLE IF NOT EXISTS vpn_ippool (
  id          int unsigned     NOT NULL AUTO_INCREMENT,
  pool_name   varchar(64)      NOT NULL,
  family      tinyint unsigned NOT NULL,
  address     varchar(45)      NOT NULL,
  nas         varchar(64)      NOT NULL DEFAULT '',
  pool_key    varchar(320)     NOT NULL DEFAULT '',
  username    varchar(253)     NOT NULL DEFAULT '',
  expiry_time datetime         NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY address (address),
  KEY pool_free (pool_name, family, expiry_time),
  KEY session (nas, pool_key, family),
  CONSTRAINT vpn_ippool_family CHECK (family IN (4, 6)),
  CONSTRAINT vpn_ippool_pool FOREIGN KEY (pool_name) REFERENCES vpn_pools (name)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = INNODB;

-- Overview for admins: the addresses currently leased, and to whom.
CREATE OR REPLACE VIEW vpn_leases AS
SELECT pool_name, family, address, username, pool_key, expiry_time
FROM vpn_ippool
WHERE expiry_time > NOW();
