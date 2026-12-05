-- Upgrade: resolvers and domain per pool, in vpn_settings.
--
-- Before: vpn_settings held global defaults (name, value), and vpn_pools had
-- dns / domain columns that replaced them (NULL = inherit, '' = none).
-- After:  vpn_settings has one row per pool and setting (pool_name, name,
-- value), with no defaults, and vpn_pools has no dns / domain columns.
--
-- Every pool keeps exactly the resolvers and domain it pushed before: the
-- old defaults are copied into each pool that inherited them, without IPv6
-- resolvers for IPv4-only pools (the old code left those out too).
--
-- Run once, as root, then restart openvpn:
--   docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot "$MYSQL_DATABASE"' < mysql/upgrade/2026-12-05-settings-per-pool.sql
--   docker compose restart openvpn
-- It fails without changing anything if vpn_pools has no dns column (already
-- upgraded, or a fresh database).

SELECT dns, domain FROM vpn_pools LIMIT 0;

CREATE TABLE vpn_settings_new (
  pool_name varchar(64)   NOT NULL,
  name      varchar(32)   NOT NULL,
  value     varchar(1024) NOT NULL DEFAULT '',
  PRIMARY KEY (pool_name, name),
  CONSTRAINT vpn_settings_name CHECK (name IN ('dns', 'domain')),
  CONSTRAINT vpn_settings_pool FOREIGN KEY (pool_name) REFERENCES vpn_pools (name)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE = INNODB;

INSERT INTO vpn_settings_new (pool_name, name, value)
SELECT pool_name, name, value FROM (
  SELECT p.name AS pool_name, 'dns' AS name,
         CASE
           WHEN p.dns IS NOT NULL THEN p.dns
           -- Inherited by an IPv4-only pool: drop the IPv6 resolvers.
           WHEN p.cidr6 IS NULL THEN TRIM(REGEXP_REPLACE(IFNULL(d.value, ''), '(^| )[^ ]*:[^ ]*', ''))
           ELSE IFNULL(d.value, '')
         END AS value
  FROM vpn_pools p LEFT JOIN vpn_settings d ON d.name = 'dns'
  UNION ALL
  SELECT p.name, 'domain', IFNULL(p.domain, IFNULL(m.value, ''))
  FROM vpn_pools p LEFT JOIN vpn_settings m ON m.name = 'domain'
) AS s
WHERE TRIM(value) <> '';

DROP TABLE vpn_settings;
RENAME TABLE vpn_settings_new TO vpn_settings;
ALTER TABLE vpn_pools DROP COLUMN dns, DROP COLUMN domain;

SELECT * FROM vpn_settings ORDER BY pool_name, name;
