# Upgrading

The bundled database runs `mysql/init/` only on its first start, so schema changes to an existing installation are applied by hand. Back to the [README](../README.md).

## Upgrading the pool tables

Schema changes to an existing database come as scripts in [mysql/upgrade/](../mysql/upgrade/), named by date. Run the ones newer than your installation, in order, as root, then restart openvpn:

```sh
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot "$MYSQL_DATABASE"' < mysql/upgrade/2026-12-05-settings-per-pool.sql
docker compose restart openvpn
```

| Script | What it does |
|---|---|
| `2026-12-05-settings-per-pool.sql` | Moves resolvers and domain into `vpn_settings`, per pool. Each pool keeps exactly what it pushed before: the old defaults are copied into every pool that used them. |

On an external database, run the same scripts with an account that may alter the tables.

## Upgrading FreeRADIUS

The FreeRADIUS image is pinned to an exact release in `docker-compose.yml` (`freeradius/freeradius-server:3.2.11`), so a pull never changes it unnoticed. To move to a newer 3.2.x:

1. Change the tag in `docker-compose.yml`.
2. `docker compose pull freeradius && docker compose up -d freeradius`.
3. Run the end-to-end test ([Testing end to end](testing.md)). Its RADIUS, ippool and accounting checks cover the parts that a new version could break.

The bundled schema (`mysql/init/01-schema.sql`) is copied from the image's 3.2.11 schema. If a new release changes that schema, it ships its own upgrade notes; apply them to the database too.

## Upgrading from pools.json

Older versions read the pools from `openvpn/pools.json`. To move an existing installation to the pool tables:

1. Add `SQL_OPENVPN_PASSWORD` to `.env` (`openssl rand -hex 32`), and pull the new version.
2. Recreate the database container so it gets the new variable, then create the tables and grants:
   ```sh
   docker compose up -d mysql
   docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot "$MYSQL_DATABASE"' < mysql/init/02-pools.sql
   docker compose exec -T mysql sh < mysql/init/03-grants.sh
   ```
3. Insert your pools, routes, and each pool's `dns` and `domain` into `vpn_pools`, `vpn_pool_routes` and `vpn_settings` (see [Managing pools](pools.md)). There is no `default_pool` any more: users without a valid pool are refused. Top-level `dns` / `domain` defaults no longer exist either: give every pool its own rows.
4. `docker compose up -d --build`, then `systemctl restart vpn-routes`.
