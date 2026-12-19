# Database and RADIUS server

The stack bundles MySQL and FreeRADIUS, and either can be replaced by an external server. Back to the [README](../README.md).

## Bundled database (default)

With `mysql` in `COMPOSE_PROFILES`, the `mysql` service is MySQL 8.4 on the private network, with no published port. Its data is in `data/mysql/`.

On its first start (empty `data/mysql/`), it runs [mysql/init/](../mysql/init/):
- the FreeRADIUS schema;
- [02-pools.sql](../mysql/init/02-pools.sql): the pool tables, `vpn_ippool` and the `vpn_leases` view;
- [02-vpn.sql](../mysql/init/02-vpn.sql): the one-group-per-user key, the `vpn_users` view, and a trigger that keeps passwords out of the `radpostauth` login log;
- [03-grants.sh](../mysql/init/03-grants.sh): grants that limit FreeRADIUS' database user to reading users and groups, writing accounting and leasing addresses, and create OpenVPN's account (`SQL_OPENVPN_USER`), which may only read the pool tables and maintain `vpn_ippool`;
- the sample pools and users, if `SQL_SAMPLE_DATA=true`.

These scripts never run again. Later schema changes must be applied by hand (see [Upgrading](upgrading.md)).

## External MySQL / MariaDB

1. Remove `mysql` from `COMPOSE_PROFILES` and set `SQL_HOST`, `SQL_PORT`, `SQL_DATABASE`, `SQL_USER`, `SQL_PASSWORD` and `SQL_OPENVPN_PASSWORD` in `.env`. `SQL_ROOT_PASSWORD` is not needed: only the bundled database uses it.
2. On the server, create the database and both users, load `01-schema.sql`, `02-pools.sql` and `02-vpn.sql`, and grant what [03-grants.sh](../mysql/init/03-grants.sh) grants:
   - FreeRADIUS' user: `SELECT` on `radcheck`, `radreply`, `radgroupcheck`, `radgroupreply`, `radusergroup` and `nas`; `SELECT, INSERT, UPDATE` on `radacct`; `INSERT` on `radpostauth`; `SELECT, UPDATE` on `vpn_ippool`;
   - OpenVPN's user: `SELECT` on `vpn_pools`, `vpn_pool_routes` and `vpn_settings`; `SELECT, INSERT, UPDATE, DELETE` on `vpn_ippool`.
3. If the database is reached over an untrusted network, enable the `tls` block in [freeradius/sql](../freeradius/sql). OpenVPN's connection does not use TLS.

For the pool tool ([Managing pools](pools.md)), set `SQL_ADMIN_USER` / `SQL_ADMIN_PASSWORD` to an account that may change the pool tables.

## Availability and logging

- **If the database is unreachable, logins are rejected.** Connected users stay connected until their next re-authentication, which happens hourly. OpenVPN itself waits for the database at startup, and restarts until it is reachable.
- **Accounting goes to `radacct`.** Each session's start, stop, duration, bytes, and IPv4 and IPv6 addresses are recorded there. Logins, both accepted and rejected, are recorded in `radpostauth` (without passwords).

## External RADIUS server

To use an external RADIUS server instead of the bundled FreeRADIUS:

1. **In `.env`:** remove `freeradius` from `COMPOSE_PROFILES` (e.g. `COMPOSE_PROFILES=mysql`), and set `RADIUS_SERVER=<host>`, plus `RADIUS_AUTH_PORT` / `RADIUS_ACCT_PORT` if they aren't 1812 / 1813. Stop and remove the bundled one: `docker compose rm -sf freeradius`, then `docker compose up -d`.
2. **Register this host as a client** on that server, with the same `RADIUS_SECRET`. Requests leave through Docker's outbound NAT, so they come from the Docker host's address, not the container's; if the server is reached over IPv6, register the host's IPv6 address too.
3. **Allow UDP 1812 and 1813** from the host to the server on every firewall in between. Accounting matters: its Stop frees the session's addresses.
4. **Configure it like the bundled one.** The server must use the same database as OpenVPN (`SQL_HOST`), because OpenVPN fills `vpn_ippool` there at startup and the server assigns addresses from it. For FreeRADIUS 3.2, use this project's [freeradius/default](../freeradius/default) site, [freeradius/sql](../freeradius/sql), [freeradius/sqlippool](../freeradius/sqlippool) and [freeradius/ippool-queries.conf](../freeradius/ippool-queries.conf). Another server must behave the same: return the group's `Framed-Pool` (and optional route attributes), assign `Framed-IP-Address` / `Framed-IPv6-Address` from `vpn_ippool` keyed by `User-Name` and `NAS-Port-Id`, renew the lease on re-authentication, free it on Accounting-Stop, and reject users without a pool or with a full pool.
5. **VPN clients can't reach it:** OpenVPN resolves `RADIUS_SERVER` at startup and blocks its addresses for VPN clients, like the Docker network.

`tests/e2e.sh` needs the bundled FreeRADIUS and database.
