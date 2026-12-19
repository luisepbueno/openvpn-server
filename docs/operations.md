# Operations

Day-to-day commands for checking and troubleshooting a running stack. Run them from the project directory on the Docker host (as root on a hardened host). Back to the [README](../README.md).

## Status and checks

```sh
docker compose exec openvpn radtest.py alice alice-password       # RADIUS round-trip: the group's pool and routes
docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py leases   # sessions on this server
docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py check    # pools as loaded at startup
docker compose exec openvpn cat /run/openvpn/status.log            # connected clients
docker compose exec openvpn nft list table inet vpn               # client isolation rules
sh host/vpn-routes.sh status                                       # host routes (as root)
sh host/vpn-pool.sh list                                           # pools, leases, pending restarts
docker compose logs openvpn | grep DCO                             # "DCO device tun0 opened" when offload is on
```

In MySQL, `SELECT * FROM vpn_leases;` shows who has which address, and `SELECT * FROM vpn_users;` shows every user's group, pool and routes.

Use `docker compose exec` (not `run`) for the `openvpn` service while the stack is up, and `exec -T` when redirecting output (see [Installation](installation.md#first-start)).

## FreeRADIUS debug output

Set `RADIUS_DEBUG=true` in `.env` and run `docker compose up -d freeradius`, which recreates the container. Debug mode runs `-X`: it handles one request at a time and logs passwords in clear text, so use it only for troubleshooting.

## Common tasks

| Task | Command / where |
|---|---|
| Apply pool changes | `docker compose restart openvpn`, then `systemctl restart vpn-routes` ([Managing pools](pools.md#applying-changes)) |
| After `docker compose down` / `up` | `systemctl restart vpn-routes` ([Routing](routing.md)) |
| Update images | `docker compose build --pull && docker compose up -d` (OpenVPN comes from backports; rebuild regularly) |
| New client profile | `docker compose exec -T openvpn make-profile.sh > client.ovpn` |

## Backup and restore

What to back up:

| Path | Contents | If lost |
|---|---|---|
| `.env` | All secrets and settings | Every service needs new secrets; re-register the host on an external RADIUS server |
| `data/pki/` | CA, server certificate and keys, `tls-crypt` key | Run `init-pki.sh` again and re-issue `client.ovpn` to every user |
| The database (`data/mysql/` with the bundled one) | Users, groups, pools, settings, accounting | Every user, group and pool must be re-created |

`data/vpn/pools.json` needs no backup: OpenVPN rewrites it at every start. Encrypt the backups; `.env` and `data/pki/` hold secrets.

Dump the database instead of copying `data/mysql/` while it runs:

```sh
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysqldump -uroot --single-transaction --triggers "$MYSQL_DATABASE"' | gzip > radius-$(date +%F).sql.gz
```

`radacct` grows with every session. Archive or prune old rows (`acctstoptime` older than your retention period) as your policy requires.

To restore onto a new host: copy the project, `.env` and `data/pki/` back, start the database alone (its first start creates the schema and grants from `.env`), load the dump, then start the rest:

```sh
docker compose up -d mysql
gunzip -c radius-YYYY-MM-DD.sql.gz | docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot "$MYSQL_DATABASE"'
docker compose up -d
systemctl restart vpn-routes
```

Keep `SQL_SAMPLE_DATA=false` in `.env` for a restore. Existing `client.ovpn` files keep working, because the CA and `tls-crypt` key come from the restored `data/pki/`.

## Tests

```sh
docker compose exec openvpn python3 -m unittest discover -s /opt/vpn-tests -v   # unit tests in the container
python -m unittest discover -s openvpn/tests -v                                  # unit tests from a checkout, any OS
sh tests/e2e.sh                                                                  # end-to-end, on the Docker host
```

See [Testing end to end](testing.md) for what the e2e test needs and checks.
