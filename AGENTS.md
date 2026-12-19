# AGENTS.md

This file is for coding agents working in this repository. The user-facing docs are [README.md](README.md) (overview) and the topic files in [docs/](docs/).

## What this is

One OpenVPN 2.7 server running in Docker, with a single instance on a single UDP port (a dual-stack `udp6` listener). Users authenticate against FreeRADIUS with a username and password stored in MySQL. Each user is in one group (`radusergroup`), and the group's `radgroupreply` rows carry the pool and routes. The RADIUS reply attribute `Framed-Pool` names the user's pool, a row of the MySQL table `vpn_pools`, and FreeRADIUS (`sqlippool`) assigns the user's addresses from that pool out of `vpn_ippool` (`Framed-IP-Address`, `Framed-IPv6-Address`). OpenVPN reads the pool tables at startup, validates them, writes a snapshot for its hooks and fills `vpn_ippool`. Every pool is an independent subnet with its own gateway (`cidr`/`gateway`, optional `cidr6`/`gateway6`), and pools may come from unrelated address ranges. All gateways are addresses of the server's tun0. `Framed-Route` and `Framed-IPv6-Route` attributes add routes to the client. VPN traffic is routed **without NAT** to an upstream firewall (OPNsense in production), which enforces the policy. The container enforces only client isolation and protects its own Docker network. The container image is `debian:trixie-slim`. The host can be any Linux machine that runs Docker, so keep `README.md` and the other `docs/` files host-agnostic and put host-specific setup in `docs/host-*.md` (for example [docs/host-ubuntu-26.04.md](docs/host-ubuntu-26.04.md)).

## Code map

- `openvpn/scripts/vpnlib.py` holds all the shared logic: reading the pool tables from MySQL and filling `vpn_ippool` (`sync_pools`, through `pymysql`), validating pools (`parse_pools`) and loading the snapshot (`load_pools`), checking the addresses FreeRADIUS assigned (`assigned_addresses`), the local session registry, the hand-off from auth to connect, and the RADIUS calls through `pyrad`. It also has a CLI (`sync-pools`, `check`, `server-args`, `tun-addrs`, `write-settings`, `leases`) that `entrypoint.sh` and `tun-up.sh` use.
- `openvpn/scripts/auth.py`, `connect.py` and `disconnect.py` are the OpenVPN hooks. Keep them thin and put the logic in `vpnlib.py`. Their RADIUS traffic runs in background processes (deferred auth, see the invariants).
- `openvpn/scripts/nft-gen.py` builds the nftables ruleset (client isolation and the deny list, no NAT).
- `host/vpn-routes.sh` and `host/vpn-routes.service` set up the host-side routing: one return route per pool via the container on bridge `br-vpn`, optional policy routes to `UPLINK_GATEWAY` / `UPLINK_GATEWAY6`, and IPv6 forwarding. It reads the pools from the snapshot `data/vpn/pools.json`.
- `host/vpn-pool.sh` is the host wrapper for `openvpn/scripts/vpn-pool.py` (`list`, `show`, `add` interactive or with flags, `remove`). It passes the admin DB account from `.env` (`SQL_ADMIN_*`, else root) to `docker compose exec` through the environment, and with `--apply` (or a yes at its prompt) restarts openvpn and vpn-routes. `vpn-pool.py` validates a new pool with `parse_pools` over all pools plus `check_protected` against `/run/openvpn/protected`, before writing. These two `host/` scripts are the only code that runs on the host.
- `openvpn/entrypoint.sh` writes the networks clients must never reach (the Docker network, the RADIUS server) to `/run/openvpn/protected` (`vpnlib.PROTECTED_FILE`), for `nft-gen.py --deny` and `vpn-pool.py`, and runs `vpnlib.py sync-pools` (waits for MySQL, validates the pool tables, writes the snapshot `/var/lib/vpn/pools.json` = host `data/vpn/pools.json`, fills `vpn_ippool` and frees every lease), writes `/run/openvpn/settings.json`, loads nftables, and execs `openvpn` with `--ifconfig` (and `--ifconfig-ipv6`) of the first pool (`vpnlib.py server-args`).
- `openvpn/scripts/tun-up.sh` is OpenVPN's `--up` script (root, before the privilege drop). It adds every pool's gateway to tun0 (`vpnlib.py tun-addrs`).
- `openvpn/server.conf` is the static OpenVPN config.
- `openvpn/radius/dictionary` is the minimal RADIUS dictionary for `pyrad`. Any new attribute you use must be added here.
- `freeradius/clients.conf` lists the RADIUS clients. `freeradius/sql` configures the stock `rlm_sql` module for MySQL; connection settings come from `SQL_*` env vars, and the stock queries come from the image's `queries.conf`.
- `freeradius/sqlippool` defines two `rlm_sqlippool` instances (`sqlippool` for IPv4, `sqlippool6` for IPv6) on `vpn_ippool`; their queries are in `freeradius/ippool-queries.conf`. `freeradius/default` replaces the image's default site: `sql` + `pap`, address assignment in post-auth, and `sql` + both ippool instances in accounting.
- `mysql/init/` is run by the bundled `mysql` service (compose profile `mysql`) on its first start only:
  - `01-schema.sql`: the vendored FreeRADIUS schema;
  - `02-pools.sql`: `vpn_pools`, `vpn_pool_routes`, `vpn_settings` (per pool), `vpn_ippool` and the `vpn_leases` view (idempotent);
  - `02-vpn.sql`: the unique key, trigger and view;
  - `03-grants.sh`: least privilege for FreeRADIUS' user and OpenVPN's user (`SQL_OPENVPN_USER`); safe to re-run;
  - `04-sample-data.sh`: loads the sample pools and users when `SQL_SAMPLE_DATA=true`.

  The `.sh` files are *sourced* by the image's entrypoint, so they must not use `set -u` or `exit`.

## Invariants (do not break)

- **One group per user** (unique key `one_group_per_user` on `radusergroup.username`). FreeRADIUS stops at the first group without `Fall-Through`, so a second group would silently do nothing.
- **Passwords are never stored in `radpostauth`.** The stock post-auth query writes `User-Password` into `pass`, and the `radpostauth_no_password` trigger blanks it. Keep the trigger, including on external databases.
- **FreeRADIUS' database user is least-privilege:** read access to the user/group tables, write access only to `radacct` and `radpostauth`, and `SELECT, UPDATE` on `vpn_ippool`. OpenVPN's user (`vpn_openvpn`) may only read the pool tables and maintain `vpn_ippool`. Admin changes go through root or a separate admin account.
- **If SQL is down, logins are rejected** (fail-closed). `pool { start = 0 }` keeps FreeRADIUS starting while the database is unavailable.
- **Schema changes need a migration.** `mysql/init/` runs only on an empty `data/mysql`, so a schema change must come with SQL for existing databases, in `mysql/upgrade/<date>-<name>.sql` (listed in [docs/upgrading.md](docs/upgrading.md)).

- **The pool tables in MySQL are the single source of truth** for the subnets and gateways. Don't hard-code addresses in `server.conf` or in the scripts. OpenVPN reads them only at startup (`sync-pools`), so pool changes need an openvpn restart, which also re-syncs `vpn_ippool` and frees every lease. Everything else reads the snapshot: the hooks, `tun-up.sh`, `nft-gen.py` and `host/vpn-routes.sh`.
- **Hooks never talk to MySQL.** Only `entrypoint.sh` does (as root, with the `SQL_*` env). An invalid pool table stops the container (fail-closed); pools are validated in one place, `parse_pools`.
- **Addresses come from FreeRADIUS** (`sqlippool` / `sqlippool6` on `vpn_ippool`), never from OpenVPN. `vpn_ippool` has one row per IPv4 client address (every host of `cidr` except the gateway) and, for IPv6 pools, as many random IPv6 addresses. `connect.py` still checks every assigned address against the pool (`assigned_addresses`): a missing or bad IPv4 address refuses the client; a missing or bad IPv6 address only drops IPv6, with a warning.
- **A lease belongs to one connection:** `nas` = NAS-Identifier, `pool_key` = `User-Name/NAS-Port-Id`, where NAS-Port-Id is the client's real `ip:port` (`vpnlib.port_id`). auth, connect, disconnect and the refusal Stop in `connect.py` must all send the same NAS-Port-Id. `radtest.py` sends none, so FreeRADIUS leases nothing for it.
- **Leases are kept alive by re-authentication.** The hourly TLS renegotiation re-runs auth, and `allocate_existing` renews the connection's live lease. `lease_duration` (7200 s) must stay above `reneg-sec` (3600 s), and `auth-gen-token` must not be enabled, or leases expire mid-session. Accounting Stop frees a lease; `connect.py` sends a Stop when it refuses a client after FreeRADIUS assigned addresses.
- **Pools are /16 to /30** (`MAX_POOL_PREFIX`), because every address is a `vpn_ippool` row.
- **No `server` or `ifconfig-pool` directive in `server.conf`.** Addresses come only from `client-connect`. A user without a valid pool must be refused (fail-closed). `server` would also add an `ifconfig-push` constraint that rejects addresses outside the `--ifconfig` subnet, which breaks every pool but the first.
- **Every pool is its own subnet with its own gateway.**
  - There is no supernet; the removed top-level `supernet`/`gateway`/`supernet6`/`gateway6` keys are rejected.
  - `ifconfig-push` uses the pool's netmask.
  - `route-gateway` is pushed per client by `build_client_config`. There is no global one in `entrypoint.sh`.
  - Gateways are never allocated.
  - Every gateway must be on tun0 (`tun-up.sh`), or that pool's clients can't reach it.
- **The firewall, route filter and host routes work on the list of pools** (`vpnlib.pool_networks`), never on a single prefix.
  - nft rules match a set `{ pool, pool }`.
  - A pool that overlaps a `--deny` network (e.g. the Docker network) makes `nft-gen.py` fail, so the container refuses to start. The check is `vpnlib.check_protected`, shared with `vpn-pool.py`.
- **`cidr6` must be /64 to /124** (an OpenVPN limit on tun devices, enforced in `load_pools`). The `--ifconfig-ipv6` "remote" is the first IPv6 pool's subnet-router anycast address, which is never allocated.
- **Every user gets an IPv4 address; IPv6 is optional per pool** and chosen independently (random interface IDs in a /64, generated by `sync-pools`), never derived from the IPv4 address. An exhausted IPv4 pool rejects the login in FreeRADIUS' post-auth; IPv6 is not required (a pool has as many IPv6 as IPv4 rows). IPv4-only `redirect_gateway` pools, and clients that got no IPv6 address, get `block-ipv6` on full tunnel, so IPv6 can't leak.
- **The local session registry is keyed by the IPv4 VPN address,** and the IPv6 address is stored inside the entry. `disconnect.py` finds a session through `ifconfig_pool_remote_ip`. `register` refuses an address that another local session already uses.
- **The auth → connect hand-off is keyed by the client's real `ip_port`.** `auth.py` sees `untrusted_*` and `connect.py` sees `trusted_*`.
- **The hooks run as `nobody` and don't inherit the container env.** They read settings from `/run/openvpn/settings.json`, never from env vars.
- **Accounting failures must never block a login or logout.** Log them and carry on.
- **Hooks never make OpenVPN wait for RADIUS.** OpenVPN is single-threaded; a blocking hook stalls every tunnel.
  - `auth.py` defers: it validates the input, runs `decide()` through `vpnlib.in_background` and exits 2. The worker writes the hand-off (`save_session`) *before* the decision (`write_control`), and writes `0` on any failure. Credentials are read before deferring, because OpenVPN deletes the via-file when the script exits.
  - Accounting in `connect.py` and `disconnect.py` (Start, Stop, the refusal Stop) goes through `vpnlib.in_background`. `connect.py` itself does only local work, so it isn't deferred.
  - `in_background` double-forks; the compose service needs `init: true` (tini as PID 1) to reap the workers. Don't remove it.
  - Without `auth_control_file` in the env (e.g. a manual run), `auth.py` decides inline.
  - The worst-case RADIUS wait, `RADIUS_TIMEOUT` x (`RADIUS_RETRIES` + 1), must stay below OpenVPN's `hand-window` (`vpnlib.HAND_WINDOW`, 60 s). `settings_from_env` refuses anything else, so the container doesn't start. If you set `hand-window` in `server.conf`, update `HAND_WINDOW` too.
- **`pyrad` is imported lazily** inside the RADIUS functions, so the tests run without it.
- **Hook scripts log to stderr** through `vpnlib.log()`, which ends up in `docker compose logs openvpn`.
- **Client isolation is absolute, for both families.** Clients never reach each other, neither through tun0 → tun0 nor hairpinned through the upstream network (traffic arriving from outside with a VPN source address, `ip saddr` or `ip6 saddr`). The drop rules must stay before the accept rules in `nft-gen.py`. Don't reintroduce exceptions such as `peers`.
- **No NAT for VPN traffic.** The upstream firewall must see real client addresses, so don't add masquerading in the container or on the host. Per-group traffic policy belongs upstream.
- **Split tunnel is the default** (`redirect_gateway` defaults to false). In split-tunnel pools, `build_client_config` adds a host route for every pushed resolver that the client's own pool subnet or another route doesn't already cover. Otherwise DNS would be unreachable or would bypass the VPN.
- **`vpn_settings` is per pool** (`pool_name`, `name`, `value`; names `dns` and `domain`, see `POOL_SETTINGS`). There are no global defaults: a pool without a row pushes none. IPv6 resolvers for an IPv4-only pool are a configuration error. `domain` is validated strictly (`_DOMAIN_RE`) because it ends up inside a pushed option string.
- **`Framed-Route` / `Framed-IPv6-Route` values never refuse a login.** Bad, default (`0.0.0.0/0`, `::/0`) and pool-overlapping routes (any pool) are skipped with a warning (`vpnlib.client_routes`), and so are IPv6 routes for IPv4-only pools.
- **The Docker bridge is named `br-vpn` and the container's addresses are fixed (`172.30.0.10`, `fd00:172:30::10`).** `host/vpn-routes.sh` and `freeradius/clients.conf` (clients `openvpn` and `openvpn6`) depend on them.

## Testing

```sh
python -m unittest discover -s openvpn/tests -v        # any OS; fcntl is stubbed on Windows
docker compose exec openvpn python3 -m unittest discover -s /opt/vpn-tests -v
```

- Use only the stdlib `unittest`. Don't add pytest or other test dependencies.
- Changes to the pool sync (`plan_ippool`, `ipv6_addresses`, `sync_pools`), the address checks or the session registry need a test in `openvpn/tests/test_vpnlib.py`. `sync_pools` is tested against a fake DB-API connection, and the RADIUS packets against a fake `pyrad`. The concurrency test runs only on Linux.
- Changes to the firewall need an assertion on the output of `nft-gen.build_ruleset()`, including the rule order.
- `tests/e2e.sh` is the end-to-end test. Run it on the Docker host against a running stack with the sample users and pools. It needs the bundled database with `SQL_SAMPLE_DATA=true`. It covers RADIUS and MySQL (view, password-free login log, grants), the pool snapshot and `vpn_ippool` contents, IPv4 and IPv6 address assignment, leases (held while connected, kept across a re-authentication, freed on disconnect), isolation for both families, RADIUS routes, disconnect, accounting, IPv6 transport, deferred authentication (FreeRADIUS paused while a client stays reachable) and the pool admin tool. Run it after any change to the hooks, `server.conf`, the pool handling, the FreeRADIUS site or ippool queries, the firewall or compose, and extend it when you add behaviour.

## Operational pitfalls (learned on a real deployment)

- **`docker compose run` for the `openvpn` service fails while the stack is up** (`Address already in use`), because the service has a fixed IP. Use `docker compose exec` once it is running. `init-pki.sh` runs in the separate `pki` service (`docker compose run --rm pki init-pki.sh`), which uses the `tools` image.
- **Use `exec -T` when redirecting output** (e.g. `make-profile.sh > client.ovpn`). Otherwise Docker allocates a TTY and the output gets CRLF line endings.
- **Single-file bind mounts use `create_host_path: false`.** Without it, a missing source file makes Docker create an empty root-owned directory, which then breaks FreeRADIUS and OpenVPN in confusing ways. Keep that setting on any new file mount.
- **FreeRADIUS reads its mounted files as `freerad`**, so they must be world-readable (644) on the host. That includes `freeradius/sql`.
- **`freeradius/sql` must define `client_table`** even with `read_clients = no`. Otherwise the stock `queries.conf` fails to parse (`Reference '${client_table}' not found`).
- **The FreeRADIUS image links Oracle's `libmysqlclient` 8.4,** which is why the bundled database is `mysql:8.4` rather than MariaDB: its auth plugins and TLS defaults match.
- **Pipe SQL into `mysql` with `MYSQL_PWD`,** not `-p`, when parsing the output. With `-p`, the password warning ends up mixed into the result.
- **On a hardened host, `/opt/vpn` is root-only (750),** so run compose commands as root.
- **Scripting over SSH:** when piping a script into `ssh … bash -s`, give `docker`/`docker compose` commands `</dev/null`, or they swallow the rest of the script from stdin.
- **OpenVPN runs `client-disconnect` even for clients that `client-connect` refused,** but without `ifconfig_pool_remote_ip`. `disconnect.py` must keep tolerating that.
- **OpenVPN rejects IPv6 netbits outside /64–/124** (`Options error: ifconfig-ipv6: /netbits must be between 64 and 124`), even in server mode. `load_pools` therefore restricts `cidr6` to that range.
- **Containers on IPv4-only Docker networks have IPv6 disabled.** Test clients must run on a dual-stack network (`tests/e2e.sh` creates one), or the pushed IPv6 config fails.
- **OpenVPN only configures one address per family on tun0.** Extra pool gateways come from the `--up` script, which must use `ip -6 addr ... nodad`. Without `nodad`, the IPv6 address is "tentative" for a moment and unusable.
- **After adding or removing a pool, restart `openvpn`, then `vpn-routes` on the host.** OpenVPN rewrites the snapshot that `vpn-routes.sh` reads; `up` flushes all routes via the container first, so stale pool routes disappear.
- **The FreeRADIUS 3.2 image's stock `radippool` is IPv4-only (`varchar(15)`) and keyed by `NAS-IP-Address` / `NAS-Port`,** which the hooks don't send. That's why the project has its own `vpn_ippool` table and queries.
- **In unlang, `reject` inside `post-auth` turns the reply into an Access-Reject.** The site uses that for users without a pool and for full pools.
- **Clients without `explicit-exit-notify` keep their lease** until the server's ping timeout (about 120 s). The generated profile includes it.

## Data channel offload (DCO)

- OpenVPN is 2.7 from `trixie-backports` (Dockerfile). 2.7 drives the kernel's `ovpn` module (Linux 6.16+), which the host loads (`/etc/modules-load.d/ovpn.conf`); a container can't load modules. Without the module, OpenVPN falls back to user space by itself.
- DCO needs `CAP_SETPCAP` in the container, so OpenVPN can keep `NET_ADMIN` after switching to nobody. Without it OpenVPN silently disables DCO ("lacking CAP_SETPCAP").
- With DCO, the kernel drops packets whose source isn't the client's VPN address (`spoof_dropped` in `tests/e2e.sh`). Client isolation still works, because forwarded packets pass the container's nftables like before.
- Options that DCO doesn't support make OpenVPN fall back to user space without failing: non-AEAD ciphers, compression, `fragment`, `shaper` and the like. Don't add them. The e2e checks that tun0 is an `ovpn` device whenever the host has the module loaded.

## Optional services

- `mysql` and `freeradius` are compose profiles (`COMPOSE_PROFILES=mysql,freeradius` by default), so either can be replaced by an external server (`SQL_HOST`, `RADIUS_SERVER`). `openvpn`'s `depends_on` on them uses `required: false`, so keep that. Don't hard-code their container names or addresses outside compose, `clients.conf` and `host/vpn-routes.sh`. The protected list in `entrypoint.sh` resolves `RADIUS_SERVER`, so an external server is blocked for clients too.
- `pki` is profile `tools`: never started by `up`.

## Container hardening (keep it)

- The `openvpn` service runs `read_only` (tmpfs `/run`, `/tmp`), with `no-new-privileges` and `cap_drop: ALL` plus `NET_ADMIN`, `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`, `KILL`. Anything new that writes files must write under `/run`, `/tmp` or a mount. Anything that needs another capability must say why in the compose comment.
- `freeradius` (`DAC_READ_SEARCH`, `SETUID`, `SETGID`), `mysql` (`CHOWN`, `DAC_OVERRIDE`, `SETUID`, `SETGID`) and `pki` (none) are hardened the same way: `read_only` with tmpfs for what they write, `no-new-privileges`, `cap_drop: ALL`. FreeRADIUS reads its config as root before switching to freerad, and parts of it are freerad-owned 0750, hence `DAC_READ_SEARCH`. MySQL runs with `--mysqlx=OFF --secure-file-priv=NULL`; a fresh `mysql/init/` run works under these settings (verified with a throwaway database).
- `data/pki` is mounted read-only into `openvpn`. Only the `pki` service (profile `tools`) writes it.
- The server image (Dockerfile target `server`) has no easy-rsa, openssl or ping. Tools go into the `tools` target, never the server.

## Conventions

- Python 3 stdlib plus `pyrad` and `pymysql` (with `cryptography` for MySQL 8's `caching_sha2_password`) only, both from Debian packages and imported lazily. Shell scripts are POSIX `sh` (`#!/bin/sh`, `set -eu`), not bash.
- Every Python function, method and class has a docstring that says what it does and why. Non-obvious choices get an inline comment. Each hook script's module docstring lists the OpenVPN inputs and outputs it relies on.
- Use LF line endings (`.gitattributes`). The Dockerfile also strips CR, but don't depend on that.
- Secrets live only in `.env`, which is git-ignored, as are `data/` (PKI) and `*.ovpn`. Never commit them or put them in logs.
- When behaviour or configuration changes, update `README.md` or the matching file in `docs/`, and this file too if an invariant changes.
