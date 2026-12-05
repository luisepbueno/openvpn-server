# AGENTS.md

This file is for coding agents working in this repository. The user-facing docs are in [README.md](README.md).

## What this is

One OpenVPN 2.6 server running in Docker, with a single instance on a single UDP port (a dual-stack `udp6` listener). Users authenticate against FreeRADIUS with a username and password stored in MySQL. Each user is in one group (`radusergroup`), and the group's `radgroupreply` rows carry the pool and routes. The RADIUS reply attribute `Framed-Pool` picks the user's pool in `openvpn/pools.json`. Every pool is an independent subnet with its own gateway (`cidr`/`gateway`, optional `cidr6`/`gateway6`), and pools may come from unrelated address ranges. All gateways are addresses of the server's tun0. `Framed-Route` and `Framed-IPv6-Route` attributes add routes to the client. VPN traffic is routed **without NAT** to an upstream firewall (OPNsense in production), which enforces the policy. The container enforces only client isolation and protects its own Docker network. The container image is `debian:trixie-slim`. The host can be any Linux machine that runs Docker, so keep `README.md` host-agnostic and put host-specific setup in `docs/host-*.md` (for example [docs/host-ubuntu-26.04.md](docs/host-ubuntu-26.04.md)).

## Code map

- `openvpn/scripts/vpnlib.py` holds all the shared logic: loading and validating `pools.json`, the lease store, the hand-off from auth to connect, and the RADIUS calls through `pyrad`. It also has a CLI (`check`, `server-args`, `write-settings`, `leases`) that `entrypoint.sh` uses.
- `openvpn/scripts/auth.py`, `connect.py` and `disconnect.py` are the OpenVPN hooks. Keep them thin and put the logic in `vpnlib.py`.
- `openvpn/scripts/nft-gen.py` builds the nftables ruleset (client isolation and the deny list, no NAT).
- `host/vpn-routes.sh` and `host/vpn-routes.service` set up the host-side routing: one return route per pool via the container on bridge `br-vpn`, optional policy routes to `UPLINK_GATEWAY` / `UPLINK_GATEWAY6`, and IPv6 forwarding. This is the only code that runs on the host.
- `openvpn/entrypoint.sh` validates the config, writes `/run/openvpn/settings.json`, loads nftables, and execs `openvpn` with `--ifconfig` (and `--ifconfig-ipv6`) of the first pool (`vpnlib.py server-args`).
- `openvpn/scripts/tun-up.sh` is OpenVPN's `--up` script (root, before the privilege drop). It adds every pool's gateway to tun0 (`vpnlib.py tun-addrs`).
- `openvpn/server.conf` is the static OpenVPN config.
- `openvpn/radius/dictionary` is the minimal RADIUS dictionary for `pyrad`. Any new attribute you use must be added here.
- `freeradius/clients.conf` lists the RADIUS clients. `freeradius/sql` configures the stock `rlm_sql` module for MySQL; connection settings come from `SQL_*` env vars, and the stock queries come from the image's `queries.conf`.
- `mysql/init/` is run by the bundled `mysql` service (compose profile `mysql`) on its first start only:
  - `01-schema.sql`: the vendored FreeRADIUS schema;
  - `02-vpn.sql`: the unique key, trigger and view;
  - `03-grants.sh`: least privilege for FreeRADIUS' user;
  - `04-sample-data.sh`: loads the sample users when `SQL_SAMPLE_DATA=true`.

  The `.sh` files are *sourced* by the image's entrypoint, so they must not use `set -u` or `exit`.

## Invariants (do not break)

- **One group per user** (unique key `one_group_per_user` on `radusergroup.username`). FreeRADIUS stops at the first group without `Fall-Through`, so a second group would silently do nothing.
- **Passwords are never stored in `radpostauth`.** The stock post-auth query writes `User-Password` into `pass`, and the `radpostauth_no_password` trigger blanks it. Keep the trigger, including on external databases.
- **FreeRADIUS' database user is least-privilege:** read access to the user/group tables, write access only to `radacct` and `radpostauth`. Admin changes go through root or a separate admin account.
- **If SQL is down, logins are rejected** (fail-closed). `pool { start = 0 }` keeps FreeRADIUS starting while the database is unavailable.
- **Schema changes need a migration.** `mysql/init/` runs only on an empty `data/mysql`, so a schema change must come with SQL for existing databases.

- **`pools.json` is the single source of truth** for the subnets and gateways. Don't hard-code addresses in `server.conf` or in the scripts. `host/vpn-routes.sh` also reads the pools' `cidr`/`cidr6` from it.
- **No `server` or `ifconfig-pool` directive in `server.conf`.** Addresses come only from `client-connect`. A user without a valid pool must be refused (fail-closed). `server` would also add an `ifconfig-push` constraint that rejects addresses outside the `--ifconfig` subnet, which breaks every pool but the first.
- **Every pool is its own subnet with its own gateway.**
  - There is no supernet; the removed top-level `supernet`/`gateway`/`supernet6`/`gateway6` keys are rejected.
  - `ifconfig-push` uses the pool's netmask.
  - `route-gateway` is pushed per client by `build_client_config`. There is no global one in `entrypoint.sh`.
  - Gateways are never allocated.
  - Every gateway must be on tun0 (`tun-up.sh`), or that pool's clients can't reach it.
- **The firewall, route filter and host routes work on the list of pools** (`vpnlib.pool_networks`), never on a single prefix.
  - nft rules match a set `{ pool, pool }`.
  - A pool that overlaps a `--deny` network (e.g. the Docker network) makes `nft-gen.py` fail, so the container refuses to start.
- **`cidr6` must be /64 to /124** (an OpenVPN limit on tun devices, enforced in `load_pools`). The `--ifconfig-ipv6` "remote" is the first IPv6 pool's subnet-router anycast address, which is never allocated.
- **Every user gets an IPv4 address; IPv6 is optional per pool** and allocated independently (random interface ID in a /64), never derived from the IPv4 address. If either family is exhausted, nothing is leased. IPv4-only `redirect_gateway` pools push `block-ipv6`, so IPv6 can't leak.
- **Leases are keyed by the IPv4 VPN address,** and the IPv6 address is stored inside the lease. `disconnect.py` finds a lease through `ifconfig_pool_remote_ip`.
- **The auth → connect hand-off is keyed by the client's real `ip_port`.** `auth.py` sees `untrusted_*` and `connect.py` sees `trusted_*`.
- **The hooks run as `nobody` and don't inherit the container env.** They read settings from `/run/openvpn/settings.json`, never from env vars.
- **Accounting failures must never block a login or logout.** Log them and carry on.
- **`pyrad` is imported lazily** inside the RADIUS functions, so the tests run without it.
- **Hook scripts log to stderr** through `vpnlib.log()`, which ends up in `docker compose logs openvpn`.
- **Client isolation is absolute, for both families.** Clients never reach each other, neither through tun0 → tun0 nor hairpinned through the upstream network (traffic arriving from outside with a VPN source address, `ip saddr` or `ip6 saddr`). The drop rules must stay before the accept rules in `nft-gen.py`. Don't reintroduce exceptions such as `peers`.
- **No NAT for VPN traffic.** The upstream firewall must see real client addresses, so don't add masquerading in the container or on the host. Per-group traffic policy belongs upstream. `load_pools` rejects the removed `allow`/`peers` keys on purpose.
- **Split tunnel is the default** (`redirect_gateway` defaults to false). In split-tunnel pools, `build_client_config` adds a host route for every pushed resolver that the client's own pool subnet or another route doesn't already cover. Otherwise DNS would be unreachable or would bypass the VPN.
- **Top-level `dns` / `domain` are defaults for every pool;** a pool's own key replaces them (`[]` / `null` = none). Top-level IPv6 resolvers are dropped for IPv4-only pools. `domain` is validated strictly (`_DOMAIN_RE`) because it ends up inside a pushed option string.
- **`Framed-Route` / `Framed-IPv6-Route` values never refuse a login.** Bad, default (`0.0.0.0/0`, `::/0`) and pool-overlapping routes (any pool) are skipped with a warning (`vpnlib.client_routes`), and so are IPv6 routes for IPv4-only pools.
- **The Docker bridge is named `br-vpn` and the container's addresses are fixed (`172.30.0.10`, `fd00:172:30::10`).** `host/vpn-routes.sh` and `freeradius/clients.conf` (clients `openvpn` and `openvpn6`) depend on them.

## Testing

```sh
python -m unittest discover -s openvpn/tests -v        # any OS; fcntl is stubbed on Windows
docker compose exec openvpn python3 -m unittest discover -s /opt/vpn-tests -v
```

- Use only the stdlib `unittest`. Don't add pytest or other test dependencies.
- Changes to the allocation or lease logic need a test in `openvpn/tests/test_vpnlib.py`. The concurrency test runs only on Linux.
- Changes to the firewall need an assertion on the output of `nft-gen.build_ruleset()`, including the rule order.
- `tests/e2e.sh` is the end-to-end test. Run it on the Docker host against a running stack with the sample users and pools. It needs the bundled database with `SQL_SAMPLE_DATA=true`. It covers RADIUS and MySQL (view, password-free login log, grants), IPv4 and IPv6 address assignment, isolation for both families, RADIUS routes, disconnect, accounting and IPv6 transport. Run it after any change to the hooks, `server.conf`, `pools.json` handling, the firewall or compose, and extend it when you add behaviour.

## Operational pitfalls (learned on a real deployment)

- **`docker compose run` for the `openvpn` service fails while the stack is up** (`Address already in use`), because the service has a fixed IP. Use `docker compose exec` once it is running. `run --no-deps` is only for `init-pki.sh`, before the first `up`.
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
- **After adding or removing a pool, restart `vpn-routes` on the host.** `up` flushes all routes via the container first, so stale pool routes disappear.
- **Clients without `explicit-exit-notify` keep their lease** until the server's ping timeout (about 120 s). The generated profile includes it.

## Conventions

- Python 3 stdlib plus `pyrad` only. Shell scripts are POSIX `sh` (`#!/bin/sh`, `set -eu`), not bash.
- Every Python function, method and class has a docstring that says what it does and why. Non-obvious choices get an inline comment. Each hook script's module docstring lists the OpenVPN inputs and outputs it relies on.
- Use LF line endings (`.gitattributes`). The Dockerfile also strips CR, but don't depend on that.
- Secrets live only in `.env`, which is git-ignored, as are `data/` (PKI) and `*.ovpn`. Never commit them or put them in logs.
- When behaviour or configuration changes, update `README.md`, and this file too if an invariant changes.
