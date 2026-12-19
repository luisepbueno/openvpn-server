# OpenVPN + FreeRADIUS with per-group subnets

OpenVPN 2.7 in Docker. Users log in with a RADIUS username and password, land in their group's subnet and are routed without NAT to an upstream firewall.

## Contents

- [What it is](#what-it-is)
- [Architecture](#architecture)
- [Configuration](#configuration)
- [Deploy / install](#deploy--install)
- [Operate](#operate)
- [Troubleshooting](#troubleshooting)
- [Related tickets and links](#related-tickets-and-links)

## What it is

A remote-access VPN server: one OpenVPN instance, dual-stack (IPv4 and IPv6). FreeRADIUS checks usernames and passwords against MySQL, and each user's group decides their subnet (pool) and routes. An upstream firewall sees every client's real address and enforces the access policy.

It gives corporate employees remote access to internal networks. It runs as a Docker Compose stack on any Linux host with Docker.

## Architecture

```mermaid
flowchart LR
    client["VPN client<br/>(client.ovpn)"]
    admin["Administrator"]
    subgraph dockerhost["Docker host"]
        routes["host/vpn-routes.sh<br/>(return routes, policy routes)"]
        subgraph vpnnet["Compose network vpnnet: 172.30.0.0/24, fd00:172:30::/64, bridge br-vpn"]
            openvpn["openvpn<br/>172.30.0.10"]
            freeradius["freeradius<br/>172.30.0.20"]
            mysql["mysql 8.4<br/>172.30.0.30"]
        end
    end
    fw["Upstream firewall<br/>(OPNsense)"]
    nets["Internal networks / internet"]

    client -->|"UDP VPN_PORT (default 1194), IPv4 or IPv6"| openvpn
    openvpn -->|"RADIUS UDP 1812 auth, 1813 acct"| freeradius
    freeradius -->|"MySQL TCP 3306"| mysql
    openvpn -->|"MySQL TCP 3306, at startup: pool tables"| mysql
    openvpn -->|"client traffic, no NAT, via br-vpn"| routes
    routes -->|"routed to UPLINK_GATEWAY or default route"| fw
    fw -->|"filtered per pool subnet"| nets
    admin -->|"host/vpn-pool.sh, docker compose exec"| openvpn
```

| Component | Role |
|---|---|
| `openvpn` | OpenVPN server. Its hook scripts ask RADIUS, push each client its pool's address, netmask, gateway, routes and DNS, and send accounting. Its firewall only isolates clients from each other and from the Docker network. |
| `freeradius` | Checks passwords, returns the group's pool and routes, and leases addresses from the table `vpn_ippool`. Compose profile `freeradius`; replaceable by an external server. |
| `mysql` | Users, groups, pools, address leases and accounting. Compose profile `mysql`; replaceable by an external MySQL / MariaDB. |
| `pki` | One-off tool container that creates the CA and server keys. Never started by `up`. |
| `host/vpn-routes.sh` | systemd unit on the host: one return route per pool via `172.30.0.10` on `br-vpn`, optional policy routes to `UPLINK_GATEWAY` / `UPLINK_GATEWAY6`. |
| `host/vpn-pool.sh` | Admin tool to list, add and remove pools. |
| Upstream firewall | Routes the pools back to the host, filters per pool subnet, and does outbound NAT if clients need the internet. Not part of this project. |

A login, from password to address:

```mermaid
sequenceDiagram
    participant C as VPN client
    participant O as openvpn (auth.py, connect.py, disconnect.py)
    participant R as freeradius
    participant M as mysql
    C->>O: TLS handshake, username and password (UDP 1194)
    O->>R: Access-Request (UDP 1812), from a background process
    R->>M: user, group, Framed-Pool, then lease a free address in vpn_ippool
    R-->>O: Access-Accept: Framed-Pool, Framed-IP-Address, Framed-IPv6-Address, Framed-Route
    O-->>C: PUSH_REPLY: address, netmask, route-gateway, routes, DNS
    O->>R: Accounting-Start (UDP 1813)
    Note over C,R: Hourly re-authentication renews the lease
    C->>O: Disconnect
    O->>R: Accounting-Stop (UDP 1813): frees the lease
```

Details: [How it works](docs/architecture.md) (pools, gateways, leases, IPv6, tunnel modes, deferred authentication, DCO, repository layout) and [Routing (no NAT)](docs/routing.md).

## Configuration

All settings live in `.env` in the project directory (copy of [.env.example](.env.example)). Compose reads it for the containers; `host/vpn-routes.sh` and `host/vpn-pool.sh` read it directly.

| Name | Required | Default | Purpose |
|---|---|---|---|
| `RADIUS_SECRET` | Yes | none | Shared secret between OpenVPN and the RADIUS server |
| `SQL_PASSWORD` | Yes | none | Password of FreeRADIUS' database user |
| `SQL_ROOT_PASSWORD` | Yes, with the bundled MySQL | none | Root password of the bundled MySQL; also the default account of `host/vpn-pool.sh`. Not needed with an external database |
| `SQL_OPENVPN_PASSWORD` | Yes | none | Password of OpenVPN's database user (reads the pool tables, fills `vpn_ippool`) |
| `VPN_PUBLIC_HOST` | Yes, for `make-profile.sh` | empty | DNS name or IP clients connect to, written into `client.ovpn` |
| `VPN_PUBLIC_HOST6` | No | empty | Second `remote` in `client.ovpn`, e.g. the server's IPv6 address |
| `VPN_PORT` | No | `1194` | UDP port published on the host and written into `client.ovpn`. The container always listens on 1194 |
| `COMPOSE_PROFILES` | No | `mysql,freeradius` (in `.env.example`) | Bundled services to run. Remove one to use an external server |
| `SQL_SAMPLE_DATA` | No | `false` | Load sample pools and users on the bundled database's first start. Testing only |
| `SQL_HOST` | No | `mysql` | Database host |
| `SQL_PORT` | No | `3306` | Database port |
| `SQL_DATABASE` | No | `radius` | Database name |
| `SQL_USER` | No | `radius` | FreeRADIUS' database user |
| `SQL_OPENVPN_USER` | No | `vpn_openvpn` | OpenVPN's database user |
| `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD` | No | `root`, `SQL_ROOT_PASSWORD` | Account for `host/vpn-pool.sh`, e.g. on an external database |
| `RADIUS_SERVER` | No | `freeradius` | RADIUS server host |
| `RADIUS_AUTH_PORT`, `RADIUS_ACCT_PORT` | No | `1812`, `1813` | RADIUS ports |
| `NAS_IDENTIFIER` | No | `openvpn` | NAS-Identifier sent to RADIUS; leases are recorded under it |
| `RADIUS_TIMEOUT`, `RADIUS_RETRIES` | No | `3`, `2` | Seconds per RADIUS try, and resends. Timeout x (retries + 1) must stay below 60 |
| `RADIUS_MESSAGE_AUTHENTICATOR` | No | `yes` | Send Message-Authenticator in every request |
| `RADIUS_DEBUG` | No | `false` | Run the bundled FreeRADIUS with `-X` |
| `UPLINK_GATEWAY`, `UPLINK_GATEWAY6` | No | empty (host default route) | Next hop for traffic from the pools (host routing) |
| `UPLINK_INTERFACE`, `UPLINK_INTERFACE6` | No | empty | Interface towards the next hop. `UPLINK_INTERFACE6` is needed for a link-local `UPLINK_GATEWAY6` |
| `UPLINK_TABLE` | No | `100` | Routing table number for the policy routes |

Pools, users and groups are not environment variables. They are rows in MySQL: see [Managing pools](docs/pools.md) and [Managing users and groups](docs/users-and-groups.md).

Secrets and where they live:

| Secret | Location |
|---|---|
| `RADIUS_SECRET`, `SQL_PASSWORD`, `SQL_ROOT_PASSWORD`, `SQL_OPENVPN_PASSWORD`, `SQL_ADMIN_PASSWORD` | `.env` (git-ignored). Make it mode 600 |
| CA key | `data/pki/easyrsa/private/ca.key` (git-ignored). Move it offline after setup |
| Server key, `tls-crypt` key | `data/pki/` (git-ignored), mounted read-only into `openvpn` |
| User passwords | `radcheck` table, as SHA-512 crypt hashes |

> [!warning]
> `RADIUS_DEBUG=true` logs passwords in clear text. Use it only for troubleshooting.

> [!warning]
> `SQL_SAMPLE_DATA=true` creates users with known passwords. Never enable it in production.

## Deploy / install

Requirements: a Linux host with Docker Engine and the Compose v2 plugin, `/dev/net/tun`, and `NET_ADMIN` allowed for containers. Full list: [Installation](docs/installation.md). Ubuntu step by step: [Host setup: Ubuntu 26.04](docs/host-ubuntu-26.04.md).

1. Optional, for kernel offload (Linux 6.16+): load the `ovpn` module.

   ```bash
   echo ovpn > /etc/modules-load.d/ovpn.conf && modprobe ovpn
   ```

2. Get the code into `/opt/vpn` (the path the systemd unit expects).

   ```bash
   git clone git@github.com:luisepbueno/openvpn-server.git /opt/vpn
   cd /opt/vpn
   ```

3. Create `.env`. Set `RADIUS_SECRET`, `SQL_PASSWORD`, `SQL_OPENVPN_PASSWORD` and (bundled database) `SQL_ROOT_PASSWORD` to separate values from `openssl rand -hex 32`, and set `VPN_PUBLIC_HOST`.

   ```bash
   cp .env.example .env
   chmod 600 .env
   ```

4. Build, create the PKI, start the stack.

   ```bash
   docker compose build
   docker compose run --rm pki init-pki.sh
   docker compose up -d
   docker compose logs -f openvpn
   ```

   > [!note]
   > The bundled database runs `mysql/init/` only on its first start, on an empty `data/mysql/`. Schema changes later need [Upgrading](docs/upgrading.md).

5. Install the host routes.

   ```bash
   install -m 644 host/vpn-routes.service /etc/systemd/system/
   systemctl daemon-reload && systemctl enable --now vpn-routes
   sh host/vpn-routes.sh status
   ```

6. On the upstream firewall, add a static route for every pool via this host, rules per pool subnet, and outbound NAT if clients need the internet. See [Routing (no NAT)](docs/routing.md).

7. Create a pool, a group and a user: [Managing pools](docs/pools.md), [Managing users and groups](docs/users-and-groups.md).

8. Check that RADIUS answers, then create the client profile and give it to users.

   ```bash
   docker compose exec openvpn radtest.py <user> <password>
   docker compose exec -T openvpn make-profile.sh > client.ovpn
   ```

To use an external database or RADIUS server, see [Database and RADIUS](docs/database-and-radius.md).

> [!warning]
> Use `docker compose exec`, not `run`, for the `openvpn` service while the stack is up. Use `exec -T` when redirecting output, or the file gets CRLF line endings.

## Operate

Logs:

```bash
docker compose logs -f openvpn       # logins, refusals, pool sync, DCO
docker compose logs -f freeradius
docker compose logs -f mysql
```

Health checks: only `mysql` has a container healthcheck (`docker compose ps` shows it as `healthy`). Check the rest by hand:

```bash
docker compose ps
docker compose exec openvpn radtest.py <user> <password>     # RADIUS round-trip
docker compose exec openvpn cat /run/openvpn/status.log      # connected clients
sh host/vpn-routes.sh status                                 # host routes
```

<details>
<summary>More status commands</summary>

```bash
docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py leases   # sessions on this server
docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py check    # pools as loaded at startup
docker compose exec openvpn nft list table inet vpn                         # client isolation rules
sh host/vpn-pool.sh list                                                    # pools, leases, pending restarts
docker compose logs openvpn | grep DCO                                      # "DCO device tun0 opened" when offload is on
```

</details>

Common tasks:

| Task | How |
|---|---|
| Add, list or remove a pool | `sh host/vpn-pool.sh add / list / remove` ([Managing pools](docs/pools.md)) |
| Add or change a user or group | SQL in MySQL ([Managing users and groups](docs/users-and-groups.md)); takes effect at the next login |
| Apply pool changes | `docker compose restart openvpn`, then `systemctl restart vpn-routes` |
| After `docker compose down` and `up` | `systemctl restart vpn-routes` |
| Update images | `docker compose build --pull && docker compose up -d` |
| Debug FreeRADIUS | `RADIUS_DEBUG=true` in `.env`, then `docker compose up -d freeradius` |
| Run the tests | [Operations](docs/operations.md#tests), [Testing end to end](docs/testing.md) |

> [!warning]
> Restarting `openvpn` disconnects every client and frees every address lease. Clients reconnect on their own.

> [!warning]
> `docker compose down` deletes the `br-vpn` bridge and the host routes with it. Run `systemctl restart vpn-routes` after the next `up`.

Backups: back up `.env`, `data/pki/` and a database dump, encrypted and off the host. Commands and restore steps: [Operations: backup and restore](docs/operations.md#backup-and-restore).

```bash
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysqldump -uroot --single-transaction --triggers "$MYSQL_DATABASE"' | gzip > radius-$(date +%F).sql.gz
```

## Troubleshooting

Start with `docker compose logs openvpn`: refusals and configuration errors are logged there.

| Symptom | Cause | Fix |
|---|---|---|
| `docker compose up` stops with `set RADIUS_SECRET in .env` (or another `set ... in .env`) | A required secret is missing | Set it in `.env` ([Configuration](#configuration)) |
| `mysql` keeps restarting and logs `set SQL_ROOT_PASSWORD in .env` | The bundled database needs a root password | Set `SQL_ROOT_PASSWORD` in `.env`, or drop `mysql` from `COMPOSE_PROFILES` for an external database |
| `openvpn` keeps restarting | Invalid pool tables (e.g. overlapping pools), a pool overlapping the Docker network or the RADIUS server, the database unreachable, or `RADIUS_TIMEOUT` x (`RADIUS_RETRIES` + 1) of 60 or more | Read the reason in `docker compose logs openvpn` and fix it ([Managing pools](docs/pools.md)) |
| `Address already in use` from `docker compose run ... openvpn` | The service has a fixed IP, so a second container can't start | Use `docker compose exec openvpn ...` |
| `client.ovpn` doesn't work, file has CRLF line endings | `exec` without `-T` | `docker compose exec -T openvpn make-profile.sh > client.ovpn` |
| FreeRADIUS fails to read its config files | FreeRADIUS reads mounted files as `freerad` | `chmod 644` the files in `freeradius/` |
| FreeRADIUS logs `Reference '${client_table}' not found` | `freeradius/sql` lacks `client_table` | Restore `client_table` in `freeradius/sql` |
| Login refused, right password | User has no group, the group's `Framed-Pool` isn't loaded, or the pool is full | `SELECT * FROM vpn_users;`; restart `openvpn` after adding a pool ([Managing users and groups](docs/users-and-groups.md)) |
| All logins refused | Database unreachable (fail-closed) | Check `docker compose ps` and `docker compose logs mysql` |
| Connected, but nothing beyond the VPN gateway answers | Host routes missing (e.g. after `docker compose down`), or no route or rule on the upstream firewall | `systemctl restart vpn-routes`; check the firewall ([Routing (no NAT)](docs/routing.md)) |
| Services on the Docker host itself unreachable from the VPN | The host's own firewall (INPUT) blocks the pools | Allow the pool subnets there ([Routing (no NAT)](docs/routing.md#3-on-the-docker-hosts-own-firewall)) |
| Full-tunnel clients have no internet | No outbound NAT for the pool upstream | Add an outbound NAT rule for the pool on the upstream firewall |
| Internal names don't resolve | Upstream firewall blocks the pool's resolvers | Allow VPN clients to reach the resolvers |
| Clients can't reach each other | By design: client isolation, for IPv4 and IPv6 | None: it is not configurable ([How it works](docs/architecture.md#traffic-and-policy)) |
| Client fails to set up IPv6 | IPv6 disabled in the client OS | Use an IPv4-only pool, or `pull-filter ignore "ifconfig-ipv6"` and `pull-filter ignore "route-ipv6"` in the profile |
| No `DCO device tun0 opened` in the log | `ovpn` module not loaded on the host, or `lacking CAP_SETPCAP` | `modprobe ovpn`; keep `SETPCAP` in `docker-compose.yml` |
| A crashed client's address stays leased for about 2 minutes | Released only at the server's ping timeout | None needed |

More: [Security and limitations](docs/security-and-limitations.md).

## Related tickets and links

- Tickets: no issue tracker yet.
- Repository: `git@github.com:luisepbueno/openvpn-server.git`
- Release history: [CHANGELOG.md](CHANGELOG.md)
- Documentation:
  - [How it works](docs/architecture.md)
  - [Installation](docs/installation.md)
  - [Host setup: Ubuntu 26.04](docs/host-ubuntu-26.04.md)
  - [Routing (no NAT)](docs/routing.md)
  - [Managing pools](docs/pools.md)
  - [Managing users and groups](docs/users-and-groups.md)
  - [Database and RADIUS](docs/database-and-radius.md)
  - [Upgrading](docs/upgrading.md)
  - [Operations](docs/operations.md)
  - [Testing end to end](docs/testing.md)
  - [Security and limitations](docs/security-and-limitations.md)
  - [Client config, annotated](examples/client.sample.conf)
- For coding agents: [AGENTS.md](AGENTS.md)
