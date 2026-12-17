# OpenVPN + FreeRADIUS with per-group subnets

A single OpenVPN server in Docker, listening on one UDP port over IPv4 and IPv6. Users log in with a username and password that FreeRADIUS checks against MySQL. Each user belongs to one group, and the group decides which subnet (pool) the user lands in and which routes their client installs. VPN traffic is **routed without NAT** to an upstream firewall (e.g. OPNsense), which sees every client's real address and decides what each user may reach.

```
client ──UDP 1194 (IPv4 or IPv6)──> openvpn container (tun0: one gateway per pool, e.g. 10.8.1.1/24, 10.20.2.1/24)
                       auth.py       ── Access-Request ──> freeradius ──> MySQL (user → group → pool, routes;
                                                                          free address from vpn_ippool)
                                     <─ Accept + Framed-Pool="staff", Framed-Route="10.255.255.1/32",
                                        Framed-IP-Address=10.8.1.2, Framed-IPv6-Address=2001:db8:8:1:…
                       connect.py    -> push those addresses with the pool's netmask, gateway, routes, DNS;
                                        Accounting-Start
                       disconnect.py -> Accounting-Stop: frees the addresses (radacct, vpn_ippool)

client traffic ─> tun0 ─> container (client isolation only) ─> Docker host ─> upstream firewall (OPNsense)
                                                                (routes: host/vpn-routes.sh)
```

## Features

- **Everything lives in MySQL:** users, groups, pools, routes and per-pool DNS settings. A command-line tool manages pools ([Managing pools](docs/pools.md)).
- **Per-group subnets:** every pool is its own subnet with its own gateway, and pools can come from unrelated address ranges. FreeRADIUS assigns the addresses ([How it works](docs/architecture.md)).
- **Dual stack:** IPv4 for everyone, IPv6 optional per pool, with random addresses that can't be guessed from the IPv4 one.
- **Split tunnel by default,** full tunnel per pool. Each pool pushes its own resolvers and domain.
- **No NAT:** policy belongs to the upstream firewall ([Routing](docs/routing.md)). The container only isolates clients from each other and keeps them off its own Docker network.
- **No client certificates:** everyone uses the same `client.ovpn`, and RADIUS authenticates them.
- **Fail-closed:** a user without a group, with an unknown pool, or whose pool is full is refused; so is every login while the database is down.
- **Fast and hardened:** kernel data channel offload (DCO) when the host supports it, deferred authentication so a slow RADIUS server stalls no tunnel, and locked-down containers ([Security and limitations](docs/security-and-limitations.md)).
- **Pluggable:** the bundled MySQL and FreeRADIUS can be replaced by external servers ([Database and RADIUS](docs/database-and-radius.md)).

## Quick start

On a Linux host with Docker and the Compose plugin (see [Installation](docs/installation.md) for the requirements):

```sh
cp .env.example .env               # set the secrets and VPN_PUBLIC_HOST; SQL_SAMPLE_DATA=true for testing
docker compose build
docker compose run --rm pki init-pki.sh   # once, before "up"
docker compose up -d
docker compose exec -T openvpn make-profile.sh > client.ovpn
```

Then install the host routes and configure the upstream firewall ([Routing](docs/routing.md)), and create your pools and users. Give `client.ovpn` to your users; they log in with their RADIUS username and password.

## Documentation

| Topic | What's in it |
|---|---|
| [How it works](docs/architecture.md) | Login flow, pools and gateways, address assignment and leases, IPv6, tunnel modes and DNS, client isolation, deferred authentication, DCO |
| [Installation](docs/installation.md) | Host requirements, first start, the client profile |
| [Host setup: Ubuntu 26.04](docs/host-ubuntu-26.04.md) | Step-by-step host install and hardening |
| [Routing (no NAT)](docs/routing.md) | Host routes (`vpn-routes`), upstream firewall, host firewall |
| [Managing pools](docs/pools.md) | `vpn-pool.sh`, the pool tables, SQL recipes, applying changes |
| [Managing users and groups](docs/users-and-groups.md) | Users, groups, RADIUS routes, passwords |
| [Database and RADIUS](docs/database-and-radius.md) | Bundled database, external MySQL/MariaDB, external RADIUS server, accounting |
| [Upgrading](docs/upgrading.md) | Schema upgrades, moving from `pools.json` |
| [Operations](docs/operations.md) | Status commands, debugging, common tasks, tests |
| [Testing end to end](docs/testing.md) | What `tests/e2e.sh` needs and checks |
| [Security and limitations](docs/security-and-limitations.md) | Container hardening, session and lease behaviour, limits |

Coding agents: see [AGENTS.md](AGENTS.md) for the code map and invariants.

## Repository layout

| Path | Purpose |
|---|---|
| `docker-compose.yml` | `openvpn`, `freeradius` and `mysql` on a private dual-stack network (172.30.0.0/24, fd00:172:30::/64) |
| `openvpn/server.conf` | OpenVPN 2.7 server config |
| `openvpn/scripts/` | Hook scripts (`auth.py`, `connect.py`, `disconnect.py`), `vpnlib.py`, `nft-gen.py`, `radtest.py`, `vpn-pool.py` (pool admin tool) |
| `openvpn/tools/` | `init-pki.sh`, `make-profile.sh` |
| `freeradius/` | `clients.conf`, the `sql` module (users, groups and accounting in MySQL), the `sqlippool` instances and their queries (address assignment), and the slim `default` site |
| `mysql/init/`, `mysql/upgrade/` | Database schema (including the pool tables), grants and optional sample data, loaded on the bundled database's first start; schema upgrades for existing databases |
| `host/` | `vpn-routes.sh` and its systemd unit: host routing for the VPN subnets; `vpn-pool.sh`: add, list and remove pools |
| `tests/e2e.sh` | End-to-end test against a running stack |
| `docs/` | Detailed documentation (see above) |
| `data/pki/`, `data/mysql/`, `data/vpn/` | Generated CA, server cert and keys; the bundled database; the pool snapshot `pools.json` that OpenVPN writes at startup (all git-ignored) |
| `examples/client.sample.conf` | Annotated client config, with each option explained |
