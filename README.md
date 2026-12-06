# OpenVPN + FreeRADIUS with per-group subnets

A single OpenVPN instance listens on one UDP port, over IPv4 and IPv6. Users log in with a username and password that FreeRADIUS checks against MySQL. Each user belongs to one group, and the group's RADIUS reply decides two things:
- **`Framed-Pool`**: which subnet the user lands in (an IPv4 subnet, plus an IPv6 one if the pool has it);
- **`Framed-Route` / `Framed-IPv6-Route`**: which routes their client installs.

VPN traffic is **routed without NAT** to an upstream firewall (e.g. OPNsense), which decides what each user may reach.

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

- **Pools, users, groups and routes all live in MySQL.** There is no pool file to edit: see [Managing pools](#managing-pools).
- **FreeRADIUS assigns the addresses** from the table `vpn_ippool` (its `sqlippool` module), which OpenVPN fills from the pool definitions when it starts. You never list addresses yourself.
- **Every pool is its own subnet with its own gateway** (table `vpn_pools`), e.g. staff `10.8.1.0/24` with gateway `10.8.1.1`, and contractors `10.20.2.0/24` with gateway `10.20.2.1`.
  - Pools can come from unrelated address ranges. They only must not overlap.
  - A client gets its pool's netmask and gateway, like on an ordinary LAN.
  - All gateways are addresses of the server's tun0, so every pool still goes through the same server and the same firewall rules.
- **IPv6 is optional, per pool.** A pool with `cidr6` hands out an IPv6 address as well. That address is independent of the IPv4 one: a random interface ID, so it can't be guessed from the IPv4 address. Pools without `cidr6` are IPv4-only.
- **Split tunnel by default.** Clients send only the VPN subnet and their routes through the tunnel. Everything else uses their own internet connection. A pool can opt into full tunnel with `redirect_gateway`.
- **Routes come from two places:** the pool's `push_routes` and the user's RADIUS `Framed-Route` / `Framed-IPv6-Route` attributes. They're merged without duplicates.
- **Every client receives its pool's resolvers and domain name** (table `vpn_settings`, per pool).
- **The upstream firewall makes the policy decisions.** Traffic isn't NATed, so it sees each client's real address (`10.8.1.x` / `2001:db8:8:1::/64` = staff, `10.20.2.x` / `2001:db8:20:2::/64` = contractors, …) and can filter per group or per user.
- **The container enforces only what the upstream firewall can't:**
  - **Client isolation:** VPN clients never reach each other, neither directly nor hairpinned back through the upstream network.
  - **The Docker network is off limits:** clients can't reach FreeRADIUS or anything else on the container's own Docker network.
  - Source addresses can be trusted, because packets whose source doesn't match the client's assigned address are dropped (by OpenVPN, or by the kernel with DCO).
- **Clients have no certificates.** Everyone uses the same `client.ovpn` (the CA plus a `tls-crypt` key), and the server authenticates them through RADIUS.
- **Fail-closed:** OpenVPN has no address pool of its own. A user without a group, with an unknown pool, or whose pool is full is refused.

## Layout

| Path | Purpose |
|---|---|
| `docker-compose.yml` | `openvpn`, `freeradius` and `mysql` on a private dual-stack network (172.30.0.0/24, fd00:172:30::/64) |
| `openvpn/server.conf` | OpenVPN 2.6 server config |
| `openvpn/scripts/` | Hook scripts (`auth.py`, `connect.py`, `disconnect.py`), `vpnlib.py`, `nft-gen.py`, `radtest.py`, `vpn-pool.py` (pool admin tool) |
| `openvpn/tools/` | `init-pki.sh`, `make-profile.sh` |
| `freeradius/` | `clients.conf`, the `sql` module (users, groups and accounting in MySQL), the `sqlippool` instances and their queries (address assignment), and the slim `default` site |
| `mysql/init/` | Database schema (including the pool tables), grants and optional sample data, loaded on the bundled database's first start |
| `host/` | `vpn-routes.sh` and its systemd unit: host routing for the VPN subnets; `vpn-pool.sh`: add, list and remove pools |
| `tests/e2e.sh` | End-to-end test against a running stack |
| `data/pki/`, `data/mysql/`, `data/vpn/` | Generated CA, server cert and keys; the bundled database; the pool snapshot `pools.json` that OpenVPN writes at startup (all git-ignored) |
| `examples/client.sample.conf` | Annotated client config, with each option explained |

## Host requirements

Any Linux host that runs Docker will do. It needs:

- **Docker Engine with the Compose v2 plugin** (`docker compose`).
- **A TUN device**, `/dev/net/tun`. The `tun` kernel module must be loaded.
- **Optional, for speed: the kernel's OpenVPN data channel offload module `ovpn`** (Linux 6.16 or later). With it loaded, the kernel encrypts and forwards VPN packets instead of OpenVPN in user space (DCO). Load it at boot: `echo ovpn > /etc/modules-load.d/ovpn.conf && modprobe ovpn`. Without it, OpenVPN works the same, only slower. `docker compose logs openvpn | grep DCO` shows `DCO device tun0 opened` when it's in use.
- **Permission for the container to use `NET_ADMIN`.** Rootless Docker and some locked-down platforms don't allow it.
- **The VPN port (`VPN_PORT`, UDP) reachable from your clients,** through every firewall and any cloud security group in between.
- **IP forwarding** (Docker enables it for IPv4; `host/vpn-routes.sh` turns it on for IPv6) and **systemd**, for the routing unit below. Without systemd, run `host/vpn-routes.sh up` from your own boot scripts.
- **For IPv6:** Docker Engine 27 or later, where IPv6 networks and `ip6tables` work without extra daemon settings (the compose network has `enable_ipv6: true`). IPv6 *transport* also needs a global IPv6 address on the host. The tunnel's IPv6 works without one, as long as the upstream router routes the pools' IPv6 prefixes to the host.

For a step-by-step host install and hardening guide, see [docs/host-ubuntu-26.04.md](docs/host-ubuntu-26.04.md).

## Routing (no NAT)

VPN clients keep their pool addresses all the way to the upstream firewall. Three things make that work:

1. **On the Docker host:** one return route per pool, e.g. `10.8.1.0/24 via 172.30.0.10 dev br-vpn` and `2001:db8:8:1::/64 via fd00:172:30::10 dev br-vpn`. Optionally, policy routes send traffic *from* the pools to a specific next hop (`UPLINK_GATEWAY` / `UPLINK_GATEWAY6` in `.env`), such as an OPNsense on a transfer network that isn't the host's default gateway. Destinations on the host itself are still delivered locally. [host/vpn-routes.sh](host/vpn-routes.sh) sets all of this up, and also turns on IPv6 forwarding. Install it once as a systemd unit, which also re-applies the routes when Docker restarts:

   ```sh
   install -m 644 host/vpn-routes.service /etc/systemd/system/   # adjust paths inside if not in /opt/vpn
   systemctl daemon-reload && systemctl enable --now vpn-routes
   sh host/vpn-routes.sh status
   ```

   `docker compose down` deletes the `br-vpn` bridge and the routes with it. After the next `up`, run `systemctl restart vpn-routes`. Do the same after adding or removing a pool: the script removes routes of pools that no longer exist.

2. **On the upstream firewall / router:**
   - a static route for every pool (`cidr` and `cidr6`) via the Docker host's IPv4 and IPv6 addresses on that network;
   - rules per pool subnet (or per user address) for what VPN clients may reach;
   - outbound NAT for the pools if clients need internet access. On OPNsense, the automatic outbound NAT only covers its own networks, so add a manual or hybrid rule. IPv6 needs no NAT, provided the IPv6 pools are real prefixes from your allocation (the sample's `2001:db8::/32` is the documentation prefix and is not routable on the internet).

3. **On the Docker host's own firewall:** VPN traffic *to the host itself* passes the host's INPUT chain, so services on the host need rules for the VPN prefixes. With ufw, ping is allowed by default, but `ufw allow from 10.8.1.0/24 to 10.255.255.1 port 443 proto tcp` (per pool, and the same for IPv6) would be needed for HTTPS. Traffic *through* the host is accepted by Docker's own forwarding rules.

## First start

```sh
cp .env.example .env               # set RADIUS_SECRET, SQL_PASSWORD, SQL_ROOT_PASSWORD, SQL_OPENVPN_PASSWORD (openssl rand -hex 32),
                                   # VPN_PUBLIC_HOST (and VPN_PUBLIC_HOST6); SQL_SAMPLE_DATA=true for testing
docker compose build
docker compose run --rm pki init-pki.sh   # once, before "up" (builds the tools image)
docker compose up -d               # the first start of mysql loads mysql/init/ (watch: docker compose logs mysql)
docker compose logs -f openvpn
docker compose exec -T openvpn make-profile.sh > client.ovpn
```

Once the stack is running, use `docker compose exec` (not `run`) for anything in the `openvpn` service. `run` starts a second container, which fails with `Address already in use` because the service has a fixed IP. `-T` matters when redirecting output: without it, Docker allocates a TTY and the file gets Windows line endings.

Give `client.ovpn` to users. They connect with their RADIUS username and password. If `VPN_PUBLIC_HOST6` is set, the profile lists the server's IPv6 address as a second `remote`, which clients try when the first fails. [examples/client.sample.conf](examples/client.sample.conf) explains every option in it, plus optional client-side settings: a stored credentials file and systemd-resolved DNS.

## Managing pools

Pools are rows in MySQL. The easiest way to manage them is [host/vpn-pool.sh](host/vpn-pool.sh), run as root on the Docker host:

```sh
sh host/vpn-pool.sh list                  # all pools, their leases, and which wait for a restart
sh host/vpn-pool.sh show staff            # one pool in detail, with the groups that use it
sh host/vpn-pool.sh add                   # asks for every value, shows a summary, then asks to confirm
sh host/vpn-pool.sh add support --cidr 10.30.0.0/24 --cidr6 2001:db8:30::/64 \
    --dns "10.30.0.53 2001:db8:30::53" --domain support.example.com --route 192.168.60.0/24
sh host/vpn-pool.sh remove support        # refused while a group's Framed-Pool still names it
sh host/vpn-pool.sh --apply add ...       # also restart openvpn and vpn-routes right away
```

- **Validated before anything is written:** a new pool is checked together with the existing ones by the same code OpenVPN runs at startup (sizes, gateways, overlaps, IPv6 limits, IPv6 resolvers in IPv4-only pools, the Docker network and the RADIUS server). A bad pool is refused with the reason, and the tables stay as they were.
- **Defaults:** the gateways are the subnet's first address (stored explicitly), split tunnel (`--full-tunnel` for all traffic), no resolvers, no domain, no routes. `--dns` and `--route` can be repeated.
- **Applying:** after `add` or `remove`, the script asks whether to restart openvpn (which disconnects everyone; clients reconnect on their own) and reinstall the host routes. Answer no to batch several changes, or use `--apply` in scripts. Until then, `list` shows the pool as `new`, `changed` or `removed: restart openvpn`.
- **Database account:** root with `SQL_ROOT_PASSWORD` from `.env`, or `SQL_ADMIN_USER` / `SQL_ADMIN_PASSWORD` if set (e.g. for an external database). The password is passed to the container through the environment, not the command line. The tool runs as `vpn-pool.py` inside the openvpn container, which must be running.
- **Afterwards,** route the pool's subnets to the host on the upstream firewall and add its rules there, and point a group at it (`Framed-Pool`, see [Managing users and groups](#managing-users-and-groups-mysql)).

To change an existing pool's subnet, gateway or tunnel mode, use SQL as below. The tables (schema: [mysql/init/02-pools.sql](mysql/init/02-pools.sql)):

| Table | Columns | Meaning |
|---|---|---|
| `vpn_pools` | `name` | the pool's name, the value of a group's `Framed-Pool` |
| | `cidr`, `gateway` | the IPv4 subnet (/16 to /30) and the gateway, a host address in it; pools must not overlap |
| | `cidr6`, `gateway6` | optional IPv6 subnet (/64 to /124, OpenVPN's limits) and gateway (NULL = the prefix's `::1`) |
| | `redirect_gateway` | 0 = split tunnel (default), 1 = all traffic through the VPN |
| `vpn_pool_routes` | `pool_name`, `prefix` | routes for everyone in the pool, IPv4 or IPv6 (RADIUS can add more per group) |
| `vpn_settings` | `pool_name`, `name`, `value` | the pool's client settings, one row each: `dns` (resolvers, space-separated, IPv4 or IPv6) and `domain` (DNS domain). No row = none; there are no defaults |
| `vpn_ippool` | | the addresses FreeRADIUS hands out; maintained by OpenVPN, don't edit |

```sql
-- A new pool (sample data has staff, contractors and admins)
INSERT INTO vpn_pools (name, cidr, gateway, cidr6, gateway6) VALUES
  ('support', '10.30.0.0/24', '10.30.0.1', '2001:db8:30::/64', '2001:db8:30::1');
INSERT INTO vpn_pool_routes (pool_name, prefix) VALUES ('support', '192.168.60.0/24');
INSERT INTO vpn_settings (pool_name, name, value) VALUES
  ('support', 'dns',    '10.30.0.53 2001:db8:30::53'),
  ('support', 'domain', 'support.example.com');
UPDATE vpn_pools SET redirect_gateway = 1 WHERE name = 'support';

-- Change a pool's resolvers, or remove its domain
REPLACE INTO vpn_settings (pool_name, name, value) VALUES ('staff', 'dns', '10.255.255.53');
DELETE FROM vpn_settings WHERE pool_name = 'staff' AND name = 'domain';

-- Who has which address right now
SELECT * FROM vpn_leases;
```

**Pool changes take effect when OpenVPN restarts:** `docker compose restart openvpn`. A restart disconnects everyone, and clients reconnect automatically. At startup, OpenVPN:
1. reads the pool tables and validates them; if they are invalid (e.g. overlapping pools), it logs why and keeps restarting until they are fixed;
2. writes a snapshot to `data/vpn/pools.json`, which its hook scripts and the host's `vpn-routes.sh` read;
3. fills `vpn_ippool`: one row per IPv4 client address (every host of `cidr` except the gateway), and for IPv6 pools as many random IPv6 addresses; then it marks every address free.

If you added or removed a pool, also run `systemctl restart vpn-routes` on the host (after the restart) and update the routes on the upstream firewall. A group whose `Framed-Pool` names a pool that OpenVPN hasn't loaded yet is refused.

How addresses are assigned:
- **FreeRADIUS leases one free address per family** from the user's pool when the user logs in ([freeradius/sqlippool](freeradius/sqlippool)), and returns it as `Framed-IP-Address` / `Framed-IPv6-Address`. `connect.py` checks that it lies in the pool and pushes it.
- **A lease belongs to one connection** (user name plus the client's `ip:port`). The hourly re-authentication renews it, and Accounting-Stop at disconnect frees it. A lease nobody renews expires after 2 hours.
- **A full pool refuses new logins.** IPv6 never runs out first: an IPv6 pool has as many IPv6 addresses as IPv4 ones.

Tunnel mode, resolvers and domain:
- **Split tunnel (the default):** only the VPN subnet, the pool's routes and the group's RADIUS routes go through the tunnel.
- **Resolvers are routed through the tunnel.** In a split tunnel, the client also gets a host route (/32 or /128) to each resolver that no other route covers, so DNS queries go through the VPN. Otherwise an internal resolver would be unreachable. The upstream firewall must allow VPN clients to reach the resolvers.
- **Full tunnel (`redirect_gateway = 1`):** the server pushes `redirect-gateway def1 ipv6 bypass-dhcp`, and all traffic goes through the VPN. Internet access then needs outbound NAT for the pool on the upstream firewall.
- **How resolvers and the domain are sent:** as `dhcp-option DNS` / `DNS6` / `DOMAIN`. The domain is the client's DNS suffix: short names like `intranet` resolve as `intranet.corp.example.com`.
- **Which clients apply them:** Windows, macOS, iOS and Android clients apply them automatically. Linux clients need a helper script (see [examples/client.sample.conf](examples/client.sample.conf)).
- **IPv6 resolvers** are only allowed for pools with `cidr6`, and pushed only to clients that got an IPv6 address.
- **`vpnlib.py check`** shows every pool's subnets, gateways, tunnel mode, resolvers and domain, as loaded at the last start.

How the per-pool gateways work:
- **OpenVPN sets up the first pool's gateway on tun0, and `tun-up.sh` adds the rest.** OpenVPN configures only one address per family (`--ifconfig` / `--ifconfig-ipv6`, taken from the first pool, and the first pool with IPv6, by name). Its `--up` script, [tun-up.sh](openvpn/scripts/tun-up.sh), adds every other pool's gateway to tun0.
- **Each client gets its own pool's settings.** `connect.py` pushes the pool's netmask and `route-gateway`. There is no global gateway.
- **Pools must stay clear of other networks.** They must not overlap the Docker network (`172.30.0.0/24`) or the RADIUS server. The container refuses to start if one does.

IPv6 details:
- **Prefix lengths are limited.** OpenVPN only accepts IPv6 prefixes from /64 to /124 on a tun device, so `cidr6` must be in that range.
- **Use /64 pools.** Addresses in a /64 are random. Smaller pools get addresses in order, and a very small one (e.g. a /124) can have fewer IPv6 than IPv4 addresses; clients beyond that get IPv4 only.
- **IPv6 settings need an IPv6 pool.** IPv6 routes and DNS servers are only allowed in pools with `cidr6`.
- **IPv4-only full-tunnel pools block IPv6.** A `redirect_gateway` pool without `cidr6` pushes `block-ipv6`, so the client's IPv6 traffic is rejected instead of leaking past the VPN.
- **Removing every `cidr6` turns IPv6 in the tunnel off.** The listener stays dual-stack.

There's no per-pool firewall here: the upstream firewall filters by pool subnet.

## Managing users and groups (MySQL)

FreeRADIUS reads users and groups from MySQL with its standard schema, through [freeradius/sql](freeradius/sql). Every user is in exactly **one group**. The group supplies the pool and the routes:

| Table | Rows | Meaning |
|---|---|---|
| `radcheck` | `alice`, `Crypt-Password`, `:=`, `$6$…` | the user's password |
| `radusergroup` | `alice`, `staff` | the user's group (one per user, enforced by a unique key) |
| `radgroupreply` | `staff`, `Framed-Pool`, `:=`, `staff` | the group's pool: a `name` from `vpn_pools` |
| `radgroupreply` | `staff`, `Framed-Route`, `+=`, `10.255.255.1/32` | one row per IPv4 route |
| `radgroupreply` | `staff`, `Framed-IPv6-Route`, `+=`, `2001:db8:ffff::1/128` | one row per IPv6 route |
| `radgroupreply` | `contractors`, `Session-Timeout`, `:=`, `28800` | optional: maximum session length in seconds |
| `radgroupreply` | `admins`, `Class`, `:=`, `admins` | optional: echoed back in accounting |

How the attributes are used:
- **`Framed-Route`:** RFC 2865 form, `"<prefix>/<len> [<gateway> <metric>]"`. Only the prefix is used, since the route always points into the tunnel.
- **Bad routes are skipped, not fatal.** Routes that can't be parsed, a default route (`0.0.0.0/0`; use the pool's `redirect_gateway` instead), or routes overlapping the VPN subnet are skipped and logged. The login still succeeds.
- **`Framed-IPv6-Route`** works the same (RFC 3162). It is skipped, and logged, for groups whose pool has no `cidr6`.
- **A user without a group gets no pool** and is refused.
- **Routes only install paths.** Whether the user may actually reach a network is decided by the upstream firewall.

**Changes take effect at the user's next login.** No restart is needed. Connected users keep their pool and routes until they reconnect.

### Recipes

Open a MySQL shell as root:

```sh
docker compose exec mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" radius'
```

```sql
-- Overview: one row per user with group, pool, routes and timeout (NULL pool = refused)
SELECT * FROM vpn_users;

-- New group for an existing pool, with two routes
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES
  ('support', 'Framed-Pool',       ':=', 'contractors'),
  ('support', 'Framed-Route',      '+=', '10.20.0.0/16'),
  ('support', 'Framed-IPv6-Route', '+=', '2001:db8:20::/48');

-- New user in that group (hash generated as shown below)
INSERT INTO radcheck (username, attribute, op, value) VALUES ('erin', 'Crypt-Password', ':=', '$6$...');
INSERT INTO radusergroup (username, groupname) VALUES ('erin', 'support');

-- Move a user to another group
UPDATE radusergroup SET groupname = 'staff' WHERE username = 'erin';

-- Add or remove a route for a whole group
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES ('staff', 'Framed-Route', '+=', '192.0.2.0/24');
DELETE FROM radgroupreply WHERE groupname = 'staff' AND attribute = 'Framed-Route' AND value = '192.0.2.0/24';

-- Change a password, or disable / delete a user
UPDATE radcheck SET value = '$6$...' WHERE username = 'erin' AND attribute = 'Crypt-Password';
INSERT INTO radcheck (username, attribute, op, value) VALUES ('erin', 'Auth-Type', ':=', 'Reject');
DELETE FROM radcheck WHERE username = 'erin'; DELETE FROM radusergroup WHERE username = 'erin';
```

Store passwords as SHA-512 crypt hashes (`Crypt-Password`), not `Cleartext-Password`, which only the sample users use. To generate a hash, run this and enter the password at the prompt:

```sh
docker compose exec openvpn openssl passwd -6
```

A new pool needs a row in `vpn_pools` and an OpenVPN restart first (see [Managing pools](#managing-pools)). A group whose `Framed-Pool` doesn't match a loaded pool is refused, and the refusal is logged.

### Database

- **Bundled database (default, `mysql` in `COMPOSE_PROFILES`).** The `mysql` service is MySQL 8.4 on the private network, with no published port. Its data is in `data/mysql/`.
  - On its first start (empty `data/mysql/`), it runs [mysql/init/](mysql/init/):
    - the FreeRADIUS schema;
    - [02-pools.sql](mysql/init/02-pools.sql): the pool tables, `vpn_ippool` and the `vpn_leases` view;
    - [02-vpn.sql](mysql/init/02-vpn.sql): the one-group-per-user key, the `vpn_users` view, and a trigger that keeps passwords out of the `radpostauth` login log;
    - [03-grants.sh](mysql/init/03-grants.sh): grants that limit FreeRADIUS' database user to reading users and groups, writing accounting and leasing addresses, and create OpenVPN's account (`SQL_OPENVPN_USER`), which may only read the pool tables and maintain `vpn_ippool`;
    - the sample pools and users, if `SQL_SAMPLE_DATA=true`.
  - These scripts never run again. Later schema changes must be applied by hand (see [Upgrading the pool tables](#upgrading-the-pool-tables)).
- **External MySQL / MariaDB:**
  1. Remove `mysql` from `COMPOSE_PROFILES` and set `SQL_HOST`, `SQL_PORT`, `SQL_DATABASE`, `SQL_USER`, `SQL_PASSWORD` and `SQL_OPENVPN_PASSWORD` in `.env`.
  2. On the server, create the database and both users, load `01-schema.sql`, `02-pools.sql` and `02-vpn.sql`, and grant what [03-grants.sh](mysql/init/03-grants.sh) grants:
     - FreeRADIUS' user: `SELECT` on `radcheck`, `radreply`, `radgroupcheck`, `radgroupreply`, `radusergroup` and `nas`; `SELECT, INSERT, UPDATE` on `radacct`; `INSERT` on `radpostauth`; `SELECT, UPDATE` on `vpn_ippool`;
     - OpenVPN's user: `SELECT` on `vpn_pools`, `vpn_pool_routes` and `vpn_settings`; `SELECT, INSERT, UPDATE, DELETE` on `vpn_ippool`.
  3. If the database is reached over an untrusted network, enable the `tls` block in [freeradius/sql](freeradius/sql). OpenVPN's connection does not use TLS.
- **If the database is unreachable, logins are rejected.** Connected users stay connected until their next re-authentication, which happens hourly. OpenVPN itself waits for the database at startup, and restarts until it is reachable.
- **Accounting goes to `radacct`.** Each session's start, stop, duration, bytes, and IPv4 and IPv6 addresses are recorded there. Logins, both accepted and rejected, are recorded in `radpostauth`.

**External RADIUS server instead of the bundled FreeRADIUS:**
1. **In `.env`:** remove `freeradius` from `COMPOSE_PROFILES` (e.g. `COMPOSE_PROFILES=mysql`), and set `RADIUS_SERVER=<host>`, plus `RADIUS_AUTH_PORT` / `RADIUS_ACCT_PORT` if they aren't 1812 / 1813. Stop and remove the bundled one: `docker compose rm -sf freeradius`, then `docker compose up -d`.
2. **Register this host as a client** on that server, with the same `RADIUS_SECRET`. Requests leave through Docker's outbound NAT, so they come from the Docker host's address, not the container's; if the server is reached over IPv6, register the host's IPv6 address too.
3. **Allow UDP 1812 and 1813** from the host to the server on every firewall in between. Accounting matters: its Stop frees the session's addresses.
4. **Configure it like the bundled one.** The server must use the same database as OpenVPN (`SQL_HOST`), because OpenVPN fills `vpn_ippool` there at startup and the server assigns addresses from it. For FreeRADIUS 3.2, use this project's [freeradius/default](freeradius/default) site, [freeradius/sql](freeradius/sql), [freeradius/sqlippool](freeradius/sqlippool) and [freeradius/ippool-queries.conf](freeradius/ippool-queries.conf). Another server must behave the same: return the group's `Framed-Pool` (and optional route attributes), assign `Framed-IP-Address` / `Framed-IPv6-Address` from `vpn_ippool` keyed by `User-Name` and `NAS-Port-Id`, renew the lease on re-authentication, free it on Accounting-Stop, and reject users without a pool or with a full pool.
5. **VPN clients can't reach it:** OpenVPN resolves `RADIUS_SERVER` at startup and blocks its addresses for VPN clients, like the Docker network.

`tests/e2e.sh` needs the bundled FreeRADIUS and database.

### Upgrading from pools.json

Older versions read the pools from `openvpn/pools.json`. To move an existing installation to the pool tables:
1. Add `SQL_OPENVPN_PASSWORD` to `.env` (`openssl rand -hex 32`), and pull the new version.
2. Recreate the database container so it gets the new variable, then create the tables and grants:
   ```sh
   docker compose up -d mysql
   docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot "$MYSQL_DATABASE"' < mysql/init/02-pools.sql
   docker compose exec -T mysql sh < mysql/init/03-grants.sh
   ```
3. Insert your pools, routes, and each pool's `dns` and `domain` into `vpn_pools`, `vpn_pool_routes` and `vpn_settings` (see [Managing pools](#managing-pools)). There is no `default_pool` any more: users without a valid pool are refused. Top-level `dns` / `domain` defaults no longer exist either: give every pool its own rows.

### Upgrading the pool tables

Schema changes to an existing database come as scripts in [mysql/upgrade/](mysql/upgrade/), named by date. Run the ones newer than your installation, in order, as root, then restart openvpn:

```sh
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot "$MYSQL_DATABASE"' < mysql/upgrade/2026-12-05-settings-per-pool.sql
docker compose restart openvpn
```

- `2026-12-05-settings-per-pool.sql`: moves resolvers and domain into `vpn_settings`, per pool. Each pool keeps exactly what it pushed before: the old defaults are copied into every pool that used them.
4. `docker compose up -d --build`, then `systemctl restart vpn-routes`.

## Operations

```sh
docker compose exec openvpn radtest.py alice alice-password       # RADIUS round-trip: the group's pool and routes
docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py leases   # sessions on this server
docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py check    # pools as loaded at startup
docker compose exec openvpn cat /run/openvpn/status.log            # connected clients
docker compose exec openvpn nft list table inet vpn               # client isolation rules
sh host/vpn-routes.sh status                                       # host routes (as root)
docker compose exec openvpn python3 -m unittest discover -s /opt/vpn-tests -v   # unit tests
```

To get FreeRADIUS debug output, set `RADIUS_DEBUG=true` in `.env` and run `docker compose up -d freeradius`, which recreates the container. Debug mode runs `-X`: it handles one request at a time and logs passwords in clear text, so use it only for troubleshooting.

## Testing end to end

With the stack running on the bundled database, loaded with the sample pools and users (`SQL_SAMPLE_DATA=true` on its first start), run this on the Docker host from the project directory:

```sh
sh tests/e2e.sh
```

The script starts throw-away OpenVPN client containers as `alice`, `bob`, `carol` and `dave`, on a temporary dual-stack Docker network. They connect through the host's published port, just like real clients. The script then checks:

- **RADIUS and MySQL:**
  - `vpn_users` shows the expected group and pool;
  - alice is accepted with her group's pool and route, and a wrong password is rejected;
  - `radpostauth` holds no passwords;
  - FreeRADIUS' database user can't modify users.
- **Host routing:** a return route is installed for every pool, IPv4 and IPv6, and the pool snapshot lists every pool.
- **Address pool:** `vpn_ippool` has 253 IPv4 addresses per sample pool (a /24 minus its gateway), as many IPv6 addresses for the dual-stack pools, none for admins, and no gateways.
- **Addresses:**
  - alice gets `10.8.1.x` and `2001:db8:8:1:…` (staff);
  - bob gets `10.20.2.x` and `2001:db8:20:2:…` (contractors);
  - carol gets `10.8.10.x` (admins, IPv4-only) and no IPv6;
  - dave has no pool and is refused.
- **Leases:** the clients' addresses are leased to them in `vpn_ippool` (carol one, the others two; dave none).
- **Per-pool subnets:** each client's tun0 has its pool's prefix length (alice `10.8.1.x/24`, bob `10.20.2.x/24` and an IPv6 /64), and the PUSH_REPLY carries its own pool's `route-gateway`.
- **Split tunnel and DNS:**
  - no client gets `redirect-gateway`, and alice's internet traffic stays outside the tunnel;
  - alice receives the top-level resolvers (IPv4 and IPv6) and the domain, with routes to the resolvers through the tunnel;
  - carol (IPv4-only) gets no IPv6 resolver.
- **Client isolation, over IPv4 and IPv6:** everyone reaches their own pool's gateway, but no client reaches any other client (same pool or not), and none reaches the RADIUS server or the Docker network.
- **RADIUS routes:**
  - bob gets the `Framed-Route` to `10.255.255.1` and the `Framed-IPv6-Route` to `2001:db8:ffff::1`.
  - The clients can ping those addresses, if they exist on the host.
  - tcpdump on the host shows bob's real IPv4 and IPv6 addresses, proving there's no NAT.
- **Disconnect and accounting:** bob's session is released at once, his addresses are freed in `vpn_ippool`, and his session is closed in `radacct` with both addresses. His group's `Session-Timeout` was applied.
- **IPv6 transport:** bob reconnects to the host's global IPv6 address and gets both addresses again.
- **Lease renewal:** alice reconnects with `--reneg-sec 15`; after the server re-authenticates her, she keeps both addresses and exactly her two leases.

It prints PASS, FAIL or SKIP for each check, exits non-zero if any check fails, and removes its containers and network afterwards. These environment variables change its defaults:
- `E2E_REMOTE=<ip>` / `E2E_REMOTE6=<ip6>`: connect to addresses other than the host's primary IPv4 / global IPv6 address.
- `E2E_ROUTE_TARGET=<ip>` / `E2E_ROUTE_TARGET6=<ip6>`: test different route targets.

A client that disappears without saying goodbye (crash, network loss) is released after the server's ping timeout, about 2 minutes.

## Notes and limitations

- **The server container is locked down.** It runs with a read-only root filesystem (only `/run` and `/tmp` are writable, in memory), `no-new-privileges`, and every Linux capability dropped except the six it needs (listed in `docker-compose.yml`). Its PKI mount is read-only. The server image holds only what the server runs: easy-rsa, openssl and ping live in a separate `tools` image (compose service `pki`, Dockerfile target `tools`), used by `init-pki.sh` and the e2e test clients. OpenVPN is Debian's 2.7 package from `trixie-backports` (trixie itself has 2.6, which can't use the kernel's `ovpn` module); everything else is from trixie. Backports are updated by their maintainers rather than the Debian security team, so rebuild regularly (`docker compose build --pull`) to pick up fixes. Compression is refused (`allow-compression no`).
- **FreeRADIUS, MySQL and the `pki` tool container are locked down the same way:** read-only root filesystem, `no-new-privileges`, all capabilities dropped except the few each one needs to start and switch to its own user (listed with reasons in `docker-compose.yml`). FreeRADIUS and MySQL then run with no capabilities at all. MySQL also has its X Protocol listener (port 33060) turned off and file import/export disabled (`--secure-file-priv=NULL`), and its health check passes the root password through the environment rather than the command line.

- **Authentication is deferred, so a slow RADIUS server stalls no tunnel.** OpenVPN is single-threaded and forwards no traffic while a hook script runs. `auth.py` therefore only checks the input, starts a background process and exits (code 2). That process asks RADIUS, which takes at most `RADIUS_TIMEOUT` × (`RADIUS_RETRIES` + 1), so 9 s by default, and then writes the decision into OpenVPN's `auth_control_file`. Accounting (Start and Stop) is sent from background processes too. A login that gets no decision fails after `hand-window` (60 s). The compose file runs the container with `init: true`, so these background processes are reaped when they end.
- **A login that times out can leave an address leased.** If FreeRADIUS answers only after the hook gave up (e.g. it was stuck and then caught up on queued requests), it still assigns the addresses, and nobody uses them. They are freed when the lease expires (2 hours) or when openvpn restarts.
- **RADIUS re-checks the password on every TLS renegotiation** (hourly). A user who is disabled in RADIUS is therefore dropped within an hour. Session lengths are enforced through `Session-Timeout`.
- **Only one session per user by default.** A second login kicks the first. Uncomment `duplicate-cn` in `server.conf` to allow several devices per user.
- **One group per user.** Users who need a different mix of routes need their own group.
- **Restarting the container frees every address** (`vpn_ippool`), because every client re-authenticates anyway. Accounting-Stop is not sent for sessions that end that way.
- **Leases depend on re-authentication.** FreeRADIUS renews a session's lease at every TLS renegotiation (`reneg-sec`, hourly by default) and lets it expire after 2 hours otherwise. Don't enable `auth-gen-token`, which skips re-authentication. If a login fails after FreeRADIUS assigned addresses (the client never reaches client-connect), they stay leased until they expire.
- **Pools are limited to /16** (65,534 addresses), because every address is a row in `vpn_ippool`.
- **Docker restarts briefly break routing.** While the Docker daemon restarts (e.g. during an update), the host routes are removed and re-added along with it, so VPN traffic pauses for a few seconds. Sessions stay up if `live-restore` is enabled.
- **Every user gets an IPv4 address.** IPv6 is added per pool; IPv6-only pools aren't supported.
- **Clients with IPv6 disabled in their OS** can't set up the pushed IPv6 address. Give such users an IPv4-only pool, or add `pull-filter ignore "ifconfig-ipv6"` and `pull-filter ignore "route-ipv6"` to their profile.
- **Protect the CA key.** It is at `data/pki/easyrsa/private/ca.key`. Move it offline after setup.
- **The image is based on `debian:trixie-slim`,** whatever OS the host runs.
