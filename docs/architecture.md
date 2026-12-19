# How it works

How a login turns into an address, how the pools and gateways fit together, and what the container does with the traffic. Back to the [README](../README.md).

## Login flow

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

Users log in with a username and password that FreeRADIUS checks against MySQL. Each user belongs to one group, and the group's RADIUS reply decides two things:
- **`Framed-Pool`**: which subnet the user lands in (an IPv4 subnet, plus an IPv6 one if the pool has it);
- **`Framed-Route` / `Framed-IPv6-Route`**: which routes their client installs.

- **Clients have no certificates.** Everyone uses the same `client.ovpn` (the CA plus a `tls-crypt` key), and the server authenticates them through RADIUS.
- **Fail-closed:** OpenVPN has no address pool of its own. A user without a group, with an unknown pool, or whose pool is full is refused.
- **Routes come from two places:** the pool's `push_routes` and the user's RADIUS `Framed-Route` / `Framed-IPv6-Route` attributes. They're merged without duplicates.

## Pools and gateways

- **Pools, users, groups and routes all live in MySQL.** There is no pool file to edit: see [Managing pools](pools.md).
- **Every pool is its own subnet with its own gateway** (table `vpn_pools`), e.g. staff `10.8.1.0/24` with gateway `10.8.1.1`, and contractors `10.20.2.0/24` with gateway `10.20.2.1`.
  - Pools can come from unrelated address ranges. They only must not overlap.
  - A client gets its pool's netmask and gateway, like on an ordinary LAN.
  - All gateways are addresses of the server's tun0, so every pool still goes through the same server and the same firewall rules.
- **OpenVPN sets up the first pool's gateway on tun0, and `tun-up.sh` adds the rest.** OpenVPN configures only one address per family (`--ifconfig` / `--ifconfig-ipv6`, taken from the first pool, and the first pool with IPv6, by name). Its `--up` script, [tun-up.sh](../openvpn/scripts/tun-up.sh), adds every other pool's gateway to tun0.
- **Each client gets its own pool's settings.** `connect.py` pushes the pool's netmask and `route-gateway`. There is no global gateway.
- **Pools must stay clear of other networks.** They must not overlap the Docker network (`172.30.0.0/24`) or the RADIUS server. The container refuses to start if one does.

## Address assignment

FreeRADIUS assigns the addresses from the table `vpn_ippool` (its `sqlippool` module), which OpenVPN fills from the pool definitions when it starts. You never list addresses yourself.

- **FreeRADIUS leases one free address per family** from the user's pool when the user logs in ([freeradius/sqlippool](../freeradius/sqlippool)), and returns it as `Framed-IP-Address` / `Framed-IPv6-Address`. `connect.py` checks that it lies in the pool and pushes it.
- **A lease belongs to one connection** (user name plus the client's `ip:port`). The hourly re-authentication renews it, and Accounting-Stop at disconnect frees it. A lease nobody renews expires after 2 hours.
- **A full pool refuses new logins.** IPv6 never runs out first: an IPv6 pool has as many IPv6 addresses as IPv4 ones.

## IPv6

- **IPv6 is optional, per pool.** A pool with `cidr6` hands out an IPv6 address as well. That address is independent of the IPv4 one: a random interface ID, so it can't be guessed from the IPv4 address. Pools without `cidr6` are IPv4-only.
- **Prefix lengths are limited.** OpenVPN only accepts IPv6 prefixes from /64 to /124 on a tun device, so `cidr6` must be in that range.
- **Use /64 pools.** Addresses in a /64 are random. Smaller pools get addresses in order, and a very small one (e.g. a /124) can have fewer IPv6 than IPv4 addresses; clients beyond that get IPv4 only.
- **IPv6 settings need an IPv6 pool.** IPv6 routes and DNS servers are only allowed in pools with `cidr6`.
- **IPv4-only full-tunnel pools block IPv6.** A `redirect_gateway` pool without `cidr6` pushes `block-ipv6`, so the client's IPv6 traffic is rejected instead of leaking past the VPN.
- **Removing every `cidr6` turns IPv6 in the tunnel off.** The listener stays dual-stack.

## Tunnel mode, resolvers and domain

- **Split tunnel (the default):** only the VPN subnet, the pool's routes and the group's RADIUS routes go through the tunnel. Everything else uses the client's own internet connection.
- **Full tunnel (`redirect_gateway = 1`):** the server pushes `redirect-gateway def1 ipv6 bypass-dhcp`, and all traffic goes through the VPN. Internet access then needs outbound NAT for the pool on the upstream firewall.
- **Every client receives its pool's resolvers and domain name** (table `vpn_settings`, per pool).
- **Resolvers are routed through the tunnel.** In a split tunnel, the client also gets a host route (/32 or /128) to each resolver that no other route covers, so DNS queries go through the VPN. Otherwise an internal resolver would be unreachable. The upstream firewall must allow VPN clients to reach the resolvers.
- **How resolvers and the domain are sent:** as `dhcp-option DNS` / `DNS6` / `DOMAIN`. The domain is the client's DNS suffix: short names like `intranet` resolve as `intranet.corp.example.com`.
- **Which clients apply them:** Windows, macOS, iOS and Android clients apply them automatically. Linux clients need a helper script (see [examples/client.sample.conf](../examples/client.sample.conf)).
- **IPv6 resolvers** are only allowed for pools with `cidr6`, and pushed only to clients that got an IPv6 address.

## Traffic and policy

- **The upstream firewall makes the policy decisions.** VPN traffic is routed without NAT, so it sees each client's real address (`10.8.1.x` / `2001:db8:8:1::/64` = staff, `10.20.2.x` / `2001:db8:20:2::/64` = contractors, …) and can filter per group or per user. See [Routing](routing.md).
- **The container enforces only what the upstream firewall can't:**
  - **Client isolation:** VPN clients never reach each other, neither directly nor hairpinned back through the upstream network.
  - **The Docker network is off limits:** clients can't reach FreeRADIUS or anything else on the container's own Docker network.
  - Source addresses can be trusted, because packets whose source doesn't match the client's assigned address are dropped (by OpenVPN, or by the kernel with DCO).
- There's no per-pool firewall in the container: the upstream firewall filters by pool subnet.

## Deferred authentication

Authentication is deferred, so a slow RADIUS server stalls no tunnel. OpenVPN is single-threaded and forwards no traffic while a hook script runs. `auth.py` therefore only checks the input, starts a background process and exits (code 2). That process asks RADIUS, which takes at most `RADIUS_TIMEOUT` × (`RADIUS_RETRIES` + 1), so 9 s by default (both settable in `.env`; openvpn refuses to start if the product reaches 60 s), and then writes the decision into OpenVPN's `auth_control_file`. Accounting (Start and Stop) is sent from background processes too. A login that gets no decision fails after `hand-window` (60 s). The compose file runs the container with `init: true`, so these background processes are reaped when they end.

## Data channel offload (DCO)

OpenVPN is Debian's 2.7 package from `trixie-backports`, which can use the kernel's `ovpn` module (Linux 6.16 or later). With the module loaded on the host, the kernel encrypts and forwards VPN packets instead of OpenVPN in user space. Without it, OpenVPN works the same, only slower. See [Installation](installation.md#host-requirements) for loading the module.

## Repository layout

| Path | Purpose |
|---|---|
| `docker-compose.yml` | `openvpn`, `freeradius` and `mysql` on a private dual-stack network (172.30.0.0/24, fd00:172:30::/64), plus the `pki` tool service |
| `openvpn/server.conf` | OpenVPN 2.7 server config |
| `openvpn/scripts/` | Hook scripts (`auth.py`, `connect.py`, `disconnect.py`), `vpnlib.py`, `nft-gen.py`, `radtest.py`, `vpn-pool.py` (pool admin tool) |
| `openvpn/tools/` | `init-pki.sh`, `make-profile.sh` |
| `freeradius/` | `clients.conf`, the `sql` module (users, groups and accounting in MySQL), the `sqlippool` instances and their queries (address assignment), and the slim `default` site |
| `mysql/init/`, `mysql/upgrade/` | Database schema (including the pool tables), grants and optional sample data, loaded on the bundled database's first start; schema upgrades for existing databases |
| `host/` | `vpn-routes.sh` and its systemd unit: host routing for the VPN subnets; `vpn-pool.sh`: add, list and remove pools |
| `tests/e2e.sh` | End-to-end test against a running stack |
| `docs/` | Detailed documentation |
| `data/pki/`, `data/mysql/`, `data/vpn/` | Generated CA, server cert and keys; the bundled database; the pool snapshot `pools.json` that OpenVPN writes at startup (all git-ignored) |
| `examples/client.sample.conf` | Annotated client config, with each option explained |
