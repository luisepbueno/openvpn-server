# Testing end to end

`tests/e2e.sh` checks a running stack with real OpenVPN clients. Back to the [README](../README.md).

## Running it

With the stack running on the bundled database, loaded with the sample pools and users (`SQL_SAMPLE_DATA=true` on its first start), run this on the Docker host from the project directory:

```sh
sh tests/e2e.sh
```

It needs the bundled FreeRADIUS and database. `tcpdump` on the host lets it also confirm that traffic isn't NATed.

The script starts throw-away OpenVPN client containers as `alice`, `bob`, `carol` and `dave`, on a temporary dual-stack Docker network. They connect through the host's published port, just like real clients. It prints PASS, FAIL or SKIP for each check, exits non-zero if any check fails, and removes its containers and network afterwards.

These environment variables change its defaults:
- `E2E_REMOTE=<ip>` / `E2E_REMOTE6=<ip6>`: connect to addresses other than the host's primary IPv4 / global IPv6 address.
- `E2E_ROUTE_TARGET=<ip>` / `E2E_ROUTE_TARGET6=<ip6>`: test different route targets.

## What it checks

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
  - alice receives her pool's resolvers (IPv4 and IPv6) and domain, with routes to the resolvers through the tunnel;
  - carol (IPv4-only) gets no IPv6 resolver.
- **Client isolation, over IPv4 and IPv6:** everyone reaches their own pool's gateway, but no client reaches any other client (same pool or not), and none reaches the RADIUS server or the Docker network.
- **RADIUS routes:**
  - bob gets the `Framed-Route` to `10.255.255.1` and the `Framed-IPv6-Route` to `2001:db8:ffff::1`.
  - The clients can ping those addresses, if they exist on the host.
  - tcpdump on the host shows bob's real IPv4 and IPv6 addresses, proving there's no NAT.
  - Packets from bob with a spoofed source address (IPv4 and IPv6) are dropped.
- **Disconnect and accounting:** bob's session is released at once, his addresses are freed in `vpn_ippool`, and his session is closed in `radacct` with both addresses. His group's `Session-Timeout` was applied.
- **IPv6 transport:** bob reconnects to the host's global IPv6 address and gets both addresses again.
- **Lease renewal:** alice reconnects with `--reneg-sec 15`; after the server re-authenticates her, she keeps both addresses and exactly her two leases.
- **Deferred authentication:** with FreeRADIUS paused, logins fail but a connected client stays reachable.
- **Data channel offload:** tun0 is an `ovpn` device whenever the host has the module loaded.
- **Pool admin tool:** `vpn-pool.sh` adds, validates and removes pools.

A client that disappears without saying goodbye (crash, network loss) is released after the server's ping timeout, about 2 minutes.
