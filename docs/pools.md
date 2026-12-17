# Managing pools

A pool is an IPv4 subnet (plus an optional IPv6 one) with its own gateway, resolvers, domain and routes. Pools are rows in MySQL; a group's `Framed-Pool` points its users at one. For how pools work, see [How it works](architecture.md). Back to the [README](../README.md).

## The pool tool

The easiest way to manage pools is [host/vpn-pool.sh](../host/vpn-pool.sh), run as root on the Docker host:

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
- **Afterwards,** route the pool's subnets to the host on the upstream firewall and add its rules there ([Routing](routing.md)), and point a group at it (`Framed-Pool`, see [Managing users and groups](users-and-groups.md)).

## The pool tables

To change an existing pool's subnet, gateway or tunnel mode, use SQL. The tables (schema: [mysql/init/02-pools.sql](../mysql/init/02-pools.sql)):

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

## Applying changes

**Pool changes take effect when OpenVPN restarts:** `docker compose restart openvpn`. A restart disconnects everyone, and clients reconnect automatically. At startup, OpenVPN:
1. reads the pool tables and validates them; if they are invalid (e.g. overlapping pools), it logs why and keeps restarting until they are fixed;
2. writes a snapshot to `data/vpn/pools.json`, which its hook scripts and the host's `vpn-routes.sh` read;
3. fills `vpn_ippool`: one row per IPv4 client address (every host of `cidr` except the gateway), and for IPv6 pools as many random IPv6 addresses; then it marks every address free.

If you added or removed a pool, also run `systemctl restart vpn-routes` on the host (after the restart) and update the routes on the upstream firewall. A group whose `Framed-Pool` names a pool that OpenVPN hasn't loaded yet is refused.

`vpnlib.py check` shows every pool's subnets, gateways, tunnel mode, resolvers and domain, as loaded at the last start (see [Operations](operations.md)).

## Rules to keep in mind

- Pools are /16 to /30 (every address is a row in `vpn_ippool`), and `cidr6` is /64 to /124. Prefer /64 for IPv6: see [IPv6](architecture.md#ipv6).
- Pools must not overlap each other, the Docker network (`172.30.0.0/24`) or the RADIUS server.
- IPv6 routes and IPv6 resolvers are only allowed in pools with `cidr6`.
- In split-tunnel pools, resolvers get host routes through the tunnel; the upstream firewall must allow clients to reach them. See [Tunnel mode, resolvers and domain](architecture.md#tunnel-mode-resolvers-and-domain).
