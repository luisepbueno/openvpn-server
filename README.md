# OpenVPN + FreeRADIUS with per-group subnets

A single OpenVPN instance listens on one UDP port. Users log in with a username and password that FreeRADIUS checks. The RADIUS reply decides two things:
- **`Framed-Pool`**: which subnet the user lands in;
- **`Framed-Route`**: which routes their client installs.

VPN traffic is **routed without NAT** to an upstream firewall (e.g. OPNsense), which decides what each user may reach.

```
client ──UDP 1194──> openvpn container (tun0 10.8.0.1/16)
                       auth.py       ── Access-Request ──> freeradius
                                     <─ Accept + Framed-Pool="staff", Framed-Route="10.255.255.1/32"
                       connect.py    -> IP from pool "staff" (10.8.1.0/24), push routes, Accounting-Start
                       disconnect.py -> release IP + Accounting-Stop

client traffic ─> tun0 ─> container (client isolation only) ─> Docker host ─> upstream firewall (OPNsense)
                                                                (routes: host/vpn-routes.sh)
```

- **Pools** are /24 slices of one supernet ([openvpn/pools.json](openvpn/pools.json)). Every client gets the supernet mask, so the gateway 10.8.0.1 is always reachable.
- **Routes come from two places:** the pool's `push_routes` and the user's RADIUS `Framed-Route` attributes. They're merged without duplicates.
- **The upstream firewall makes the policy decisions.** Traffic isn't NATed, so it sees each client's real address (`10.8.1.x` = staff, `10.8.2.x` = contractors, …) and can filter per group or per user.
- **The container enforces only what the upstream firewall can't:**
  - **Client isolation:** VPN clients never reach each other, neither directly nor hairpinned back through the upstream network.
  - **The Docker network is off limits:** clients can't reach FreeRADIUS or anything else on the container's own Docker network.
  - Source addresses can be trusted, because OpenVPN drops packets whose source doesn't match the client's assigned IP.
- **Clients have no certificates.** Everyone uses the same `client.ovpn` (the CA plus a `tls-crypt` key), and the server authenticates them through RADIUS.
- **Fail-closed:** OpenVPN has no address pool of its own, so a user without a valid `Framed-Pool` is refused, unless you set `default_pool`.

## Layout

| Path | Purpose |
|---|---|
| `docker-compose.yml` | `openvpn` + `freeradius` on a private network (172.30.0.0/24) |
| `openvpn/server.conf` | OpenVPN 2.6 server config |
| `openvpn/pools.json` | Subnets and per-pool client settings (routes, DNS, redirect-gateway) |
| `openvpn/scripts/` | Hook scripts (`auth.py`, `connect.py`, `disconnect.py`), `vpnlib.py`, `nft-gen.py`, `radtest.py` |
| `openvpn/tools/` | `init-pki.sh`, `make-profile.sh` |
| `freeradius/` | `clients.conf` and sample users (`authorize`) |
| `host/` | `vpn-routes.sh` and its systemd unit: host routing for the VPN subnets |
| `tests/e2e.sh` | End-to-end test against a running stack |
| `data/pki/` | Generated CA, server cert and keys (git-ignored) |
| `examples/client.sample.conf` | Annotated client config, with each option explained |

## Host requirements

Any Linux host that runs Docker will do. It needs:

- **Docker Engine with the Compose v2 plugin** (`docker compose`).
- **A TUN device**, `/dev/net/tun`. The `tun` kernel module must be loaded.
- **Permission for the container to use `NET_ADMIN`.** Rootless Docker and some locked-down platforms don't allow it.
- **The VPN port (`VPN_PORT`, UDP) reachable from your clients,** through every firewall and any cloud security group in between.
- **IP forwarding** (Docker enables it) and **systemd**, for the routing unit below. Without systemd, run `host/vpn-routes.sh up` from your own boot scripts.

For a step-by-step host install and hardening guide, see [docs/host-ubuntu-26.04.md](docs/host-ubuntu-26.04.md).

## Routing (no NAT)

VPN clients keep their `10.8.x.x` addresses all the way to the upstream firewall. Three things make that work:

1. **On the Docker host:** a return route `10.8.0.0/16 via 172.30.0.10 dev br-vpn`. Optionally, a policy route sends traffic *from* the VPN to a specific next hop (`UPLINK_GATEWAY` in `.env`), such as an OPNsense on a transfer network that isn't the host's default gateway. Destinations on the host itself are still delivered locally. [host/vpn-routes.sh](host/vpn-routes.sh) sets both up. Install it once as a systemd unit, which also re-applies the routes when Docker restarts:

   ```sh
   install -m 644 host/vpn-routes.service /etc/systemd/system/   # adjust paths inside if not in /opt/vpn
   systemctl daemon-reload && systemctl enable --now vpn-routes
   sh host/vpn-routes.sh status
   ```

   `docker compose down` deletes the `br-vpn` bridge and the routes with it. After the next `up`, run `systemctl restart vpn-routes`.

2. **On the upstream firewall / router:**
   - a static route `10.8.0.0/16` via the Docker host's address on that network;
   - rules per group subnet (or per user address) for what VPN clients may reach;
   - outbound NAT for `10.8.0.0/16` if clients need internet access. On OPNsense, the automatic outbound NAT only covers its own networks, so add a manual or hybrid rule.

3. **On the Docker host's own firewall:** VPN traffic *to the host itself* passes the host's INPUT chain, so services on the host need rules for `10.8.0.0/16`. With ufw, ping is allowed by default, but `ufw allow from 10.8.0.0/16 to 10.255.255.1 port 443 proto tcp` would be needed for HTTPS. Traffic *through* the host is accepted by Docker's own forwarding rules.

## First start

```sh
cp .env.example .env               # set RADIUS_SECRET (openssl rand -hex 32) and VPN_PUBLIC_HOST
docker compose build
docker compose run --rm --no-deps --entrypoint init-pki.sh openvpn   # once, before "up"
docker compose up -d
docker compose logs -f openvpn
docker compose exec -T openvpn make-profile.sh > client.ovpn
```

Once the stack is running, use `docker compose exec` (not `run`) for anything in the `openvpn` service. `run` starts a second container, which fails with `Address already in use` because the service has a fixed IP. `-T` matters when redirecting output: without it, Docker allocates a TTY and the file gets Windows line endings.

Give `client.ovpn` to users. They connect with their RADIUS username and password. [examples/client.sample.conf](examples/client.sample.conf) explains every option in it, plus optional client-side settings: a stored credentials file, IPv6 leak blocking, and systemd-resolved DNS.

## Managing pools

Edit [openvpn/pools.json](openvpn/pools.json), then run `docker compose restart openvpn`. A restart disconnects everyone, and clients reconnect automatically.

```jsonc
"contractors": {
  "cidr": "10.8.2.0/24",                 // must be inside "supernet", must not overlap other pools
  "redirect_gateway": false,              // true = all client traffic goes through the VPN
  "push_routes": ["192.168.50.0/24"],     // routes for everyone in this pool (RADIUS can add more)
  "dns": []                               // pushed DNS servers
}
```

There's no per-pool firewall here: the upstream firewall filters by pool subnet. The old `allow` and `peers` keys are rejected with an error, so no one assumes a filter is active when it isn't.

`default_pool` is the pool for users whose `Framed-Pool` is missing or unknown. Set it to `null` to refuse those users.

Validate the file before restarting, with `docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py check`. The file is bind-mounted, so the running container already sees your edit. If the file is invalid, the restart fails and the container keeps restarting.

## Managing users (RADIUS)

The VPN only needs one thing from RADIUS: an Access-Accept that carries `Framed-Pool = "<pool name>"`. Three optional attributes are also used:
- **`Framed-Route`:** a route pushed to the client. Send one attribute per route, in the RFC 2865 form `"<prefix>/<len> [<gateway> <metric>]"`, e.g. `"10.255.255.1/32"`. Only the prefix is used, since the route always points into the tunnel. Routes that can't be parsed, a default route (`0.0.0.0/0`; use the pool's `redirect_gateway` instead), or routes overlapping the VPN subnet are skipped and logged. The login still succeeds.
- **`Session-Timeout`:** maximum session length in seconds.
- **`Class`:** echoed back in accounting.

Changes take effect at the user's next login.

**Bundled FreeRADIUS (testing):** edit [freeradius/authorize](freeradius/authorize), then run `docker compose restart freeradius`. Use `Framed-Route +=` to give a user several routes.

**Production:** move users to SQL or LDAP and set `Framed-Pool` and `Framed-Route` per group. With SQL, those are rows in `radgroupreply`:

```sql
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES ('staff', 'Framed-Pool', ':=', 'staff');
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES ('staff', 'Framed-Route', '+=', '10.255.255.1/32');
INSERT INTO radusergroup (username, groupname, priority) VALUES ('alice', 'staff', 1);
```

A route only installs the path to a network. Whether the user may actually reach it is decided by the upstream firewall.

**External RADIUS server:**
1. Set `RADIUS_SERVER=<host>` in `.env`.
2. Remove the `freeradius` service and the `depends_on` entry that points to it.
3. Register the Docker host's IP as a client on that server with the same `RADIUS_SECRET`.

## Operations

```sh
docker compose exec openvpn radtest.py alice alice-password       # RADIUS round-trip and the pool it would assign
docker compose exec openvpn python3 /etc/openvpn/scripts/vpnlib.py leases   # current IP leases
docker compose exec openvpn cat /run/openvpn/status.log            # connected clients
docker compose exec openvpn nft list table inet vpn               # client isolation rules
sh host/vpn-routes.sh status                                       # host routes (as root)
docker compose exec openvpn python3 -m unittest discover -s /opt/vpn-tests -v   # unit tests
```

To get FreeRADIUS debug output, set `RADIUS_DEBUG=true` in `.env` and run `docker compose up -d freeradius`, which recreates the container. Debug mode runs `-X`: it handles one request at a time and logs passwords in clear text, so use it only for troubleshooting.

## Testing end to end

With the stack running and the sample users and pools in place, run this on the Docker host from the project directory:

```sh
sh tests/e2e.sh
```

The script starts throw-away OpenVPN client containers as `alice`, `bob`, `carol` and `dave`. They connect through the host's published port, just like real clients. The script then checks:

- **RADIUS:** accept with the right pool, and reject on a wrong password.
- **Addresses:** alice gets `10.8.1.x` (staff), bob `10.8.2.x` (contractors), carol `10.8.10.x` (admins). dave has no pool and is refused.
- **Host routing:** the return route for `10.8.0.0/16` is installed.
- **Client isolation:** everyone reaches the gateway, but no client reaches any other client, and none reaches the RADIUS server or the Docker network.
- **RADIUS routes:**
  - bob, who is split-tunnel, gets the `Framed-Route` to `10.255.255.1`.
  - alice, bob and carol can ping it, if that address exists on the host.
  - tcpdump on the host shows bob's real `10.8.2.x` address, proving there's no NAT.
- **Disconnect:** bob's lease is released at once, and FreeRADIUS records Accounting-Stop for his session.

It prints PASS, FAIL or SKIP for each check, exits non-zero if any check fails, and removes its containers afterwards. Two environment variables change its defaults:
- `E2E_REMOTE=<ip>`: connect to an address other than the host's primary IPv4.
- `E2E_ROUTE_TARGET=<ip>`: test a different route target.

FreeRADIUS writes accounting records to `/var/log/freeradius/radacct/172.30.0.10/` in the freeradius container. A client that disappears without saying goodbye (crash, network loss) is released after the server's ping timeout, about 2 minutes.

## Notes and limitations

- **Authentication is synchronous.** OpenVPN waits for the RADIUS round-trip, which takes at most `RADIUS_TIMEOUT` × (`RADIUS_RETRIES` + 1), so 9 s by default. This is fine for hundreds of users. For high login rates, switch to deferred auth (`auth_control_file`).
- **RADIUS re-checks the password on every TLS renegotiation** (hourly). A user who is disabled in RADIUS is therefore dropped within an hour. Session lengths are enforced through `Session-Timeout`.
- **Only one session per user by default.** A second login kicks the first. Uncomment `duplicate-cn` in `server.conf` to allow several devices per user.
- **Restarting the container clears leases,** because every client re-authenticates anyway. Accounting-Stop is not sent for sessions that end that way.
- **Docker restarts briefly break routing.** While the Docker daemon restarts (e.g. during an update), the host routes are removed and re-added along with it, so VPN traffic pauses for a few seconds. Sessions stay up if `live-restore` is enabled.
- **The VPN is IPv4 only.** With `redirect_gateway`, add `block-ipv6` to the client profile if clients have IPv6, to prevent leaks.
- **Protect the CA key.** It is at `data/pki/easyrsa/private/ca.key`. Move it offline after setup.
- **The image is based on `debian:trixie-slim`,** whatever OS the host runs.
