# Routing (no NAT)

VPN clients keep their pool addresses all the way to the upstream firewall, which sees each client's real address and decides what it may reach. Three things make that work. Back to the [README](../README.md).

## 1. On the Docker host

One return route per pool, e.g. `10.8.1.0/24 via 172.30.0.10 dev br-vpn` and `2001:db8:8:1::/64 via fd00:172:30::10 dev br-vpn`. Optionally, policy routes send traffic *from* the pools to a specific next hop (`UPLINK_GATEWAY` / `UPLINK_GATEWAY6` in `.env`), such as an OPNsense on a transfer network that isn't the host's default gateway. Destinations on the host itself are still delivered locally.

[host/vpn-routes.sh](../host/vpn-routes.sh) sets all of this up, and also turns on IPv6 forwarding. It reads the pools from the snapshot `data/vpn/pools.json` that OpenVPN writes at startup. Install it once as a systemd unit, which also re-applies the routes when Docker restarts:

```sh
install -m 644 host/vpn-routes.service /etc/systemd/system/   # adjust paths inside if not in /opt/vpn
systemctl daemon-reload && systemctl enable --now vpn-routes
sh host/vpn-routes.sh status
```

`docker compose down` deletes the `br-vpn` bridge and the routes with it. After the next `up`, run `systemctl restart vpn-routes`. Do the same after adding or removing a pool (after restarting openvpn): the script removes routes of pools that no longer exist.

## 2. On the upstream firewall / router

- a static route for every pool (`cidr` and `cidr6`) via the Docker host's IPv4 and IPv6 addresses on that network;
- rules per pool subnet (or per user address) for what VPN clients may reach;
- outbound NAT for the pools if clients need internet access. On OPNsense, the automatic outbound NAT only covers its own networks, so add a manual or hybrid rule. IPv6 needs no NAT, provided the IPv6 pools are real prefixes from your allocation (the sample's `2001:db8::/32` is the documentation prefix and is not routable on the internet).

## 3. On the Docker host's own firewall

VPN traffic *to the host itself* passes the host's INPUT chain, so services on the host need rules for the VPN prefixes. With ufw, ping is allowed by default, but `ufw allow from 10.8.1.0/24 to 10.255.255.1 port 443 proto tcp` (per pool, and the same for IPv6) would be needed for HTTPS. Traffic *through* the host is accepted by Docker's own forwarding rules.
