# Installation

What the host needs, and how to bring the stack up and hand out the client profile. Back to the [README](../README.md).

## Host requirements

Any Linux host that runs Docker will do. It needs:

- **Docker Engine with the Compose v2 plugin** (`docker compose`).
- **A TUN device**, `/dev/net/tun`. The `tun` kernel module must be loaded.
- **Optional, for speed: the kernel's OpenVPN data channel offload module `ovpn`** (Linux 6.16 or later). With it loaded, the kernel encrypts and forwards VPN packets instead of OpenVPN in user space (DCO). Load it at boot: `echo ovpn > /etc/modules-load.d/ovpn.conf && modprobe ovpn`. Without it, OpenVPN works the same, only slower. `docker compose logs openvpn | grep DCO` shows `DCO device tun0 opened` when it's in use.
- **Permission for the container to use `NET_ADMIN`.** Rootless Docker and some locked-down platforms don't allow it.
- **The VPN port (`VPN_PORT`, UDP) reachable from your clients,** through every firewall and any cloud security group in between. `VPN_PORT` is the port published on the host and written into `client.ovpn`; inside the container OpenVPN always listens on 1194.
- **IP forwarding** (Docker enables it for IPv4; `host/vpn-routes.sh` turns it on for IPv6) and **systemd**, for the routing unit (see [Routing](routing.md)). Without systemd, run `host/vpn-routes.sh up` from your own boot scripts.
- **For IPv6:** Docker Engine 27 or later, where IPv6 networks and `ip6tables` work without extra daemon settings (the compose network has `enable_ipv6: true`). IPv6 *transport* also needs a global IPv6 address on the host. The tunnel's IPv6 works without one, as long as the upstream router routes the pools' IPv6 prefixes to the host.

For a step-by-step host install and hardening guide, see [host-ubuntu-26.04.md](host-ubuntu-26.04.md).

## First start

```sh
cp .env.example .env               # set RADIUS_SECRET, SQL_PASSWORD, SQL_OPENVPN_PASSWORD, SQL_ROOT_PASSWORD (bundled database; openssl rand -hex 32),
                                   # VPN_PUBLIC_HOST (and VPN_PUBLIC_HOST6); SQL_SAMPLE_DATA=true for testing
docker compose build
docker compose run --rm pki init-pki.sh   # once, before "up" (builds the tools image)
docker compose up -d               # the first start of mysql loads mysql/init/ (watch: docker compose logs mysql)
docker compose logs -f openvpn
docker compose exec -T openvpn make-profile.sh > client.ovpn
```

Once the stack is running, use `docker compose exec` (not `run`) for anything in the `openvpn` service. `run` starts a second container, which fails with `Address already in use` because the service has a fixed IP. `-T` matters when redirecting output: without it, Docker allocates a TTY and the file gets Windows line endings.

Then:
1. Install the host routes and configure the upstream firewall: [Routing](routing.md).
2. Create your pools and users: [Managing pools](pools.md), [Managing users and groups](users-and-groups.md).
3. To use an external database or RADIUS server instead of the bundled ones: [Database and RADIUS](database-and-radius.md).

## Client profile

Give `client.ovpn` to users. They connect with their RADIUS username and password. If `VPN_PUBLIC_HOST6` is set, the profile lists the server's IPv6 address as a second `remote`, which clients try when the first fails. [examples/client.sample.conf](../examples/client.sample.conf) explains every option in it, plus optional client-side settings: a stored credentials file and systemd-resolved DNS.
