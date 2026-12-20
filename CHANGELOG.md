# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - unreleased

First release.

### Added

- OpenVPN 2.7 server in Docker, with a single dual-stack `udp6` listener and data channel offload through the kernel's `ovpn` module (Linux 6.16+). Without the module, OpenVPN falls back to user space.
- Authentication against FreeRADIUS, with users, groups, routes and accounting in MySQL. Each user is in exactly one group, and passwords are never written to the login log.
- Address pools in MySQL (`vpn_pools`). Each pool is its own subnet with its own gateway, and pools may come from unrelated address ranges. FreeRADIUS assigns the addresses (`sqlippool` / `sqlippool6` on `vpn_ippool`), and a lease is held for the whole connection.
- Dual-stack tunnel and transport. IPv6 is optional per pool, and IPv4-only full-tunnel clients get `block-ipv6`, so IPv6 can't leak.
- Split tunnel by default, full tunnel per pool, and resolvers and a DNS domain per pool (`vpn_settings`).
- Extra client routes from the RADIUS attributes `Framed-Route` and `Framed-IPv6-Route`.
- Pool admin tool `host/vpn-pool.sh` (`list`, `show`, `add`, `remove`), which validates a new pool before writing it.
- Deferred authentication: the hooks never make OpenVPN wait for RADIUS, so a slow RADIUS server doesn't stall other tunnels.
- Client isolation for IPv4 and IPv6, and routing without NAT to an upstream firewall, which sees the real client addresses. The host's return routes come from `host/vpn-routes.sh` (systemd unit).
- Hardened containers: read-only file systems, `no-new-privileges` and `cap_drop: ALL` with only the capabilities each service needs. PKI tools live in a separate image.
- FreeRADIUS image pinned to 3.2.11, so a pull doesn't change the tested version.
- MySQL and FreeRADIUS are optional compose profiles, so an external database or RADIUS server can replace them.
- Unit tests (`openvpn/tests`) and an end-to-end test (`tests/e2e.sh`).
