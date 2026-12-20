# Security notes and limitations

How the containers are locked down, and the behaviour and limits worth knowing before you run this in production. Back to the [README](../README.md).

## Container hardening

- **The server container is locked down.** It runs with a read-only root filesystem (only `/run` and `/tmp` are writable, in memory), `no-new-privileges`, and every Linux capability dropped except the few it needs (listed with reasons in `docker-compose.yml`). Its PKI mount is read-only. Compression is refused (`allow-compression no`).
- **The server image holds only what the server runs.** easy-rsa, openssl and ping live in a separate `tools` image (compose service `pki`, Dockerfile target `tools`), used by `init-pki.sh` and the e2e test clients. The image is based on `debian:trixie-slim`, whatever OS the host runs.
- **OpenVPN comes from backports.** It is Debian's 2.7 package from `trixie-backports` (trixie itself has 2.6, which can't use the kernel's `ovpn` module); everything else is from trixie. Backports are updated by their maintainers rather than the Debian security team, so rebuild regularly (`docker compose build --pull`) to pick up fixes.
- **FreeRADIUS, MySQL and the `pki` tool container are locked down the same way:** read-only root filesystem, `no-new-privileges`, all capabilities dropped except the few each one needs to start and switch to its own user (listed with reasons in `docker-compose.yml`). FreeRADIUS and MySQL then run with no capabilities at all. MySQL also has its X Protocol listener (port 33060) turned off and file import/export disabled (`--secure-file-priv=NULL`), and its health check passes the root password through the environment rather than the command line.
- **The database users are least-privilege,** and passwords are never stored in the `radpostauth` login log (see [Database and RADIUS](database-and-radius.md)).
- **Protect the CA key.** It is at `data/pki/easyrsa/private/ca.key`. Move it offline after setup.

## Sessions and leases

- **RADIUS re-checks the password on every TLS renegotiation** (hourly). A user who is disabled in RADIUS is therefore dropped within an hour. Session lengths are enforced through `Session-Timeout`.
- **Only one session per user by default.** A second login kicks the first. Uncomment `duplicate-cn` in `server.conf` to allow several devices per user.
- **Leases depend on re-authentication.** FreeRADIUS renews a session's lease at every TLS renegotiation (`reneg-sec`, hourly by default) and lets it expire after 2 hours otherwise. Don't enable `auth-gen-token`, which skips re-authentication. If a login fails after FreeRADIUS assigned addresses (the client never reaches client-connect), they stay leased until they expire.
- **A login that times out can leave an address leased.** If FreeRADIUS answers only after the hook gave up (e.g. it was stuck and then caught up on queued requests), it still assigns the addresses, and nobody uses them. They are freed when the lease expires (2 hours) or when openvpn restarts.
- **Restarting the container frees every address** (`vpn_ippool`), because every client re-authenticates anyway. Accounting-Stop is not sent for sessions that end that way.
- **A client that disappears without saying goodbye** (crash, network loss) is released after the server's ping timeout, about 2 minutes. The generated profile includes `explicit-exit-notify`, so clean disconnects are released at once.

## Limits

- **One group per user.** Users who need a different mix of routes need their own group.
- **Pools are limited to /16** (65,534 addresses), because every address is a row in `vpn_ippool`.
- **Every user gets an IPv4 address.** IPv6 is added per pool; IPv6-only pools aren't supported.
- **Clients with IPv6 disabled in their OS** can't set up the pushed IPv6 address. Give such users an IPv4-only pool, or add `pull-filter ignore "ifconfig-ipv6"` and `pull-filter ignore "route-ipv6"` to their profile.
- **Docker restarts briefly break routing.** While the Docker daemon restarts (e.g. during an update), the host routes are removed and re-added along with it, so VPN traffic pauses for a few seconds. Sessions stay up if `live-restore` is enabled.
