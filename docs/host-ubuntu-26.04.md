# Host setup and hardening: Ubuntu 26.04 LTS

This guide prepares and hardens an Ubuntu 26.04 server to run this VPN. The VPN itself works on any Linux host that runs Docker (see [README.md](../README.md#host-requirements)). Only this guide is Ubuntu-specific.

Everything below runs as a sudo-capable admin user, on a fresh minimal Ubuntu Server install.

## 1. Base system

```sh
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y ca-certificates curl ufw unattended-upgrades
sudo timedatectl set-ntp true          # TLS and RADIUS accounting need a correct clock
```

Remove packages you don't need, for example snapd if nothing uses it:

```sh
snap list                               # check first
sudo apt purge -y snapd && sudo apt autoremove -y
```

## 2. Docker Engine

Install Docker CE from Docker's own repository. Ubuntu's `docker.io` package also works, but it updates more slowly.

```sh
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
```

If Docker's repository doesn't publish packages for this release yet, `apt update` reports that the suite is missing. In that case, use `sudo apt install -y docker.io docker-compose-v2`.

Load the TUN module at boot:

```sh
echo tun | sudo tee /etc/modules-load.d/tun.conf
sudo modprobe tun
```

Load the kernel's OpenVPN data channel offload module too (DCO: the kernel encrypts and forwards VPN packets, which is much faster than OpenVPN in user space). Ubuntu 26.04's kernel ships it:

```sh
echo ovpn | sudo tee /etc/modules-load.d/ovpn.conf
sudo modprobe ovpn
```

After the stack is up, `docker compose logs openvpn | grep DCO` should show `DCO device tun0 opened`.

## 3. Deploy the project

`/opt/vpn` holds the RADIUS secret and the PKI, so only root can enter it (mode 750). Run all project commands **in a root shell**. A plain `cd /opt/vpn` as your admin user fails with "Permission denied".

```sh
sudo -i                                   # root shell for everything below
install -d -o root -g root -m 750 /opt/vpn
# copy or clone the repository into /opt/vpn, then:
cd /opt/vpn
chmod 644 freeradius/* mysql/init/*      # see note below
(umask 077; cp .env.example .env)         # then set RADIUS_SECRET, SQL_PASSWORD, SQL_ROOT_PASSWORD, SQL_OPENVPN_PASSWORD
                                          # (openssl rand -hex 32 each) and VPN_PUBLIC_HOST
docker compose build
docker compose run --rm pki init-pki.sh   # creates data/pki
chmod 700 data/pki
docker compose up -d
install -m 644 host/vpn-routes.service /etc/systemd/system/          # host routes for the VPN subnets
systemctl daemon-reload && systemctl enable --now vpn-routes
docker compose exec -T openvpn make-profile.sh > client.ovpn
```

Then run the checks in [README.md](../README.md#testing-end-to-end). `apt install tcpdump` lets `tests/e2e.sh` also confirm that traffic isn't NATed.

**Uplink to OPNsense.** If OPNsense is reached through a next hop other than the host's default gateway, e.g. on a transfer network, set the next hop in `.env` and re-apply the routes:

```sh
# in /opt/vpn/.env
UPLINK_GATEWAY=192.0.2.1          # OPNsense address on the transfer network
UPLINK_INTERFACE=enp0s8           # only if the kernel can't work it out
UPLINK_GATEWAY6=2001:db8:ff::1    # OPNsense IPv6 address there (or its fe80:: address...)
UPLINK_INTERFACE6=enp0s8          # ...which then needs the interface)
```
```sh
systemctl restart vpn-routes && sh host/vpn-routes.sh status
ip route get 1.1.1.1 from 10.8.1.1 iif br-vpn      # should show "via <UPLINK_GATEWAY> ... table 100"
ip -6 route get 2606:4700:4700::1111 from 2001:db8:8:1::1 iif br-vpn   # "via <UPLINK_GATEWAY6> ... table 100"
```

If the transfer interface is configured with netplan, give it its address only, without a default route. The host's own traffic keeps using its normal default route, and only traffic from the VPN is sent to OPNsense.

**IPv6.** `vpn-routes` turns on IPv6 forwarding (also persist it, see section 8). With forwarding on, the kernel stops processing router advertisements on interfaces with `accept_ra=1`, so a SLAAC default route would expire. Ubuntu's netplan/systemd-networkd handles RAs itself and sets `accept_ra=0`, so it isn't affected. `vpn-routes` warns if an interface depends on kernel RAs: set `net.ipv6.conf.<iface>.accept_ra=2` for it. Clients reach the server over IPv6 only if the host has a global IPv6 address. Set it as `VPN_PUBLIC_HOST6` in `.env` so profiles include it.

Notes:
- **Copy every file before the first `docker compose up`.** Compose refuses to start when a mounted config file is missing. Older versions of this project instead let Docker create an empty root-owned *directory* in its place. If `freeradius/sql` or another config path is a directory, delete it and copy the real file.
- **FreeRADIUS reads `clients.conf` and `sql` as its own user (`freerad`), and MySQL reads `mysql/init/` as `mysql`.** Files copied from Windows or with a restrictive umask can end up as `600` or `770`, and FreeRADIUS or MySQL then fails with "Permission denied". Keep them at `644`. They contain only `$ENV{}` references, no secrets.
- **The scripts in `openvpn/tools/` run inside containers:** `init-pki.sh` in the `pki` tools container (`docker compose run --rm pki init-pki.sh`), `make-profile.sh` in the running `openvpn` container (`docker compose exec`). Running them directly on the host fails, because easy-rsa isn't installed there, and neither is it in the server image.

## 4. Firewall (ufw)

```sh
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp                   # SSH; narrow it with "from <admin-cidr>" if you can
sudo ufw allow 1194/udp                 # VPN_PORT
sudo ufw enable
```

ufw filters IPv6 too (`IPV6=yes` in `/etc/default/ufw`, the default), so these rules cover both families.

**Docker and ufw:** Docker writes its own iptables and ip6tables rules for published ports, and those rules bypass ufw's INPUT chain. That's harmless here, because this stack publishes only the VPN port and FreeRADIUS publishes nothing. Two rules follow from it:
- Never add `ports:` to the `freeradius` service.
- Filter other containers on this host in the `DOCKER-USER` chain, not with ufw.

**VPN traffic and ufw:**
- **Traffic through the host** to OPNsense is accepted by Docker's forwarding rules, which run before ufw's `deny (routed)` default. The replies come back through Docker's connection tracking. No ufw rule is needed.
- **Traffic to the host itself** (e.g. a service on a loopback address like `10.255.255.1`) passes ufw's INPUT chain like any other incoming traffic. ICMP echo is allowed by ufw's defaults. Open anything else explicitly:

  ```sh
  sudo ufw allow from 10.8.1.0/24 to 10.255.255.1 port 443 proto tcp          # one rule per pool
  sudo ufw allow from 2001:db8:8:1::/64 to 2001:db8:ffff::1 port 443 proto tcp
  ```

- **SSH:** `ufw allow 22/tcp` lets VPN clients reach SSH on all host addresses. Restrict it if they shouldn't, e.g. `sudo ufw deny from 10.8.1.0/24 to any port 22` for every pool (IPv4 and IPv6), placed before the allow rule (`ufw insert 1 …`).

If the host runs at a cloud provider, apply the same rules in its security group or network firewall. That is, allow SSH from admin networks only and UDP `VPN_PORT` from anywhere.

## 5. SSH

Use key-based logins only, and keep a second session open while you test the changes. `AllowGroups sudo` admits only members of the `sudo` group, so make sure your admin user is one of them:

```sh
sudo tee /etc/ssh/sshd_config.d/99-hardening.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
AllowGroups sudo
EOF
sudo sshd -t && sudo systemctl reload ssh
```

Optional: `sudo apt install -y fail2ban`. Its default `sshd` jail is enough.

## 6. Automatic security updates

```sh
sudo dpkg-reconfigure -plow unattended-upgrades
```

By default, only Ubuntu packages get automatic updates. To include Docker CE, add its origin to `/etc/apt/apt.conf.d/52unattended-upgrades-local`:

```
Unattended-Upgrade::Allowed-Origins:: "Docker:${distro_codename}";
```

When Docker updates, the daemon restarts. With `live-restore` (section 7), containers keep running through that restart. Kernel updates still need a reboot. Schedule one, or set `Unattended-Upgrade::Automatic-Reboot "true";` with a `Automatic-Reboot-Time` in a maintenance window. Clients reconnect automatically after a reboot.

## 7. Docker daemon

`/etc/docker/daemon.json`:

```json
{
  "live-restore": true,
  "no-new-privileges": true,
  "userland-proxy": false,
  "icc": false,
  "log-driver": "local",
  "log-opts": { "max-size": "20m", "max-file": "5" }
}
```

```sh
sudo systemctl restart docker
```

| Setting | Why |
|---|---|
| `live-restore` | Containers keep running while the daemon restarts or updates |
| `no-new-privileges` | Processes can't gain privileges through setuid binaries. OpenVPN only *drops* to `nobody`, so this setting doesn't affect it |
| `userland-proxy: false` | Port publishing uses iptables instead of a proxy process |
| `icc: false` | Containers on the default bridge can't talk to each other. This stack uses its own network, so OpenVPN can still reach FreeRADIUS |
| `log-*` | Rotated container logs, so the disk doesn't fill up |

Being in the `docker` group is equivalent to root access, so only trusted admins should be members (`getent group docker`).

Two Docker modes are **not** covered here, because this stack needs `NET_ADMIN`, `/dev/net/tun` and a published UDP port:
- **Rootless Docker.**
- **`userns-remap`.** If you enable it anyway, test the whole connect flow afterwards.

## 8. Kernel parameters

`/etc/sysctl.d/99-hardening.conf`:

```ini
# Network
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1

# Routing for the VPN's IPv6 prefix (vpn-routes also sets it at runtime)
net.ipv6.conf.all.forwarding = 1

# Kernel
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.yama.ptrace_scope = 1
```

```sh
sudo sysctl --system
```

Two settings must stay as they are:

- **`net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`:** Docker needs them, and the host forwards VPN traffic between the container and OPNsense.
- **`rp_filter` at Ubuntu's default of `2` (loose):** don't set it to `1` (strict). With `UPLINK_GATEWAY`, replies to VPN clients come in on the uplink interface, while the host's own default route points elsewhere, and strict reverse-path filtering drops them. `send_redirects = 0` above is also what you want on a router: the host shouldn't tell VPN clients' peers to bypass it.

## 9. AppArmor and auditing

AppArmor is on by default, and Docker applies its `docker-default` profile to every container. To confirm:

```sh
sudo aa-status | grep -i docker
docker inspect --format '{{.AppArmorProfile}}' $(docker compose -f /opt/vpn/docker-compose.yml ps -q openvpn)
```

Optionally, audit changes to Docker and to the VPN secrets:

```sh
sudo apt install -y auditd
sudo tee /etc/audit/rules.d/docker-vpn.rules >/dev/null <<'EOF'
-w /usr/bin/dockerd -k docker
-w /etc/docker -k docker
-w /var/lib/docker -k docker
-w /opt/vpn/.env -p rwa -k vpn-secrets
-w /opt/vpn/data/pki -p rwa -k vpn-secrets
EOF
sudo augenrules --load
```

## 10. Secrets and backups

- **Back up `/opt/vpn/.env` and `/opt/vpn/data/pki/`.** If you lose them, you have to re-issue `client.ovpn` to every user. Encrypt the backups.
- **Back up the database** (users, groups, pools and accounting) with a consistent dump rather than copying `data/mysql/` while it runs:

  ```sh
  docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysqldump -uroot --single-transaction --triggers radius' | gzip > radius-$(date +%F).sql.gz
  ```

  `radacct` grows with every session. Archive or prune old rows (`acctstoptime` older than your retention period) as your policy requires.
- **Rotate `SQL_PASSWORD`** with `ALTER USER 'radius'@'%' IDENTIFIED BY '…'` as root, then update `.env` and run `docker compose up -d`. The `MYSQL_*` variables are only read on the database's first start.
- **Rotate `SQL_OPENVPN_PASSWORD`** by updating `.env`, then `docker compose up -d mysql`, `docker compose exec -T mysql sh < mysql/init/03-grants.sh` (it sets the new password) and `docker compose up -d`.
- **Move the CA private key offline** after `init-pki.sh`, from `data/pki/easyrsa/private/ca.key`. The running server doesn't need it, only issuing or re-issuing certificates does.
- **Rotate `RADIUS_SECRET`** by editing `.env` and running `docker compose up -d`. Both containers read it from `.env`.

## 11. Checklist

- [ ] `sudo ufw status verbose` shows only SSH, the VPN port, and any rules you added for VPN access to host services.
- [ ] `systemctl is-active vpn-routes` is `active`, and `sh /opt/vpn/host/vpn-routes.sh status` shows the return route (plus the uplink rule if `UPLINK_GATEWAY` is set).
- [ ] OPNsense has a static route for every pool (`cidr` and `cidr6`) via this host, and rules per pool subnet (IPv4 and IPv6).
- [ ] `sudo ss -tulpn` shows no unexpected listeners. sshd should be the only one: with `userland-proxy: false`, the VPN port is forwarded by iptables, so no listening process shows up for it.
- [ ] `docker compose ps` shows no published ports for `freeradius`.
- [ ] Password SSH login is refused: `ssh -o PubkeyAuthentication=no <host>`.
- [ ] `/etc/docker/daemon.json` is applied: `docker info | grep -iE 'live restore|logging driver'`.
- [ ] Unattended upgrades are active: `systemctl status unattended-upgrades`.
- [ ] `.env` is mode 600 and `data/pki` is mode 700, and backups exist.
- [ ] `RADIUS_DEBUG=false` in production, because debug mode logs passwords.
