# Two images from one file:
#   server  the VPN server (compose service "openvpn"): only what it runs.
#   tools   server + easy-rsa, openssl and ping: for init-pki.sh (compose
#           service "pki") and the test clients of tests/e2e.sh. Keeping
#           these out of the server image leaves less to attack in it.
FROM debian:trixie-slim AS server

ENV DEBIAN_FRONTEND=noninteractive \
    # The root filesystem is read-only at runtime (compose read_only).
    PYTHONDONTWRITEBYTECODE=1
# OpenVPN 2.7 from trixie-backports: it drives the kernel's own data channel
# offload module "ovpn" (Linux 6.16+), so the host kernel encrypts and
# forwards VPN packets instead of OpenVPN in user space. Trixie's 2.6 only
# knows the out-of-tree ovpn-dco-v2 module. Without the module on the host,
# 2.7 falls back to user space by itself. Everything else comes from trixie.
RUN echo "deb http://deb.debian.org/debian trixie-backports main" > /etc/apt/sources.list.d/backports.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends -t trixie-backports openvpn \
 && apt-get install -y --no-install-recommends \
        python3 nftables iproute2 ca-certificates \
        python3-pyrad python3-pymysql python3-cryptography \
 && rm -rf /var/lib/apt/lists/*

COPY server.conf    /etc/openvpn/server.conf
COPY radius/        /etc/openvpn/radius/
COPY scripts/       /etc/openvpn/scripts/
COPY tests/         /opt/vpn-tests/
COPY tools/         /usr/local/bin/
COPY entrypoint.sh  /entrypoint.sh

# Strip CRLF in case the repo was checked out on Windows, then make executable.
RUN sed -i 's/\r$//' /entrypoint.sh /usr/local/bin/*.sh /etc/openvpn/scripts/*.py /etc/openvpn/scripts/*.sh /etc/openvpn/server.conf \
 && chmod 755 /entrypoint.sh /usr/local/bin/*.sh /etc/openvpn/scripts/*.py /etc/openvpn/scripts/*.sh \
 && ln -s /etc/openvpn/scripts/radtest.py /usr/local/bin/radtest.py \
 && ln -s /etc/openvpn/scripts/vpn-pool.py /usr/local/bin/vpn-pool.py

EXPOSE 1194/udp
ENTRYPOINT ["/entrypoint.sh"]


FROM server AS tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends easy-rsa openssl iputils-ping \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
CMD ["sh"]


# Default target (plain "docker build"): the server.
FROM server
