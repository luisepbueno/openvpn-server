# Two images from one file:
#   server  the VPN server (compose service "openvpn"): only what it runs.
#   tools   server + easy-rsa, openssl and ping: for init-pki.sh (compose
#           service "pki") and the test clients of tests/e2e.sh. Keeping
#           these out of the server image leaves less to attack in it.
FROM debian:trixie-slim AS server

ENV DEBIAN_FRONTEND=noninteractive \
    # The root filesystem is read-only at runtime (compose read_only).
    PYTHONDONTWRITEBYTECODE=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        openvpn python3 nftables iproute2 ca-certificates \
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
