FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        openvpn easy-rsa openssl python3 nftables iproute2 iputils-ping ca-certificates \
        python3-pymysql python3-cryptography \
 && (apt-get install -y --no-install-recommends python3-pyrad \
     || (apt-get install -y --no-install-recommends python3-pip \
         && pip3 install --no-cache-dir --break-system-packages pyrad)) \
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
