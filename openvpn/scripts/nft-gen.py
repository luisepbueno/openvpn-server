#!/usr/bin/python3
"""Generate the container's nftables ruleset from the pool snapshot.

    nft-gen.py [--deny CIDR ...] | nft -f -

Division of labour: traffic *policy* (who may reach what) belongs to the
upstream firewall (OPNsense). VPN traffic is routed without NAT so that
firewall sees each client's real address (from its pool's subnet, IPv4 and,
if the pool has one, IPv6) and can filter per group. This container
only enforces what the upstream firewall cannot see or must not be trusted
with, for IPv4 and IPv6 alike:

- client isolation: VPN clients never reach each other, neither directly
  (tun0 -> tun0) nor hairpinned back through the upstream network
- --deny destinations (the Docker network with the RADIUS server) are never
  reachable from the VPN, and can't open connections to VPN clients either
- everything else from the VPN is forwarded, unchanged, to the next hop

Filtering on the source address is safe because OpenVPN drops packets whose
source does not match the addresses it assigned to that client.
Run by entrypoint.sh at every container start.
"""
import argparse
import ipaddress
import os
import sys

# Make vpnlib importable no matter what the current directory is.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpnlib  # noqa: E402

TUN = "tun0"  # must match "dev" in server.conf


def _set(items):
    """Format a list of addresses/networks as an nftables anonymous set: { a, b }."""
    return "{ " + ", ".join(items) + " }"


def build_ruleset(cfg, deny=()):
    """Return the complete nftables ruleset (as text) for a loaded pools config.

    cfg is the result of vpnlib.load_pools(); deny is a list of IPv4 and/or
    IPv6 CIDRs that VPN clients may never reach. "VPN addresses" below is the
    set of all pool subnets of a family (pools are independent subnets, there
    is no common supernet). Rules are written per address family ("ip"
    matches IPv4, "ip6" IPv6); the IPv6 ones only appear when some pool has
    a cidr6. Rule order in the forward chain matters (first match wins):

      1. return traffic of already-allowed connections
      2. client -> client, directly through tun0                    drop
      3. client -> client, hairpinned via the upstream network       drop
         (arrives from outside with a VPN source address)
      4. client -> --deny destinations                               drop
      5. --deny sources -> client (e.g. other containers)            drop
      6. client -> anywhere else              accept (upstream decides)
      7. outside -> client                    accept (upstream decides)
      8. everything else                      chain policy: drop

    There is deliberately no NAT: the upstream firewall must see the
    clients' real addresses and route the VPN prefixes back to this host.
    ICMPv6 neighbour discovery is link-local and never forwarded, so the
    forward chain needs no ICMPv6 exceptions; errors such as "packet too big"
    for allowed connections are covered by "related".
    The script starts with "table ... / delete table ..." so loading it twice
    replaces the old ruleset instead of failing or duplicating rules.
    """
    # (nft address keyword, "{ pool, pool }" set, denied networks) per family in use.
    families = []
    for fam, version in (("ip", 4), ("ip6", 6)):
        nets = vpnlib.pool_networks(cfg, version)
        if not nets:
            continue
        denied = [d for d in deny if ipaddress.ip_network(d).version == version]
        # A pool inside a protected network (e.g. the Docker network) could
        # never work and would undermine the deny rules: refuse to start.
        for d in denied:
            for net in nets:
                if net.overlaps(ipaddress.ip_network(d)):
                    raise vpnlib.ConfigError(f"pool {net} overlaps the protected network {d}")
        families.append((fam, _set([str(n) for n in nets]), denied))

    fwd = [
        "ct state established,related accept",
        "ct state invalid drop",
        f'iifname "{TUN}" oifname "{TUN}" drop  # client isolation',
    ]
    for fam, vpn, _ in families:
        fwd.append(f'iifname != "{TUN}" oifname "{TUN}" {fam} saddr {vpn} drop  # client isolation (hairpin)')
    for fam, _, denied in families:
        if denied:  # an empty set "{ }" is a syntax error in nft
            fwd.append(f'iifname "{TUN}" {fam} daddr {_set(denied)} drop  # protected networks')
            fwd.append(f'oifname "{TUN}" {fam} saddr {_set(denied)} drop  # protected networks')
    for fam, vpn, _ in families:
        fwd.append(f'iifname "{TUN}" {fam} saddr {vpn} accept  # to the upstream firewall')
    fwd.append(f'iifname != "{TUN}" oifname "{TUN}" accept  # from the upstream firewall')

    out = ["table inet vpn", "delete table inet vpn", "table inet vpn {",
           "  chain forward {",
           "    type filter hook forward priority filter; policy drop;"]
    out += [f"    {r}" for r in fwd]
    out += ["  }", "}"]
    return "\n".join(out) + "\n"


def main():
    """Parse --deny arguments, load the pool snapshot and print the ruleset to stdout."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--deny", action="append", default=[], help="CIDR VPN clients may never reach (IPv4 or IPv6)")
    args = ap.parse_args()
    # Normalise (e.g. "172.30.0.20" -> "172.30.0.20/32") and reject garbage early.
    deny = [str(ipaddress.ip_network(d, strict=False)) for d in args.deny]
    try:
        sys.stdout.write(build_ruleset(vpnlib.load_pools(), deny))
    except vpnlib.ConfigError as e:
        sys.exit(f"nft-gen: config error: {e}")


if __name__ == "__main__":
    main()
