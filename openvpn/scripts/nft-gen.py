#!/usr/bin/python3
"""Generate the container's nftables ruleset from pools.json.

    nft-gen.py [--deny CIDR ...] | nft -f -

Division of labour: traffic *policy* (who may reach what) belongs to the
upstream firewall (OPNsense). VPN traffic is routed without NAT so that
firewall sees each client's real 10.8.x.x address and can filter per group.
This container only enforces what the upstream firewall cannot see or must
not be trusted with:

- client isolation: VPN clients never reach each other, neither directly
  (tun0 -> tun0) nor hairpinned back through the upstream network
- --deny destinations (the Docker network with the RADIUS server) are never
  reachable from the VPN, and can't open connections to VPN clients either
- everything else from the VPN is forwarded, unchanged, to the next hop

Filtering on the source address is safe because OpenVPN drops packets whose
source does not match the address it assigned to that client.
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

    cfg is the result of vpnlib.load_pools(); deny is a list of CIDRs that
    VPN clients may never reach. Rule order in the forward chain matters
    (first match wins):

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
    clients' real addresses and route 10.8.0.0/16 back to this host.
    The script starts with "table ... / delete table ..." so loading it twice
    replaces the old ruleset instead of failing or duplicating rules.
    """
    supernet = cfg["supernet"]
    fwd = [
        "ct state established,related accept",
        "ct state invalid drop",
        f'iifname "{TUN}" oifname "{TUN}" drop  # client isolation',
        f'iifname != "{TUN}" oifname "{TUN}" ip saddr {supernet} drop  # client isolation (hairpin)',
    ]
    if deny:
        fwd.append(f'iifname "{TUN}" ip daddr {_set(deny)} drop  # protected networks')
        fwd.append(f'oifname "{TUN}" ip saddr {_set(deny)} drop  # protected networks')
    fwd += [
        f'iifname "{TUN}" ip saddr {supernet} accept  # to the upstream firewall',
        f'iifname != "{TUN}" oifname "{TUN}" accept  # from the upstream firewall',
    ]

    out = ["table inet vpn", "delete table inet vpn", "table inet vpn {",
           "  chain forward {",
           "    type filter hook forward priority filter; policy drop;"]
    out += [f"    {r}" for r in fwd]
    out += ["  }", "}"]
    return "\n".join(out) + "\n"


def main():
    """Parse --deny arguments, load pools.json and print the ruleset to stdout."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--deny", action="append", default=[], help="CIDR VPN clients may never reach")
    args = ap.parse_args()
    # Normalise (e.g. "172.30.0.20" -> "172.30.0.20/32") and reject garbage early.
    deny = [str(ipaddress.IPv4Network(d, strict=False)) for d in args.deny]
    sys.stdout.write(build_ruleset(vpnlib.load_pools(), deny))


if __name__ == "__main__":
    main()
