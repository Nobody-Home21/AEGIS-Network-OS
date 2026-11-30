#!/usr/bin/env python3
"""M34 stable-egress gateway configuration generator (dedicated Linux host).

Dry-run/offline generator ONLY: never changes the executing machine. Install the
output on an independently hosted gateway with a fixed public IPv4/IPv6 identity
and an existing, authenticated WireGuard tunnel. All external address changes
are intentionally isolated from AEGIS's LAN conntrack/NAT identity.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import stat

ID = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")

def validate(config):
    required = {"public_interface", "tunnel_interface", "public_ipv4", "public_ipv6",
                "tunnel_ipv4", "tunnel_ipv6", "peer_ipv4", "peer_ipv6", "health_port"}
    if set(config) != required:
        raise ValueError(f"Expected only {sorted(required)}")
    pubif, tunif = config['public_interface'], config['tunnel_interface']
    if not ID.fullmatch(pubif) or not ID.fullmatch(tunif) or pubif == tunif:
        raise ValueError('Dedicated WAN/WireGuard interface identifiers are invalid')
    p4 = ipaddress.IPv4Address(config['public_ipv4'])
    p6 = ipaddress.IPv6Address(config['public_ipv6'])
    t4 = ipaddress.IPv4Address(config['tunnel_ipv4'])
    t6 = ipaddress.IPv6Address(config['tunnel_ipv6'])
    # The tunnel's local IP belongs to this gateway. Inbound packets carry
    # the AEGIS peer's IP, NOT the gateway's own source address.
    a4 = ipaddress.IPv4Address(config['peer_ipv4'])
    a6 = ipaddress.IPv6Address(config['peer_ipv6'])
    if any(ip.is_multicast or ip.is_unspecified or ip.is_loopback for ip in (p4,p6,t4,t6,a4,a6)):
        raise ValueError('All addresses must be unicast and nonloopback')
    private4 = tuple(ipaddress.IPv4Network(net) for net in
                     ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
    if (not all(any(ip in net for net in private4) for ip in (t4,a4))
            or not all(ip in ipaddress.IPv6Network('fc00::/7') for ip in (t6,a6))):
        raise ValueError('Local and peer tunnel addresses must be RFC1918 IPv4 / ULA IPv6')
    if t4 == a4 or t6 == a6:
        raise ValueError('AEGIS peer addresses must be distinct from the anchor tunnel addresses')
    if not (p4.is_global and p6.is_global):
        raise ValueError('The anchor requires independent globally routable public addresses')
    port = config['health_port']
    if type(port) is not int or port < 1 or port > 65535:
        raise ValueError('TCP health port must be 1-65535')
    return pubif, tunif, str(p4), str(p6), str(t4), str(t6), str(a4), str(a6), port

def render(config):
    pubif, tunif, p4, p6, t4, t6, a4, a6, port = validate(config)
    # The forward chain is intentionally policy-drop; this is a DEDICATED
    # egress host, not a shared Linux router. Existing unrelated forwarding
    # is disabled unless independently configured in this dedicated table.
    nft = f'''# AEGIS M34: nftables native gateway policy; apply as one validated transaction.
add table inet aegis_anchor_guard
delete table inet aegis_anchor_guard
table inet aegis_anchor_guard {{
  chain forward {{
    type filter hook forward priority -50; policy drop;
    # Only the one authenticated AEGIS peer's declared tunnel sources can egress.
    # Never forward forged private source addresses or unauthenticated peers.
    iifname "{tunif}" oifname "{pubif}" ip saddr {a4} counter accept
    iifname "{tunif}" oifname "{pubif}" ip6 saddr {a6} counter accept
    iifname "{pubif}" oifname "{tunif}" ct state {{ established, related }} counter accept
  }}
  chain input {{
    type filter hook input priority -50; policy accept;
    iifname "{tunif}" ip saddr {a4} tcp dport {port} counter accept comment "anchor:health-private"
    iifname "{tunif}" ip6 saddr {a6} tcp dport {port} counter accept comment "anchor:health-private"
    tcp dport {port} counter drop comment "anchor:health-private"
  }}
}}
add table ip aegis_anchor_nat4
delete table ip aegis_anchor_nat4
table ip aegis_anchor_nat4 {{
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    iifname "{tunif}" oifname "{pubif}" ip saddr {a4} counter snat to {p4}
  }}
}}
add table ip6 aegis_anchor_nat6
delete table ip6 aegis_anchor_nat6
table ip6 aegis_anchor_nat6 {{
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    iifname "{tunif}" oifname "{pubif}" ip6 saddr {a6} counter snat to {p6}
  }}
}}
'''
    systemd = '''[Unit]
Description=AEGIS M34 dual-stack tunnel-only egress-anchor health endpoint
After=network-online.target wg-quick@{tunif}.service
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/bin/python3 /usr/local/libexec/aegis-anchor-health.py --ipv4 {t4} --ipv6 {t6} --public-ipv4 {p4} --public-ipv6 {p6} --port {port}
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
'''.format(tunif=tunif,t4=t4,t6=t6,p4=p4,p6=p6,port=port)
    sysctl = '''# Dedicated egress gateway only. This host MUST have upstream routing.
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
'''
    instructions=f'''AEGIS M34 EXTERNAL ANCHOR — VALIDATED CONFIGURATION (NOT DEPLOYED)

1. Provision an independent Linux gateway with fixed public IPs {p4}, {p6} on {pubif}.
2. Configure WireGuard as {tunif}; assign gateway tunnel IPs {t4}, {t6}.
   The authenticated AEGIS peer must use distinct IPs {a4}, {a6}.
3. Add the AEGIS device as an authenticated peer whose AllowedIPs are the AEGIS
   tunnel source {a4}/32 and {a6}/128. Set PersistentKeepalive 10-15 on AEGIS.
4. Ensure the gateway has upstream defaults for IPv4 and IPv6 and these stable
   public addresses remain assigned during AEGIS ISP failover.
5. Review nftables rules and any pre-existing host firewall. Their separate
   policy-drop FORWARD chain makes this suitable ONLY for a dedicated host.
   Use out-of-band rescue. Verify no overlapping anchor-owned table names,
   run nft -c -f rules.nft and then apply nft -f rules.nft atomically.
   Do not apply this to the AEGIS appliance itself.
6. Install anchor-health.py to /usr/local/libexec/aegis-anchor-health.py
   (root:root, mode 0644; directories searchable by DynamicUser), and install
   aegis-anchor-health.service to /etc/systemd/system with mode 0644.
   The DynamicUser service MUST be able to read the Python script. Enable
   with systemctl daemon-reload and systemctl enable --now.
7. Restrict health-port {port} to WireGuard tunnel traffic. The generated table
   drops non-tunnel health traffic; other host firewall tables may still apply.
8. Verify that the stable *public* IPv4 and IPv6 egress addresses remain
   unchanged when the on-premises AEGIS tunnel roams between ISP uplinks.
9. Test with existing TCP sessions through the anchor. Source stability improves
   survival but cannot prevent expiration when BOTH ISPs or the anchor fail.

Firewall note: this installs a dedicated policy-drop FORWARD chain and is NOT
appropriate for a general-purpose shared gateway.
'''
    return {'rules.nft':nft,'aegis-anchor-health.service':systemd,
            'sysctl-aegis-anchor.conf':sysctl,'INSTALL.txt':instructions}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('config',type=Path,help='JSON describing a separately hosted egress anchor')
    ap.add_argument('--output',required=True,type=Path)
    args=ap.parse_args()
    if args.output.exists() or args.output.is_symlink():
        ap.error('Refusing to overwrite a nonempty output directory or existing path')
    config=json.loads(args.config.read_text(encoding='utf-8'))
    files=render(config)
    args.output.mkdir(parents=True,exist_ok=False,mode=0o700)
    for name,data in files.items():
        dest=args.output/name
        dest.write_text(data,encoding='utf-8')
        dest.chmod(stat.S_IRUSR|stat.S_IWUSR)
    script=Path(__file__).with_name('m34-anchor-health.py')
    (args.output/'aegis-anchor-health.py').write_bytes(script.read_bytes())
    # The generated systemd unit uses DynamicUser=yes: 0600 would make
    # the source unreadable after ordinary root-owned installation. No secrets
    # are included in this script, so an explicit 0644 is safe and required.
    (args.output/'aegis-anchor-health.py').chmod(0o644)
    print(f"Produced {len(files)+1} offline, explicitly reviewable anchor artifacts in {args.output}")

if __name__=='__main__':main()
