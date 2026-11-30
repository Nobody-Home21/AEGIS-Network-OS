# AEGIS M34 — Native IPv6 SD-WAN and Stable-Egress Session Continuity

**Status: development implementation / native build and live forwarding NOT qualified.**

This document describes the code in this source tree, not a benchmark or a
certification. There is no honest protocol-level guarantee that *every* Internet
TCP, UDP or QUIC connection will survive arbitrary ISP or gateway failure. An
unmodified TCP session is bound to IP addresses and ports; a route onto a new
ISP with a different public source address breaks that identity. M34 therefore
adds **stable-egress anchor mode** with a separate WireGuard-protected gateway
that holds the public source IPv4 and IPv6 identities steady as the outer
WireGuard UDP transport moves between ISP circuits. Survival still depends on
at least one underlay recovering before application timeouts, the anchor's
continued availability, and correct conntrack/MTU/route behavior.

## Implemented design

- `src/sdwan.rs`: add backward-compatible `ipv6_enabled`, optional strict
  `Ipv6Path` per uplink, and an optional `EgressAnchor` on one existing native
  WireGuard overlay. WAN IPv6 sources, link-local/on-link next hops, distinct
  probes, nonoverlapping LAN/WAN subnets and reserved mark-field ownership are
  validated before applying policy. Static address profiles are mandatory.
- `src/policy.rs`: the **existing** authorized nftables compiler owns `ip6`
  SNAT/NAT66 as well as IPv4 NAT. New IPv4/IPv6 internet connections are
  conntrack-classified; a per-family verdict map is initialized as quarantine
  and is opened by runtime health only. The default-deny forward firewall,
  UTM/IPS, Geo, and other marks are not bypassed by an independent rule writer.
- `src/sdwan_dualstack.rs`: native source-/interface-/fwmark-bound IPv6 TCP
  probes, independent health hysteresis, and non-overlapping per-WAN IPv6 FIBs
  (`2100..2198`). A separate `-6` recovery probe table (`2300..2307`),
  unreachable quarantine table (`2199`) and recorded priority ownership are
  used. Routes are changed only on transitions; the selection map refreshes
  after every sampling round for safe firewall reload recovery.
- Optional stable-egress mode: one mark (`0x90`) and dual-stack client table
  (`2200`) route selected client traffic **only through a WireGuard tunnel**.
  The independent probe table (`2201`) allows tunnel health checking while
  client FIB is quarantined. Native WireGuard outer UDP socket marks follow
  the qualified physical IPv4 WAN. The remote anchor SNATs to fixed public
  IPv4 and IPv6 addresses so peer-visible connection identity does not change.
  The anchor's readiness additionally requires independent public IPv4 and
  IPv6 upstream probes; a live tunnel alone is not sufficient.
- `web/sdwan-ui.js`: guarded administration of per-WAN IPv6 addresses,
  next hops, probes and stable-egress fields. All changes use the established
  authenticated `saveNetwork` / `confirm_network` / rollback flow.
- `scripts/m34-anchor-gateway.py`, `scripts/m34-anchor-health.py`: *offline*
  dedicated Linux anchor configuration generator and fail-closed dual-stack
  health server. The generator never installs, executes `nft`, edits sysctls,
  or changes the machine on which it runs.

### Security and routing ownership

| Function | Mark/mask | Table | Priority |
|---|---|---:|---:|
| IPv4/IPv6 WAN N (N=1..8) | `0x10..0x80 / 0xf0` | 2100–2198 | 19000+index |
| IPv4/IPv6 WAN N probe | `(0x100 \| WAN)/0x1f0` | 2300+index | 18900+index |
| IPv4/IPv6 quarantine | `0xf0 / 0xf0` | 2199 | 18999 |
| Anchor client IPv4/IPv6 | `0x90 / 0xf0` | 2200 | 18998 |
| Anchor probe IPv4/IPv6 | `0x190 / 0x1f0` | 2201 | 18898 |

QoS mark field `0x0fff0000` remains separately owned. The M33 IPv4 physical
route actuator and the M34 IPv6/anchor actuator share the existing exclusive
lifecycle lock. Only original-route-owner objects may be removed. Health change
errors attempt explicit quarantine and report a failure to the controller.

## Supported scope and explicit limitations

- **Supported in source:** dual-stack, manually addressed WANs, IPv4+IPv6
  steering with independent per-family health, NAT66, anti-leak rules,
  connection affinity and optional stable-egress WireGuard anchor.
- **NOT implemented:** dynamic DHCPv6 Prefix Delegation, arbitrary IPv6-only
  underlays, NAT64/DNS64, stateful anycast anchor redundancy, transparent
  migration of direct-ISP TCP sessions, and arbitrary non-TCP flow guarantees.
- The anchor's UDP WireGuard endpoint currently requires a numeric **IPv4**
  destination. If all IPv4 underlays fail, an IPv6-only remaining ISP cannot
  carry that tunnel in this milestone. IPv6 *direct* steering can remain
  healthy independently, but that is not the stable-egress continuity path.
- A stable egress address does **not** preserve sessions if the anchor dies,
  both WANs fail long enough, conntrack state expires, the upstream network
  loses the public IP, MTU/PMTUD breaks or a remote server closes the socket.
- WireGuard roaming relies on authenticated packets from the new underlay;
  it does not promise zero packet loss or zero retransmission.
- A single anchor is a single point of failure. Production continuity should
  use independently redundant anchors with coordinated stable addressing and
  conntrack/state handover, followed by actual loss-of-anchor tests. Neither
  such HA handover nor reliable takeover is claimed in M34.

## Example configuration (documentation addresses only)

These values are **examples**, not operable production WAN addresses. Replace
all placeholders with real assigned addresses and independent public probe IPs.
Source addresses on physical WANs must be configured in the native network
manager and management interfaces must be elsewhere.

```json
{
  "enabled": true,
  "lan": ["lan0"],
  "ipv6_enabled": true,
  "wireguard_overlays": ["wg-anchor"],
  "egress_anchor": {
    "tunnel": "wg-anchor", "source4": "10.250.0.2/30",
    "source6": "fd30:250::2/64", "peer4": "10.250.0.1",
    "peer6": "fd30:250::1", "probe_port": 15443
  },
  "uplinks": [
    {
      "name": "wan0", "device": "wan0", "gateway4": "192.0.2.1",
      "source4": "192.0.2.2/24", "table": 2100, "weight": 3,
      "probes4": [{"host": "1.1.1.1", "port": 443}, {"host": "9.9.9.9", "port": 443}],
      "ipv6": {"source6": "2001:db8:1::2/64", "gateway6": "fe80::1",
        "probes6": [{"host": "2606:4700:4700::1111", "port": 443},
                    {"host": "2620:fe::fe", "port": 443}]}
    },
    {
      "name": "wan1", "device": "wan1", "gateway4": "198.51.100.1",
      "source4": "198.51.100.2/24", "table": 2101, "weight": 1,
      "probes4": [{"host": "1.1.1.1", "port": 443}, {"host": "9.9.9.9", "port": 443}],
      "ipv6": {"source6": "2001:db8:2::2/64", "gateway6": "fe80::1",
        "probes6": [{"host": "2606:4700:4700::1111", "port": 443},
                    {"host": "2620:fe::fe", "port": 443}]}
    }
  ]
}
```

The AEGIS native WireGuard tunnel must already exist, be enabled, contain a
single authenticated peer with `AllowedIPs = 0.0.0.0/0, ::/0`,
`install_routes = false`, and `PersistentKeepalive` between 1–25 seconds.
Tunnel source4/source6 must match those in SD-WAN anchor configuration. Use a
conservative WireGuard MTU (e.g. **1280–1380** in many dual-stack paths) after
actual end-to-end PMTU testing; never assume a fixed WAN MTU. Restrict the
remote anchor to the AEGIS peer key and tunnel source IPs only.

For a *dedicated* remote Linux anchor, create a JSON file with exactly these
fields and replace the public addresses with IPs actually assigned to that
anchor host:

```json
{
  "public_interface": "ens3", "tunnel_interface": "wg-anchor",
  "public_ipv4": "<stable assigned public IPv4>",
  "public_ipv6": "<stable assigned public IPv6>",
  "tunnel_ipv4": "10.250.0.1", "tunnel_ipv6": "fd30:250::1",
  "peer_ipv4": "10.250.0.2", "peer_ipv6": "fd30:250::2",
  "health_port": 15443
}
```

Offline generation:

```sh
python3 scripts/m34-anchor-gateway.py anchor-config.json --output ./anchor-out
# On the separate, controlled anchor after reviewing generated files:
nft -c -f ./anchor-out/rules.nft
```

Do not deploy generated rules on shared routing hosts. Keep independent
out-of-band access for recovery. The host requires static default IPv4 and IPv6
routes, public IP assignment, and explicit IP forwarding. The generated rules
must be verified against its existing firewall and kernel's nftables version.

## Failure and regression expectations

1. Cold boot: both family maps are quarantine; both client routes are
   unreachable, but own physical/probe routing is available for qualification.
2. Healthy IPv4-only WAN-A while WAN-B has only IPv6: new IPv4 and IPv6
   direct-mode flows can be selected separately; neither family borrows the
   other family's health status.
3. Drop WAN-A: old *direct* WAN-A flows stay attached and fail closed, never
   silently re-SNAT onto WAN-B. New flows may use WAN-B when qualified.
4. Anchor mode: all new eligible Internet traffic goes via `wg-anchor`, never
   an ISP's bare public NAT. Force WAN-A down and maintain a long-lived client
   TCP session to a separate outside host. Verify via outside packet captures
   that the public source address and port remain invariant; verify bytes still
   advance if failover finishes before the connection times out.
5. Drop *both* underlay WANs: no direct client leakage. Drop anchor upstream
   IPv6 only: dual-stack anchor health goes down; client routes quarantine.
6. Reload firewall while health is stable: maps repopulate on next sampling
   tick; new connection classification never assumes unverified routes.
7. Force failed `nft`, failed `ip route`, colliding routing priority, malformed
   journal, missing WireGuard device and wrong management interface: activation
   must fail closed and report the exact blocker.
8. Repeat IPv6 ICMP PTB/PMTUD and fragmented outer UDP, DNS resolution,
   long-lived TLS, TCP, QUIC, SSH, media streams, IPS/NFQUEUE/QoS inspection,
   NAT hairpin and HA/VRRP failover in a two-router lab.

## Verification hierarchy

- **Source checks:** `scripts/m34-sanity.sh` exercises M29–M34 Python/JS
  tests, script syntax and hardening invariants. Passing cannot verify Rust or
  dataplane behavior.
- **Native build gate:** use Rust **1.88+** with pinned `Cargo.lock` and the
  actual Buildroot image toolchain; execute both M33 and M34 Rust integration
  tests. Run `nft -c` on the *actual compiled* policy and anchor configuration.
- **Network qualification gate:** two isolated real/virtual WANs, dual-stack
  independent upstreams, one external WireGuard anchor with public source
  identities, packet capture at client + both WANs + anchor + remote server,
  long-lived socket continuity under forced physical failure. Record measured
  failover/restore times; do not turn expectations into fabricated metrics.
- **Release gate:** fail-closed no-bypass proof, management rollback,
  post-upgrade boot, 24-hour traffic stability/health-flap, mixed MTU,
  hardware/offloading/IPS throughput, and two-host HA test.

**No native toolchain, nftables kernel namespace, remote ISP, external anchor or
live workload was available at source authoring time.** Accordingly M34 must
not be labelled production-qualified or guaranteed session-resilient based
on the source checks alone.
