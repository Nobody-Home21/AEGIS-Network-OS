# AEGIS M33 — Native SD-WAN integration, HA/WireGuard, and release qualification

## Status / evidence boundary

**Development source delivered; production readiness NOT claimed.** This revision integrates the M31 intent with the native M32 Rust policy/network/AI architecture, but the authoring environment does not contain Rust/Cargo, nftables, WireGuard, keepalived, conntrackd, iperf3, a multi-WAN testbed, or the target AEGIS appliance. We therefore cannot attest that the Rust source builds, that nftables accepts the generated rules on the pinned appliance kernel, that session failover is uninterrupted, that HA converges without splits, or that throughput targets are achieved. This report records precisely what exists in source and what still needs real qualification.

## What was added

1. `src/sdwan.rs`: typed native SD-WAN policy and topology validation. Two to eight independent static IPv4 uplinks; weighted link selection using an `integer : verdict` nftables map; fixed-mark nft jump chains that independently update skb and conntrack marks, preserving all unrelated bits including QoS. Every selection slot initializes to `sdwan_quarantine`; the map is updated only from qualified health readings. Requires 1–16 addressed LANs, distinct WAN sources, dedicated non-management links, valid directly connected gateways, and 2–4 distinct numeric TCP health probes per WAN. Rejects legacy whole-mark writers, granular mark conflicts and active NOTRACK rules.
2. `src/policy.rs`: includes SD-WAN selection, forward anti-leak drop predicates, IPv6 fail-closed rules (this milestone is IPv4 only), and per-WAN source-specific SNAT in the **existing authoritative nftables compiler**, without a separate firewall table writer or ACCEPT bypass. Matching original conntrack marks are required for a session to egress from its WAN.
3. `src/sdwan_routes.rs`: root-only route and policy-rule reconciliation with exact reserved numeric identities, owner journal, probe tables, a quarantine table, per-WAN unreachable client defaults, WAN-specific gateway routes, `SO_BINDTODEVICE` + `SO_MARK` + IPv4 source-bound TCP probes, 3-up/3-down hysteresis with recovery hold, checked nft map replacement, and guarded RPF adjustments. Reconciliation starts with the existing bootstrap firewall closed. Kernel changes are issued as bounded typed argv vectors, not shell command strings.
4. `src/network.rs` / `src/runtime.rs` / `src/main.rs`: integrates SD-WAN into persisted guarded `network` transactions, active policy projection, appliance startup, health status, audited runtime tick and a read-only HA readiness CLI. WAN identity reorder is rejected during the same boot to prevent historic conntrack marks moving to another ISP.
5. `src/advanced.rs`: selected native managed WireGuard tunnels start with `FwMark = 0x000000f0`. Native health tick changes **outer WireGuard UDP socket** marks to a confirmed healthy WAN table, with read-back; upstream VPN subnet routes remain owned by the existing advanced WireGuard engine. Existing conntrackd + keepalived HA uses an optional fail-closed VRRP script with zero-weight FAULT on stale/no WAN health.
6. `web/sdwan-ui.js` + native HTML/Rust handlers: secure management page, typed multi-WAN editor, probe/weight/table checks, optional managed WireGuard overlay bindings and the existing authenticated, revision-checked, confirmed network transaction. No direct browser-to-kernel endpoint.
7. `src/offload.rs`: avoids toggling offload settings under WAN/LAN links participating in native SD-WAN, preserving the prior offload-consumer safety requirement.
8. AI remains the administrator-authority operator from M32: all **76 native control operations**, including `set_network`, `confirm_network`, `rollback_network`, `set_advanced`, backup, update, power, etc., via the authenticated native Unix socket. The separate agent has no direct CLI injection or kernel mutation facility. No human approval gate is added, but normal semantic validation, audit, and rollback remain mandatory.

## Packet handling and failure semantics

```
LAN IPv4 -> native nft prerouting mangle
          -> existing conntrack mark? -> fixed WAN mark chain (skb + ct)
          -> new flow? -> health-selected verdict map (bounded up to 256 slots)
          -> ip rule: 0x10..0x80 / mask 0xf0 -> WAN table (2100..2198)
          -> filter forward: anti-leak + UTM/IPS policy
          -> native NAT: LAN source + original ct mark + correct egress => fixed SNAT
          -> selected physical WAN

Independent source/interface-bound active probes:
   0x110..0x180 / mask 0x1f0 -> probe tables 2300..2307
   health results -> route unreachable/gateway; then vetted nft selection map

No WAN: quarantine mark 0xf0 -> table 2199 with unreachable default
Selected encrypted overlay: WireGuard outer UDP socket gets the WAN's fwmark
VRRP candidate: stale or zero qualified WANs -> keepalived FAULT
```

Existing sessions are **not** migrated to another ISP when their original WAN fails. They remain pinned to the original egress and normally break until that ISP is restored or the endpoint reconnects. This is the correct conservative behavior for ordinary multi-WAN IPv4 NAT: silently switching public IP would not preserve an existing TCP 4-tuple. An encrypted overlay may reconnect on a different WAN, but lossless session continuity requires dedicated multipath transport or unchanged reachable tunnel endpoints, which has **not** been proven here.

## Safe deployment and setup

1. Reconstruct the source with `RECONSTRUCT-AEGIS-M33.sh` from the release ZIP. Verify SHA256 hashes and inherited M28 file manifest.
2. Run `scripts/m33-sanity.sh`, then on the target pinned toolchain run `scripts/m33-sanity.sh --strict`. All failures are release blockers; do not bypass missing dependencies.
3. In a disposable AEGIS lab build, run `aegis check --config <complete-policy.json>` and compile it to an nft script using `aegis compile --config <policy.json> --output <file>`, then check syntax using `scripts/m33-lab-qualification.sh --validate-nft <file>` (this does not install rules).
4. Configure **two or more static, non-management** WAN interfaces with gateway addresses inside their connected subnets. Establish independent probe endpoint connectivity. Stage via the Web UI SD-WAN page, then confirm the managed transaction after verifying out-of-band management access.
5. Managed WireGuard tunnels must already exist in the native Advanced configuration. If bound to SD-WAN, every peer needs a fixed usable numeric IPv4 endpoint; live `wg` socket marking follows circuit health.
6. For HA, configure native Keepalived/conntrackd with an independent state-sync network; verify VRRP fault on stale/unavailable WAN, and verify source NAT mapping and public address reachability after takeover. Do not assume conntrack replication means WAN sessions survive cross-node public-IP changes.
7. Use `scripts/m33-lab-qualification.sh --capture <new-private-dir>` at each test point. The collector does not inject outages; disconnect ISP/SFP/switch/HA peer with external laboratory controls and record objective results.

## Lab qualification matrix — outstanding, not executed here

| Gate | Required actual test evidence |
|---|---|
| Native Rust build | Pinned toolchain cargo check/test, including `tests/m33_sdwan_integration.rs`, all existing suites |
| nftables rule validation | `nft -c -f` against native-generated enabled/disabled policies; actual kernel transactions |
| Linux routing/conntrack | namespace + appliance dataplane tests for both WAN up, each down, all down, failback, policy reload, stale journal, rollback, broken probes |
| Anti-leak and dual stack | `tcpdump` on all WAN links: no mismarked IPv4, no unclassified internet or IPv6 bypass, no NAT identity mix-up |
| WireGuard endpoint movement | `wg show` endpoint/handshake/transfer, continuity/disruption under WAN failure, replay and MTU edge cases |
| HA and session state | Two real appliances; deliberate master loss, stale WAN, split brain, conntrack sync, VIP election, NAT continuity and failback |
| Bonding/LACP | Real switch partner, LACP negotiation, link removal/addition, XOR/RR/active-backup modes, hash distribution and single-flow limit |
| Load/throughput | iperf3 TCP/UDP with packet size mix and 1/10/25/40/100GbE hardware as applicable, CPU/IRQ/IPS queue utilization, latency/jitter/loss, sustained thermal run |
| AI administrator | Configured local/cloud model and private credentials, authenticated socket, negative/positive operations, bounded retries, hash audit verification, rollback |
| Secure upgrade | Power-cut tests during image upgrade/rollback, backups before policy and ABI migration, cold/warm reboot, certificate and network recovery |

No one can truthfully certify 100% uptime or performance on untested NICs, switch partners, WAN providers, HA peers, and hardware offload paths. Define measurable targets per target platform, run this matrix, and stop rollout for any unqualified gate.

## Current blocked / incomplete work

- **Native toolchain and physical forwarding validation** unavailable in the authoring environment: this is not a tested installable UTM ISO.
- **IPv6 SD-WAN** (health, gateways, NAT66/NPTv6 or native routing, source/prefix changes, overlay) is not implemented; the IPv4 mode blocks IPv6 egress toward selected WANs to avoid bypass.
- **Zero-interruption active-session WAN failover** is not achievable for ordinary internet NAT across different public IP addresses; site-to-site transport recovery is possible, but not proven with application workloads.
- **HA state continuity** across differing node/WAN identities and public IPs is not guaranteed; the existing keepalived/conntrackd stack is integrated at source but not qualified with SD-WAN.
- **SD-WAN link scoring/AI optimization**: classical weighted selection is wired to health. The M29 simulated-annealing weight tuner is still offline and should remain offline until A/B tests beat deterministic steering with bounded regression.
- **Hardware offload and maximal throughput**: requires actual NIC/driver, switch and IPS/UTM workload qualification; cannot be certified by unit tests or a model.
- **Production workload deployment**: actual third-party private model credentials/model weights, active ISP circuits, switch LACP configuration, and certificates are operator dependencies, not present in this source bundle.

## Source verification

- Original 6,534-file M28 manifest checked by the inherited reconstruction script.
- Focused Python regression tests M29–M32: 64; M33 source/behavior contracts: 24.
- Node UI tests: 7 inherited M32 bonding + 9 M33 SD-WAN = 16.
- **104 source-focused Python/Node checks**, plus JS syntax, shell syntax, AI agent Python compilation; tests are **not a native binary proof**.
- Native Rust tests were added but not executed here.

See `scripts/m33-sanity.sh`, `scripts/m33-lab-qualification.sh`, and `tests/m33_sdwan_integration.rs`.
