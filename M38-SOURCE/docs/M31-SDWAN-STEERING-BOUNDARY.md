# AEGIS M31 — Connection-affinity steering design and security boundary

**Status: offline policy candidate only. NOT a production packet steering feature.**

`python3 scripts/aegis-m31-policy.py --config config/examples/m31-steering.example.json` validates a separate configuration and produces a machine-readable **non-executable** representation of per-WAN IPv4 routing, policy marks, and NAT intents. It NEVER alters nftables, kernel routing, firewall inspection, hardware or live WAN settings. The sample uses documentation-only RFC 5737 addresses; never apply it to a network.

## Why M30 ECMP is not enough

M30 provides a separate multi-path routing table selected by a single fwmark. Rehashing multipath flow selection during an ISP outage can move an existing flow from one ISP to another while the original conntrack NAT binding survives. Many peers reject the new source; existing flow continuity cannot be guaranteed. M31 moves to *one unique routing table and fwmark per WAN* to support a future connection-affine firewall compiler. It preserves a candidate design for `ct mark` persistence, mark restoration before route lookup, and per-WAN SNAT. **These are requirements, not installed nftables rules.**

## Activation and integration requirements

1. Implement this fragment through the **existing AEGIS trusted `nft` compiler and privileged actuator**. Separate ad hoc tables or unreviewed `nft -f` runs are forbidden because they can bypass existing IPS/management protections.
2. Confirm the chosen fwmark field is reserved and unused by firewall, traffic shaping, QoS, HA or Suricata; validate ownership against the compiled live rules. The offline compiler cannot know current marks. Preserve all unrelated mark bits.
3. Use conntrack mark/flow identity to retain the selected WAN for existing connections. Fail a connection closed if its original WAN is down unless anchored via an authenticated overlay; never silently re-SNAT existing connections onto another ISP.
4. Select WAN only for explicitly allowed **forwarded IPv4** flows from registered LAN interfaces. Never classify management, local, multicast, VPN/overlay, or inter-LAN flows without a distinct reviewed policy.
5. Create and verify exact per-WAN route tables, rules, and **source-based SNAT** inside a transaction/rollback domain with interface detection, boot recovery, watchdog and confirmed commit.
6. Extend separately to IPv6, DHCP/PPPoE churn, host-originated flows, BFD/SLA probes, policy exceptions, WireGuard/IPsec overlays, asymmetric return-path defenses, NAT64/dual-stack where appropriate, and HA fencing.
7. Test kernel namespace NAT, new and established IPv4 TCP/UDP, loss/recovery, asymmetric routing, IPS inspection, IPv6 behavior, boot interruption, LACP switch interoperability and realistic target throughput.

## Validation

`python3 -m unittest discover -s tests/m31 -v` tests strict schema, routing mark uniqueness, per-WAN NAT intent generation and refuse-paths. Together with inherited M29 (12) and M30 (18) this makes 46 focused pure-unit checks. Tests are **not** evidence of actual packet forwarding or kernel behavior.

## Quantum-inspired optimizer

The M29 simulated-annealing script remains offline. No automated, learning-based policy change is integrated. An eventual online controller must respect the verified firewall classification, avoid flapping with hysteresis and hold times, and retain a deterministic fallback.
