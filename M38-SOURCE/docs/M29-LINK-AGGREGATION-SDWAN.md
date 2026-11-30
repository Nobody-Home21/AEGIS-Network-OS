# AEGIS M29: Linux bond and marked IPv4 SD-WAN prototype

**Scope:** Added isolated Linux CLI implementation and host tests; not integrated into the Rust control actuator, web UI, AEGIS backup, image boot, or HA synchronization. **Not production-qualified.** All operations are dry-run by default. Follow the M28 instructions to build and qualify the base appliance first. Run only in an isolated lab. Native deployment on the AEGIS target kernel, NICs, switches and WAN infrastructure still requires validation.

## Bonding

The Linux kernel bonding driver implements `802.3ad` LACP, `balance-rr` (round robin), `active-backup`, `balance-xor`, `balance-tlb`, `balance-alb` and `broadcast` (redundancy) modes. LACP requires that the upstream switch ports be in a compatible LAG/MLAG configuration; bonded switches do not automatically make independent switches one logical peer. LACP hashes a flow to a member and does not make one TCP flow linearly faster. Round-robin can reorder packets and degrade TCP; use only with validated peer topology. Balance-ALB has neighbor/ARP constraints and should not be assumed suitable for routed firewall or virtualized ports. Linux link-state detection (`miimon`) is not an end-to-end ISP health test.

Example config (replace with *unused, administratively DOWN, unnumbered* Ethernet ports):

```json
{
  "name": "bond0", "mode": "802.3ad",
  "members": ["enp3s0", "enp4s0"],
  "protected_interfaces": ["enp1s0"],
  "miimon_ms": 100, "lacp_rate": "fast", "min_links": 1,
  "hash_policy": "layer3+4", "mtu": 1500
}
```

```bash
python3 scripts/aegis-m29.py bond-plan --config /root/bond.json
# Lab-only, after confirming that no management, policy, bridge, IPS, active traffic or upstream dependencies use either port:
sudo python3 scripts/aegis-m29.py bond-create --config /root/bond.json --apply --ack-disruptive
cat /proc/net/bonding/bond0
```

The controller blocks port names with unsafe characters, existing bond names, upper devices, existing masters, IP addresses, kernel route references and administratively UP members. Explicit protected-interface entries are also blocked. **These checks cannot discover every AEGIS policy/HA/IPS ownership dependency** and are not a substitute for integrating with the native AEGIS privileged topology lock. Avoid production bond changes until native integration is completed. The prototype creates a bond only; it does not rehome an IP/VLAN, persist bond configuration across a reboot, or perform bond reconfiguration. On a failed create, it attempts to release members and restore old MTUs, but the rollback itself requires verification. Never use this tool over an SSH session attached to affected ports.

## SD-WAN: scope and behavior

`sdwan-once` probes up to eight candidate IPv4 WANs over TCP, requiring a majority of 2-4 probes. Three successive failed samples mark a link down; three successful samples plus ten seconds of hold-down mark it up with defaults. Only healthy paths enter a dedicated `ip rule` fwmark-selected ECMP route table. If none are healthy, the table gets `unreachable default` (fail closed for matching traffic). Link weights are integer 1-256 and weighted selection is kernel ECMP: **per-flow rather than packet striping**. Running the command once is one control sample, not a daemon. Service activation/timers are not enabled by this milestone.

Config example (documentation addresses MUST be replaced, and the configured private uplink gateways must actually be on-link):

```json
{
  "table": 201, "priority": 12029, "mark": "0x29",
  "probe_timeout_ms": 800, "failure_threshold": 3,
  "recovery_threshold": 3, "hold_down_seconds": 10,
  "uplinks": [
    {"name":"ispA","device":"enp5s0","gateway":"192.0.2.1","weight":3,"probes":[{"host":"1.1.1.1","port":443},{"host":"8.8.8.8","port":443},{"host":"9.9.9.9","port":443}]},
    {"name":"ispB","device":"enp6s0","gateway":"198.51.100.1","weight":1,"probes":[{"host":"1.0.0.1","port":443},{"host":"8.8.4.4","port":443},{"host":"149.112.112.112","port":443}]}
  ]
}
```

```bash
sudo python3 scripts/aegis-m29.py sdwan-once --config /root/sdwan.json
# ONLY after validating the dedicated table, WAN reachability and fwmark ownership:
sudo python3 scripts/aegis-m29.py sdwan-once --config /root/sdwan.json --apply
ip -4 rule show
ip -4 route show table 201
```

**Preconditions and missing integration:**

* The kernel must already have a reliable *per-interface* route for every probe host via its respective ISP. `SO_BINDTODEVICE` restricts the socket to the selected NIC but **does not create a gateway route**. Never count a probe made via a different ISP as proof of WAN health; this controller requires a valid existing route for each bound socket. Monitor loss of upstream gateway and end-to-end internet reachability separately.
* AEGIS must mark *only authorized, new, eligible* connections with `fwmark 0x29` **after firewall/IPS rules and before route lookup**. This milestone does **not** install firewall, nftables classification, masquerade, source NAT or routing of all traffic. There is no implicit bypass of the main routing table.
* Changes to weighted ECMP can reroute existing sessions and break source NAT affinity. Connection tracking, deterministic per-flow pinning, per-uplink NAT, reverse path rules and ingress symmetry must be added to the native AEGIS firewall compiler before making this a general-purpose production SD-WAN. Existing M28 inspection must remain on the forwarding path.
* On restart, existing state is checked against the route-table snapshot, and the controller refuses to override an occupied priority or a different config hash. It does not reconcile a separate HA peer, DHCP gateway changes, or interrupted kernel route commits. Any rollback is best-effort, not a guaranteed atomic netlink transaction.
* IPv6, VPN site-to-site overlay tunnels, encrypted SD-WAN transport, application-aware steering, SLA telemetry, automatic remapping of established sessions, WAN address churn, web UI/REST management, centralized orchestration, failover acceptance tests and final appliance lifecycle wiring remain outside this prototype.

## Quantum-inspired adaptive optimizer

`m29-optimizer.py` implements a seeded simulated-annealing search over bounded integer ECMP weights, using measured capacity, RTT, jitter, packet loss and utilization. It **only recommends** weights: it does not modify routes or disable IPS/security. With two or three links, a simple deterministic weighted formula is generally cheaper and as good or better; simulated annealing does not imply any quantum hardware or performance advantage. Use reproducible offline benchmarks and A/B tests before enabling any adaptive automation.

```json
[
  {"throughput_mbps": 1000, "latency_ms": 15, "jitter_ms": 2, "loss_pct": 0.1, "utilization_pct": 20},
  {"throughput_mbps": 300, "latency_ms": 40, "jitter_ms": 8, "loss_pct": 1, "utilization_pct": 65}
]
```

```bash
python3 scripts/m29-optimizer.py /root/m29-wan-metrics.json
python3 -m unittest discover -s tests/m29 -v
```

## Acceptance criteria before production

1. Integrate bonds into `src/network.rs` topology schema and existing confirm/rollback flow; include protected offload consumers, boot persistence, backup restore, installer, and UI.
2. Integrate SD-WAN into protected policy compilation, shared actuator lock, per-connection marks and NAT, default route failback, IPv6, HA, tunnel encryption, and stable persistent identifiers.
3. Benchmark failover with a real 2-ISP topology: primary loss, soft loss, intermittent failures, all-WAN outage, recovery, asymmetric routing and switch/LACP failures. Measure packet loss, failover time, session survival, throughput, 1/4/8 flows, firewall and IPS drops, CPU and NIC errors. Validate on target hardware.
4. Enforce no automatic performance optimization when inspection fidelity, policy isolation or path-state evidence is uncertain; rollback to last known-good policy on regression.

**Verdict:** functional host-side building blocks and tests, not a complete 100%-functional SD-WAN appliance release.
