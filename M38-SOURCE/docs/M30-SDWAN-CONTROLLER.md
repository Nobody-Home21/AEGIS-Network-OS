# AEGIS M30 — SD-WAN route controller integration increment

**Status: DEVELOPMENT / LAB-ONLY. NOT PRODUCTION QUALIFIED.** This is an actual additive implementation on the authenticated M29 tree, not a claim that M29's host-only prototypes have become a complete appliance service.

## What is implemented

- New `scripts/aegis-m30.py` host-side controller with strict JSON validation, IPv4 and IPv6 independent routing tables, weighted kernel nexthops, up to 8 uplinks, hysteresis, source-and-device-bound TCP health probes, monotonic bounded counters, dedicated fwmark policy rules and fail-closed unreachable routes.
- Before applying, checks each configured address/prefix is assigned to the intended interface and checks the configured gateway resolves directly via that interface. Probes bind both interface and source IP; this prevents using a different uplink's local address. Note: tests do not prove a real ISP can deliver internet service or prevent upstream routes/tunnels beyond the host from behaving unexpectedly.
- Route ownership, snapshot drift rejection, advisory lock, config hash, atomic mode-0600 state checkpoint and activation order (routes before rules).
- Conservatively installs no classification, NAT, conntrack zone policy, nftables rule, interface bond or HA changes; therefore the new tables are dormant for unmarked packets.
- `plan`/`once`/`monitor`/`status` CLI, with explicit `--apply` needed for live mutation. `monitor` blocks unless explicitly enabled. Test scenarios cover successful application ordering and fail-closed route fallback in an injected error.

## Run in a network namespace lab only

Use `config/examples/m30-sdwan.example.json` as a **synthetic configuration**. RFC 5737 addresses used in it are NOT real uplink addresses. Replace **all** names, source IP/prefix, gateways and probes with reachable, dedicated test values before using `--apply`.

```
python3 -m unittest discover -s tests/m29 -v
python3 -m unittest discover -s tests/m30 -v
python3 scripts/aegis-m30.py plan --config /path/to/lab.json
sudo python3 scripts/aegis-m30.py once --config /path/to/lab.json --state /var/lib/aegis/m30-sdwan.json --apply
sudo python3 scripts/aegis-m30.py monitor --config /path/to/lab.json --state /var/lib/aegis/m30-sdwan.json --apply --interval 5
```

Never enable the controller with a pre-existing fwmark classifier pointing at the intended table unless the classification / NAT / conntrack paths have been reviewed. The controller intentionally refuses occupied rule priorities and routing tables. Configuration mutations require migration with out-of-band control and external maintenance procedures. It does not implement an automated destructive reset.

## Severe integration gaps (required before production)

1. **Native Rust/AEGIS integration:** Move model into the trusted network topology, authenticated frontend/actuator API, shared topology lock, config/backup/restore, boot and rollback monitoring, Web UI, and HA fencing. The M30 controller remains a Python host-side prototype; it has not been built into the AEGIS OS image.
2. **Kernel forwarding integration:** Implement and validate nftables conntrack-mark persistence and restoration before route lookup, policies restricting marks to authorized flows, per-interface SNAT, all relevant return-path/rp_filter and IPS/IDS hooks, and stable route changes that do not break established TCP/UDP sessions. Kernel ECMP rerouting on a failed WAN can break existing sessions. An established connection generally cannot retain its public source IP on another ISP without remote tunnel anchoring.
3. **Overlay and remote edge:** SD-WAN encrypted overlays (WireGuard/IPsec), security and key lifecycle, MTU/PMTUD, overlay health, central orchestrator, application steering, and circuit-specific firewall policies are not implemented by this increment.
4. **Monitoring resilience:** Add dedicated gateway ARP/ND reachability, ICMP/BFD where supported, DNS/application SLA and signed management control; avoid relying only on remote TCP 443. Watch DHCP/PPPoE gateway churn and link carrier; require independent local tests for internet failure and upstream impairment.
5. **Safe configuration and boot:** Route and rule changes are not transactional across families. On failure an attempt is made to replace defaults with unreachable routes. If that fallback itself fails or process crashes mid-commit the host may retain partial kernel state; external watchdog/actuator recovery is required. The saved state can then disagree with fail-closed kernel routes, and manual repair may be needed.
6. **LACP and bonding:** M29 bonding is still an isolated, non-persistent host prototype; it is NOT integrated into `src/network.rs`. Complete native topology/alias/boot/interface offload integration before calling this production capable.
7. **Physical qualification:** No NIC/switch/IP carrier or namespace e2e dataplane test was performed in this environment. Validate single/multi-flow throughput, link failures, LACP, VLAN, failover, boot recovery, HA and power cuts on target hardware.

## Simulated-annealing optimization

The inherited `scripts/m29-optimizer.py` remains an offline tool only. The M30 controller uses configured deterministic weights, not performance-learning feedback. Enabling automatic tuning before meaningful A/B throughput and IPS fidelity tests would be premature.

## Design rule

If a feature could disrupt inspection, management access or session semantics, do not automatically activate it. A validated fail-closed mode is safer than an untested promise of '100% working SD-WAN'.
