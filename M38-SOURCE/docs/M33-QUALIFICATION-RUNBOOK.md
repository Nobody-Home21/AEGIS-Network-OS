# M33 — Network and Security Lab Acceptance Runbook

**Never execute fault injection on production equipment.** Collect evidence in a disposable lab that mirrors the proposed NICs, firmware, switches, WAN circuits, IPS profiles and backup topology.

## Test order

1. Build the native controller using the pinned `Cargo.lock` and target Buildroot toolchain. Run unit and integration tests. Validate every generated nftables ruleset with `nft -c`; inspect compiler output for nft verdict maps, mark writers and conntrack matches. A missing toolchain is a BLOCKED gate, not a pass.
2. Baseline single-WAN IPv4/IPv6 traffic, management and security policy before enabling SD-WAN. Use dedicated independent addresses, switches and two ISP/ISP-emulator namespaces.
3. Enable WAN A/B at a 3:1 weight, prove distribution over many **separate** sessions. Verify one TCP stream does not falsely aggregate WAN link capacities.
4. Disable A externally. Capture rule priorities 18900+, 19000+, and 18999, `nft list map inet aegis sdwan_choice`, conntrack marks, `ip route get ... mark`, upstream pcap, and application reconnection behavior. New sessions must select only B; existing A sessions may fail, but may not leak or silently re-NAT to B.
5. Bring A back. Require repeated independent TCP probe successes and the recovery hold before new sessions use A. Flapping one probe must not cause route thrashing.
6. Disable both A and B. All WAN Internet flows must fail closed; management LAN and internal routes must remain available. Verify no IPv6 fallback bypass.
7. Reload firewall, reboot at each transition, and trigger authenticated network rollback. Verify safe default-quarantine, exact route ownership, no foreign rule deletion, and restored RPF settings after disable.
8. Configure a managed WireGuard interface bound as an SD-WAN overlay with numeric IPv4 peer endpoint. Ensure initial `wg show <name> fwmark` is quarantine, then switches to A/B after health. Verify remote handshake and MTU. Repeat while native advanced services restart.
9. With two AEGIS nodes, enable keepalived and conntrackd. Unplug the current MASTER's WAN and verify its HA readiness script fails, it relinquishes VIP, and the BACKUP has independently healthy WAN and state sync. Test broken state-sync link, mismatched tunnel, duplicate VIP and asymmetric route conditions: no split brain or unauthorized flow allowed.
10. Exercise Linux bonding: 802.3ad partner/actor mismatch, cable pull, balance-rr reordering, active-backup MAC movement, XOR hashing, TLB/ALB switch support. Use iperf3 to establish aggregate capacity and inspect packet reordering/loss. Do not infer single-flow aggregation.
11. Run realistic mixed traffic with IPS, AV, VPN and AI control enabled. Measure multi-core saturation, IRQ affinity, DMA/TSO/GRO/LRO/driver offload dependencies, TCP/UDP throughput, packet loss and p95/p99 jitter/latency. Benchmark optimizer suggestions against fixed weights on an identical replay. Preserve a known-good rollback profile.
12. Enable the AI administrator service with a real configured model. Confirm it can stage, confirm and roll back native SD-WAN/HA changes via the authenticated control socket, and that malformed/malicious model output cannot insert unknown kernel operations. Verify full audited decision chain and restore after forced process death.

## Evidence collection (does not change routing)

```sh
scripts/m33-lab-qualification.sh --preflight
scripts/m33-lab-qualification.sh --validate-nft /tmp/aegis-generated.nft
scripts/m33-lab-qualification.sh --capture /root/m33-baseline
# Manually perform one controlled external WAN or HA fault, then:
scripts/m33-lab-qualification.sh --capture /root/m33-wan-a-down
```

### Required measurements and thresholds

For each platform, record a signed hardware/test matrix listing device model, BIOS/UEFI, microcode, NIC firmware and driver, hardware offload setting, physical switch LACP partner, IPS signatures, VPN cipher, CPU/memory and the ISP/path RTT baseline. Acceptance targets must be set *before* testing (e.g. maximum failover time, tolerated packet loss, p99 latency, minimum aggregate throughput and minimum sustained duration). No invented measurements are supplied.

Redact IP addresses, tenant identifiers, WAN credentials and PII from snapshots before sharing. The evidence collector intentionally excludes WireGuard private keys, authentication tokens, model keys and full tcpdump contents.
