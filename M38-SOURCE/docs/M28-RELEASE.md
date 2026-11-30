# AEGIS M28 · NIC offload and protected forwarding

Version 0.6.3, factory sequence 603. This source candidate adds per-port hardware controls and two forwarding benchmarks. Physical throughput, the Rust release build and the bootable image still require qualification on a suitable system.

## Operating the controls

Open **Network → Interfaces → Hardware offload** beside a configured Ethernet port. The panel reads the bound driver and its current setting. Each row explains the effect of the available action and lists reasons it is blocked. Enable or disable one feature at a time. After a successful action, the panel reloads the driver's measured state. A hardware setting lasts for the current driver instance. Recheck it after a reset or reboot. The appliance never automatically replays this tuning from a backup or previous boot.

| Control | Enable requires | Disable requires |
| --- | --- | --- |
| Receive checksum | The driver advertises a mutable RX checksum bit. Inspection and topology checks must permit the change. | Hardware receive aggregation such as GRO-HW and LRO must be inactive. The kernel then checks incoming checksums in software. |
| Generic transmit checksum | The driver advertises mutable generic IP transmit checksumming. | Dependent segmentation and TLS/ESP offloads must be inactive. The kernel then completes outgoing checksums. |
| IPv4 TCP segmentation | Transmit scatter/gather and either generic or IPv4 transmit checksumming are active. | Dependent ECN and IPv4 ID segmentation features must be inactive. |
| IPv6 TCP segmentation | Transmit scatter/gather and either generic or IPv6 transmit checksumming are active. | Dependent ECN segmentation must be inactive. |

Aegis identifies the NIC by its configured MAC, kernel interface index, sysfs device path and bound driver. It requires an enabled, connected PCI Ethernet port. It checks active and configured upper links, SR-IOV, XDP attachments, system and Aegis traffic control, tunnel parents, HA, the live Aegis firewall hook and configured inspection. An unresolved driver request or an unreadable required observation blocks the write. Devices such as a USB Ethernet adapter, VLAN subinterface or virtual bridge can fall outside this implementation.

Aegis blocks feature changes on an assigned IPS port and protects TCP segmentation across the forwarded path whenever inline IPS is configured. It keeps existing features in place when dependencies are present. Resolve the named dependency through its own approved maintenance process. The control cannot remove a VLAN, detach a program, disable inspection or alter another feature to make its request succeed.

The privileged actuator checks prerequisites again when Apply is pressed, serializes the operation with policy and topology changes, and rejects stale previews. It writes an intent receipt before submitting one feature bit to Linux. It then reads the complete feature set. If the driver changes something else, Aegis requests restoration of the original bit and verifies the full original feature set. An unverified restoration blocks subsequent changes on that port. Reopening the panel reconciles an interrupted change using the boot identity and measured driver state. If neither the old nor intended state can be proved, perform local maintenance and recheck the NIC. Aegis coordinates its own writers. External privileged tools and physical hot-plug are outside its transaction lock.

Hardware flow forwarding, switchdev, and nftables flowtable acceleration can change which hooks see packets. M28 manages NIC checksum and segmentation features. It never installs a flowtable. The dashboard also shares a 250 ms telemetry sample among concurrent management requests to avoid repeated host reads. The console deduplicates repeated samples. No measured dashboard speedup is claimed.

## Build

Download the original M28 ZIP and companion build script to the same directory on x86-64 Ubuntu 24.04 or Debian 12/13. Run the builder as an ordinary user on a dedicated Linux build host. It installs the dependencies, verifies the archive, reconstructs source, runs the controller and firmware checks, and builds the defense ISO.

```bash
bash Build-AEGIS-M28.sh --jobs 4
```

| Command | Coverage |
| --- | --- |
| `bash Build-AEGIS-M28.sh --host-check` | Source verification, C driver fixtures, Python tests and Web UI checks. |
| `bash Build-AEGIS-M28.sh --controller-only --forwarding-check` | Compile Rust, run controller and inherited boundary tests, exercise the authenticated lab API and run the protected forwarding matrix. |
| `bash Build-AEGIS-M28.sh --skip-forwarding-check` | Full image and firmware build on hosts without usable Linux user/network namespaces or NFQUEUE. Forwarding remains unqualified in this mode. |

The default build directory is `~/aegis-m28-build`. The ISO is `buildroot-defense/build/images/aegis-x86_64.iso`. The isolated benchmark writes `qualification/forwarding.json`. The physical benchmark is a separate opt-in run because it needs two endpoints, a known appliance, suitable NICs and credentials. A build completed with a skipped check does not qualify that check.

## Measure protected throughput

**Isolated Linux matrix.** The builder runs TCP with 1, 4 and 8 parallel streams, in both directions, for three trials per configuration. It creates a router and two endpoint namespaces with veth pairs, loads the new controller's compiled firewall, and runs Suricata on a fail-closed NFQUEUE. During every timed trial it verifies ordinary packets reach a live receiver, a firewall rule drops a separate UDP port, and Suricata blocks a harmless marked payload. The test requires advancement of the named nft counter and a matching blocked Suricata alert. It rejects queue drops, a stalled queue, a lost inspection process or a failed positive control. The report records receiver goodput, retransmissions, queue packets and denial evidence. An incomplete report carries no passing throughput result.

**Physical NIC matrix.** Use a dedicated, routed test network with a client behind one Aegis physical port and a server behind another. Use direct routing with no NAT, exclusive test traffic and sufficient capacity on both endpoints. The following examples use client 192.168.50.2 and receiver 198.18.0.2. Substitute addresses, port MACs and your appliance hostname together. Run the commands from the reconstructed source directory. Install iperf3 on both endpoints.

1. Configure a forward rule on Aegis with ID `m28-deny` that drops UDP destination port 5029 from the client to the server. Place it above the rule permitting TCP 5201 and UDP 5028 between the same hosts. Permit established return traffic. Scope these rules to the two test hosts and ports.
2. Enable fail-closed inline IPS on the path and include the following benign rule in a running test pack. The runner checks active-pack health, fresh sensor statistics and fresh blocked evidence.

   ```text
   drop udp 192.168.50.2 any -> 198.18.0.2 5028 (msg:"AEGIS M28 benign inspection canary"; content:"AEGIS-M28-INSPECTION"; sid:9910028; rev:1;)
   ```

3. On the receiver, start both services in separate terminals.

   ```bash
   iperf3 -s -B 198.18.0.2
   python3 -B scripts/benchmark-m28-hardware.py receiver --client 192.168.50.2 --server 198.18.0.2
   ```

4. On the client, supply an Aegis administrator bearer token privately and run the matrix. The runner uses verified HTTPS, refuses redirects and saves metrics without the credential. Use the actual port MACs shown in Interfaces.

   ```bash
   read -rsp 'Aegis benchmark token: ' AEGIS_BENCH_TOKEN
   echo
   export AEGIS_BENCH_TOKEN
   python3 -B scripts/benchmark-m28-hardware.py measure \
     --client 192.168.50.2 --server 198.18.0.2 \
     --appliance https://aegis.example.net:8443 --ca ./management-ca.pem \
     --ingress-mac 02:00:00:00:00:01 --egress-mac 02:00:00:00:00:02 \
     --output ./m28-physical-baseline.json
   unset AEGIS_BENCH_TOKEN
   ```

5. Compare the same endpoints, NICs, settings, policies, detection pack, MTU, link speeds and trial lengths. Change only the tuning variable, during approved maintenance where the control permits it, before repeating with a new output filename and restored protection. Keep both reports. Remove test rules and stop both listeners after qualification.

Record median receiver throughput for each direction and stream count, together with the range across trials. The physical runner checks packet delivery and denial during load, a fresh correlated sensor alert, stable policy and offload readings, NIC byte accounting, and zero new NIC drops or errors on both ports. It records retransmissions. Investigate retransmissions and endpoint limitations before characterizing capacity. A fastest observed trial is specific to this workload and hardware. Jumbo frames, IPv6 capacity, minimum-packet forwarding rate, UDP saturation and other NIC/driver combinations need independent measurements.

## Validation during preparation

| Check | Result |
| --- | --- |
| Linux C ioctl transactions | Passed with warnings treated as errors and in a separate undefined-behavior sanitizer run. Fixtures exercise missing prerequisites, active consumers, fixed bits, stale identity, driver rejection, unexpected changes, verified rollback and uncertain rollback. |
| Web UI behavior | Six focused checks passed for switch direction, driver availability, blockers and escaping. Inherited service-flow, backup transfer and all 33 provider selection checks passed. |
| Python and appliance host tests | 24 milestone Python cases passed, including M28 benchmark policy, result grouping and guard checks. Another 148 cases across 17 appliance suites passed. |
| Benchmark configuration | The historical controller compiled the test policy with the named firewall drop and fail-closed queue 28. This validated the fixture only. |
| Native build and forwarding | This environment lacked Rust/Cargo, nft, iperf3, Suricata, QEMU and a usable physical NIC. The forwarding preflight recorded an incomplete result. No kernel forwarding rate, real driver transition, Rust release or firmware boot has a pass result here. |

The release decision depends on the newly compiled controller, full ISO checks, and a completed physical report for the intended NIC, driver and policy configuration.
