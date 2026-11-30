# RouterOS package assessment and independent AEGIS design

The supplied `routeros-7.24 (1).npk` was inspected as a bounded local data container. The analysis identified package records, filesystem metadata, selected ELF headers, and keyword counts from a small set of selected files. Those observations informed AEGIS's next core-networking work. No vendor program was executed, no vendor filesystem was mounted, and no vendor binary or implementation code was incorporated into AEGIS.

The preserved [assessment](analysis/routeros/assessment.json), [inventory](analysis/routeros/inventory.json), and [provenance](analysis/routeros/provenance.json) distinguish direct observations from capability inference. Their hashes identify the exact inspected bytes and reports; they do not authenticate MikroTik's signature or establish that a named feature was enabled or functional.

## Identity and structure

| Observation | Value |
| --- | --- |
| User-supplied file name | `routeros-7.24 (1).npk` |
| Input bytes | 20,709,974 |
| Input SHA-256 | `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2` |
| Internal package label | `system` |
| Channel / architecture labels | `stable` / `i386` |
| Version-field bytes | `00661807`; high version bytes are consistent with the supplied major/minor label |
| Container records | 13, with exact bounded consumption of the file |
| Filesystem section offset | 4096 bytes from the NPK start |
| Filesystem | SquashFS 4.0, XZ compression, 262,144-byte blocks |
| Filesystem section / used bytes | 16,584,704 / 16,583,284 |
| Enumerated entries | 893: 276 directories, 35 symbolic links, 582 regular files |
| Metadata decoded | 49,469 bytes |
| Sum of regular-file inode sizes | 42,676,559 bytes |

The observed outer header uses a little-endian `0xbad0f11e` magic and a declared payload length. The remaining sequence uses 16-bit type and 32-bit length fields. The parser checks ranges and exact consumption. This is a structural observation of this input, not a claim to implement every NPK revision.

A separate zlib section at package offset 16,588,813 contains eight bounded records that exactly consume its 4,120,690-byte decoded stream. An opaque type-9 record is 132 bytes; its cryptographic meaning was not authenticated. A final type-16 payload containing `I` was not treated as an authenticated architecture override. Detailed section offsets, sizes, digests, filesystem entries, and selected-file observations are retained in the inventory.

The package size, filesystem size, and inode-size sum measure different things. None is a RAM-use measurement, installed-disk requirement, benchmark, or fair comparison with an entire AEGIS bootable ISO containing its kernel, bootloader, userspace services, and optional inspection engine. SquashFS's compressed read-only structure is suitable inspiration for a small immutable system image; its behavior is described by the [Linux filesystem documentation](https://docs.kernel.org/filesystems/squashfs.html).

## Architectural observations and resulting priorities

The filesystem contains nine named bundle trees for DHCP, IPv6, PPP, security, hotspot, advanced tools, extra NIC support, UPS, and Wi-Fi. Core programs also appear under `/nova/bin`, with shared libraries and console/web assets. Separate paths suggest useful component boundaries, but they do not prove separate runtime processes, privilege boundaries, independent upgrades, or fault isolation. Those require execution and operational evidence that this inspection did not collect.

Selected user-space files have ELF32/i386 headers, while the examined VLAN and WireGuard kernel modules have ELF64/x86-64 headers. Those headers establish the selected files' architectures; they do not establish userspace ABI or kernel-module compatibility with AEGIS. The package is not a supported AEGIS plugin. A module's presence also does not establish that the matching kernel loaded it, its configuration was valid, or packets traversed it correctly.

| Observed area | Evidence and limit | Independent AEGIS response |
| --- | --- | --- |
| Routing | `/nova/bin/route`, `/nova/bin/net`; selected strings include OSPF/BGP/VRF terms. String presence is not runtime support. | Typed routes, validated next hops, stable interface identity, actual kernel readback, and owned-route rollback first. Dynamic routing and VRF engines remain separate work. |
| Bridge/VLAN | `/nova/bin/bridge2`, a bridge module, and 802.1Q module; VLAN/PVID tokens in selected strings. | Explicit per-port PVID/tagged membership, access admission, a separate CPU port, management-path safeguards, and membership verification. |
| DNS | `/nova/bin/resolver` and resolver-related assets. Packaging alone does not establish client/server policy semantics. | Independent router client and LAN server controls, local typed records, conditional forwarding, and honest native DNSSEC capability observation. |
| DHCP/IPv6 | DHCP server/client paths and IPv6 RA/pool programs; relay and IPv6 terms in selected strings. | Extend typed DHCPv4 options now; implement relay and RA/DHCPv6/PD later with proper lease/prefix lifetime and conflict handling. |
| VPN/tunnels | WireGuard module, IPsec/PPP programs, VXLAN-related module. | Use native open-source engines with AEGIS-owned configuration and key handling. No vendor binary import and no claim that matching ESP/GRE implements a VPN. |
| Availability | VRRP program, bonding and MACVLAN modules; conntrack/IPv6 terms in selected VRRP strings. | Require election, address ownership, split-brain protection, and packet/state synchronization tests before claiming HA. |
| Operations | NTP, logging, SNMP, sniffer, traffic-flow, traceroute, and netwatch paths. | Prioritize trustworthy time, auditable remote logging, bounded diagnosis/capture, and explicit scope for optional management listeners. |

The 0.5 implementation described in [CORE-NETWORK-0.5.md](CORE-NETWORK-0.5.md) addresses the first route, VLAN, and DNS/DHCP priorities. It uses AEGIS Rust schemas and Linux/dnsmasq primitives. This is an independently written implementation informed by structural observations and public protocol/engine documentation; it is not a formal separated-team clean-room certification or a RouterOS-compatible implementation.

## What the package does not establish

The analysis does not prove vendor authenticity, verify a license, qualify enabled services, identify listening endpoints, audit the complete vendor source, or find exploitable vulnerabilities. File names and keyword counts can indicate implementation interests and packaging choices; they cannot establish conformance, safe defaults, attack resistance, throughput, forwarding latency, or autonomous AI behavior.

For AEGIS, a feature needs a complete path from typed configuration through native validation, owned-resource application, observed state, confirmation/rollback, persistence, and relevant packet/failure tests. A menu item or shipped module is insufficient. The assessment therefore does not claim full RouterOS parity. DHCP relay; IPv6 RA/DHCPv6/prefix delegation; time service; traffic shaping; WireGuard/IPsec/PPP control; policy routing/VRFs; BGP/OSPF and other dynamic routing; additional tunnel/link types; hardware offload; and HA/state synchronization retain their own implementation and qualification requirements.

AI remains outside the packet-by-packet forwarding path. Fast enforcement belongs to deterministic kernel and inspection rules. Evidence summaries, scoped proposals, feedback, and bounded remediation can use supported models without making model availability a prerequisite for basic routing. Runtime-generated patches, model self-training, and guarantees of flawless defense are not established by this package analysis or the new networking controls.

## Reproducing the metadata inventory

The portable [inspector](../scripts/inspect-npk.py) requires explicit input and output locations and uses only the Python standard library. It reads a local regular file within a 64 MiB limit, bounds decompression and traversal, refuses unsupported layouts, and writes only `inventory.json`. It never invokes firmware, mounts a filesystem, or writes decoded vendor files. The selected inspection paths deliberately describe this observed package profile; this is not a general-purpose firmware extractor.

```sh
python3 scripts/inspect-npk.py \
  --input '/path/to/routeros-7.24 (1).npk' \
  --output-dir /tmp/routeros-inventory

cmp docs/analysis/routeros/inventory.json /tmp/routeros-inventory/inventory.json
python3 scripts/test-inspect-npk.py
```

Using the same input bytes and basename reproduces the original inventory byte for byte. The basename is a recorded identity field, so renaming the input changes that field even when its package digest is unchanged. The portable rewrite adds bounded I/O and output protections without changing the reproduced inventory.

| Preserved artifact | SHA-256 |
| --- | --- |
| Original inventory | `fff40bc3ab647056d66644d2981496cb26ee5126066b3fd93481dde2a9a6014e` |
| Original assessment | `ae76806fa1b0e58bc8b7f64f6a12e724f00c64ccbb5eb84e449810d053a336ff` |
| Historical analysis parser | `44a9a5bdad33a3e62d0f4aa946f940a307c7db027b52dd715e997ee3c3058b9e` |

The historical parser digest in the original assessment is preserved as provenance, not reassigned to the revised portable script. The current portable parser and metadata digests are recorded separately in [provenance.json](analysis/routeros/provenance.json) and [SHA256SUMS](analysis/routeros/SHA256SUMS). The repository stores analysis metadata and original AEGIS analysis code, not the supplied vendor package or its decoded executable contents.
