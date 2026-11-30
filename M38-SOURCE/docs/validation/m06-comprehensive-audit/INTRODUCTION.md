# AEGIS feature, service and protocol audit

**Engineering assessment dated 25 November 2026.** This report inventories the implemented AEGIS source, compares the supplied RouterOS package metadata with that source, records the changes made during the audit, and separates completed evidence from outstanding qualification. It is not a production-release certificate.

## Executive finding

AEGIS has native implementations for its central firewall, geographic filtering, QoS, routed inspection, explicit TLS-inspecting proxy, held-download antivirus, bounded AI containment, and immutable appliance lifecycle. The source generates and owns native configuration, validates policy, observes selected native resources, stages guarded changes, and has substantial preserved guest-level evidence.

**It is not yet accurate to describe AEGIS as a fully qualified, comprehensive RouterOS-class enterprise UTM.** The audit found protocol omissions, incomplete advanced controls, observation limits, and a failed historical product-supervisor case. The final evidence chapter states which matching checks have completed for the changed source and which qualification remains outstanding.

The most important changes in this continuation are separate DHCPv4 and DHCPv6 engine/configuration/status paths; independent retained enable switches for DHCPv4, DHCPv6 and router advertisements; automatic IPv6 DNS advertisement tied to the correct enabled LAN resolver; explicit optional-service controls and accurate effective-state labels; default-off antivirus signature scheduling; a useful replacement for the previously inert certificate-days option; a correction to HA-over-WireGuard validation; and a core-service recovery budget that survives controller restarts. The service chapter explains what those changes do and their limits.

The implemented AI is an evidence-driven coordinator with bounded live enforcement. A local response path and asynchronous model workers submit typed proposals through deterministic authorization. This can adapt containment to corroborated observations and operator feedback. It does not train itself into a new malware detector, deploy arbitrary generated code, inspect every packet through a model, or establish a guarantee against every emerging exploit.

## How to interpret capability and evidence claims

| Term used in this report | Meaning |
| --- | --- |
| Implemented | A typed product configuration or fixed core function has a connected compiler, lifecycle or runtime path in the inspected source. This does not by itself prove interoperability or performance. |
| Bounded implementation | The supported subset, limits and missing options are stated. A native engine's wider upstream feature list is not automatically an AEGIS feature. |
| Configured | Relevant settings have been saved. This is separate from an enable switch and from process state. |
| Enabled | Effective desired state authorizes that service or policy. Nested settings can remain saved while their master is disabled. |
| Observed running/listening | A bounded native observation established the stated owned process or socket state. It does not establish all peer health or packet behavior. |
| Source/DOM pass | The named tests completed against bound source/binary inputs. DOM execution is not visual browser, CSP, or appliance packet qualification. |
| Native pass | The named disposable-guest or isolated-network test completed its explicit assertions against the recorded image and diagnostics. It does not qualify a newer source/image automatically. |
| Prepared or pending | Code, test or image work exists, but the required matching execution result has not been established. |
| Not implemented | No supported managed product path was found in the scoped source. Merely packaging a tool, protocol number or diagnostic peer does not fill the gap. |

## Audit inputs and RouterOS comparison

Both supplied RouterOS uploads were read and hashed in full. They contain the same 20,709,974 bytes and SHA-256 `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2`. This is **one distinct supplied package**, labeled RouterOS 7.24/stable/i386, available through two uploads. Its nine internal bundle trees are not nine separately supplied NPK files.

The bounded metadata inspector reproduced the earlier inventory byte for byte: 13 container records and 893 filesystem entries, including 276 directories, 35 symbolic links and 582 regular files. The selected SquashFS metadata identifies version 4, XZ compression and a 262,144-byte block size. A separate program-path index records all 101 regular/symlink entries under the observed `nova/bin` trees. The complete inventory and opaque names remain in the evidence; unknown proprietary roles are not silently equated with AEGIS features.

No vendor executable was run, mounted as a product filesystem, imported into AEGIS, or used as an implementation. Static package identity is established by hashes, not by vendor-signature authentication. Selected user programs and kernel-module metadata also show different ELF classes, so those observations cannot establish cross-platform compatibility or a bootable architecture claim.

The current official MikroTik manual identifies itself as version 7.26. It is used only as a supplementary public catalog and terminology check. Its current features and architecture exceptions are not evidence that every such feature was enabled, licensed, or included in this supplied 7.24 package. The report therefore separates the supplied inventory, current public documentation, and AEGIS source evidence.

Primary local evidence: [supplied-file identity](../m06-routeros-supplied-package-audit/IDENTITY.json), [static reproduction](../m06-routeros-supplied-package-audit/REPRODUCTION.json), [complete inventory](../m06-routeros-supplied-package-audit/reproduced-inventory.json), [program path index](../m06-routeros-supplied-package-audit/PROGRAM-PATHS.json), and [57-row scoped capability matrix](../m06-routeros-supplied-package-audit/CAPABILITIES.json). Supplementary primary vendor references: [software specifications](https://manual.mikrotik.com/docs/getting-started/software-specifications/), [architecture-specific support](https://manual.mikrotik.com/docs/getting-started/software-specifications/feature-support-based-on-architecture/), [DHCPv6 server](https://manual.mikrotik.com/docs/network-management/dhcp/dhcpv6-server/), and [package management reference](https://manual.mikrotik.com/docs/cli-reference/system/package/).

## Major limits that remain visible

| Area | Remaining product or qualification gap |
| --- | --- |
| Routing | Policy routing, ECMP, complete per-VRF static/dynamic routing, RIP/RIPng, BFD, MPLS/LDP/VPLS and multicast-routing controls are absent or outside the managed subset. BGP/OSPF authentication and advanced policy/adjacency controls are incomplete. |
| VPN and access | IPsec/IKEv2, PPP/PPPoE, L2TP/PPTP, OpenVPN/SSTP and vendor-specific overlay protocols are not managed product services. |
| Layer 2 and hardware | Bonding/LACP, RSTP/MSTP controls, Q-in-Q/802.1ad topology, advanced-tunnel bridge attachment and hardware switching/offload are incomplete or absent. Wireless, cellular and vendor switch-chip management are not implemented. |
| Address services | No downstream-router DHCPv6 IA_PD server, configurable stateful IPv6 pool/DUID reservation model, arbitrary DHCP options or DHCP RADIUS policy. IPv6 relay interoperability needs its own peer test. |
| Inspection | No universal transparent TLS interception, HTTP/3 decryption, passive/mirror IDS mode, decrypted-proxy Suricata path, request/upload AV, mail/file gateway AV, DLP or detonation sandbox. Explicit splice/bypass paths remain uninspected. |
| Proxy/cache | Mandatory complete-object AV and Squid object caching cannot be enabled together in this profile. Redis is bounded metadata and does not skip scans. Proxy user authentication, PAC/WPAD and cache-peer controls are absent. |
| Identity/operations | Full RBAC/MFA/AAA, RADIUS/802.1X/captive portal, SNMP, NetFlow/IPFIX, DDNS, UPnP/NAT-PMP and general interactive diagnostic/scripting workflows are absent. |
| AI | No automatic model-weight training, generated executable mitigation deployment, comprehensive poisoning/efficacy evaluation, provider consensus/fallback or hard real-time model latency guarantee. |
| HA and assurance | No complete application-state/configuration replication, quorum/fencing, demonstrated lossless continuous-flow failover, Secure Boot/TPM chain, dm-verity, representative hardware scale/latency or power-loss certification. |
| Build/release | The newest source and service changes require matching complete gates. A new full Buildroot userland build is blocked by the absent download closure and available resources; the engineering engine image is separately identified. |

The detailed sections give the supported alternatives and exact boundaries. This table is a decision aid, not a substitute for the complete inventory below.
