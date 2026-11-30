# AEGIS feature, service and protocol audit

**Engineering assessment dated 25 November 2026.** This report inventories the implemented AEGIS source, compares the supplied RouterOS package metadata with that source, records the changes made during the audit, and separates completed evidence from outstanding qualification. It is not a production-release certificate.

## Executive finding

AEGIS has native implementations for its central firewall, geographic filtering, QoS, routed inspection, explicit TLS-inspecting proxy, held-download antivirus, bounded AI containment, and immutable appliance lifecycle. The source generates and owns native configuration, validates policy, observes selected native resources, stages guarded changes, and has substantial preserved guest-level evidence.

**It is not yet accurate to describe AEGIS as a fully qualified, comprehensive RouterOS-class enterprise UTM.** The audit found protocol omissions, incomplete advanced controls, observation limits, a historical Squid reload failure, and a separate failed UTM confirmation on the source17 engineering12 image. The final evidence chapter states which matching checks have completed for the changed source and which qualification remains outstanding.

The most important changes already preserved in checkpoint15 are separate DHCPv4 and DHCPv6 engine/configuration/status paths; independent retained enable switches for DHCPv4, DHCPv6 and router advertisements; automatic IPv6 DNS advertisement tied to the correct enabled LAN resolver; explicit optional-service controls and accurate effective-state labels; default-off antivirus signature scheduling; a useful replacement for the previously inert certificate-days option; a correction to HA-over-WireGuard validation; and a core-service recovery budget that survives controller restarts. The service chapter explains what those changes do and their limits.

The implemented AI is an evidence-driven coordinator with bounded live enforcement. A local response path and asynchronous model workers submit typed proposals through deterministic authorization. This can adapt containment to corroborated observations and operator feedback. It does not train itself into a new malware detector, deploy arbitrary generated code, inspect every packet through a model, or establish a guarantee against every emerging exploit.

## Continuation: preservation and corrected controls

The continuation recovered checkpoint15 and verified all 5,019 recorded files against its checksum manifest. All 343 prior frozen source inputs matched. The original archive and historical evidence remain preserved. Implementation, browser-test, controller and audit changes are recorded separately, and two portable image-derivation files were added. The preliminary preservation comparison after the source18 correction found all 5,019 original paths present: 5,006 retain identical content, size and permissions, and 13 have explicitly reviewed intentional content changes. No original permission changed, and all 345 frozen source18 inputs matched their recorded contents, sizes, permissions and nanosecond timestamps. This receipt binds the inspected snapshot and the retained qualified source17 controller; it does not claim completed source18 build or test qualification. See the [preliminary preservation result](validation/m06-continuation16/preservation-source18-preliminary/review-preliminary/PRESERVATION-RESULT.json), [complete original-file comparison](validation/m06-continuation16/preservation-source18-preliminary/review-preliminary/ORIGINAL-FILE-COMPARISON.json), and [explicit change list](validation/m06-continuation16/preservation-source18-preliminary/review-preliminary/INTENTIONAL-CHANGE-ALLOWLIST.json).

Two confirmed defects were corrected. First, the unified service page had discarded unexpected DNS/DHCP listener warnings and omitted enabled WireGuard/tunnel/VRF interface rows. It now preserves those warnings, lists retained disabled entries, and distinguishes owned interface presence from process, protocol or peer health. Second, a full 128-reference AI credential history could admit a provider that could not subsequently be retired. The corrected admission rule reserves room for configured but unset references, counts shared references once, and retains all removal markers. The same rule now rejects an authenticated encrypted backup that would recreate the overcommitted state before export, inspection, staging or pre-swap restore validation succeeds.

The continuation also adds a portable engineering-image derivation path. It requires a complete source result independently checked against the frozen Cargo target inventory, preserves the old native dependency closure, and permits only the controller, S40 service launcher and release-identity files to differ inside the immutable root. This is an explicit engineering derivation, not a complete Buildroot rebuild or a production-release claim.

The completed source17 gate passed 664 Rust tests across all 40 targets, with zero failures and 20 native registrations explicitly deferred. Its DOM/API matrix passed 270 assertions across four suites. The matching Python gate passed 155 registered tests, 219 namespace guard cases and four SquashFS metadata checks. Each gate rechecked all 345 frozen inputs unchanged. The 14 service-rendering assertions are included in the DOM total, and the 17 image-builder guards are included in the Python total; they are not added a second time. A subsequent native UTM failure led to the separate source18 scheduling correction. Its qualification status and the exact-image native and installed results are reported below.

A material audit-scope omission was also discovered: the supplied 128 MiB installer image contains 15 distinct NPK containers, including the same system package previously examined. The fourteen other containers are now explicitly inventoried and assessed in the supplemental installer-package chapter. Package presence and program-path counts are not equivalent to implemented AEGIS features.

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

Both separately uploaded RouterOS NPK files were read and hashed in full. They contain the same 20,709,974 bytes and SHA-256 `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2`. This is **one distinct externally uploaded system package**, labeled RouterOS 7.24/stable/i386, available through two uploads. Its nine internal bundle trees are not nine separately supplied NPK files. The installer image is a separate supplied artifact and contains fourteen additional distinct NPK containers beyond this system package; the supplemental chapter extends the earlier system-only scope.

The bounded metadata inspector reproduced the earlier inventory byte for byte: 13 container records and 893 filesystem entries, including 276 directories, 35 symbolic links and 582 regular files. The selected SquashFS metadata identifies version 4, XZ compression and a 262,144-byte block size. A separate program-path index records all 101 regular/symlink entries under the observed `nova/bin` trees. The complete inventory and opaque names remain in the evidence; unknown proprietary roles are not silently equated with AEGIS features.

No vendor executable was run, mounted as a product filesystem, imported into AEGIS, or used as an implementation. Static package identity is established by hashes, not by vendor-signature authentication. Selected user programs and kernel-module metadata also show different ELF classes, so those observations cannot establish cross-platform compatibility or a bootable architecture claim.

The [preserved package review recorded on 25 November 2026](validation/m06-routeros-supplied-package-audit/INDEX.json) describes the official MikroTik manual as version 7.26. That recorded documentation serves only as a supplementary public catalog and terminology check. The features and architecture exceptions described there are not evidence that every such feature was enabled, licensed, or included in the supplied 7.24 package. The report therefore separates the supplied inventory, the recorded public documentation, and AEGIS source evidence.

Primary local evidence: [supplied-file identity](validation/m06-routeros-supplied-package-audit/IDENTITY.json), [static reproduction](validation/m06-routeros-supplied-package-audit/REPRODUCTION.json), [complete inventory](validation/m06-routeros-supplied-package-audit/reproduced-inventory.json), [program path index](validation/m06-routeros-supplied-package-audit/PROGRAM-PATHS.json), and [57-row scoped capability matrix](validation/m06-routeros-supplied-package-audit/CAPABILITIES.json). Supplementary primary vendor references: [software specifications](https://manual.mikrotik.com/docs/getting-started/software-specifications/), [architecture-specific support](https://manual.mikrotik.com/docs/getting-started/software-specifications/feature-support-based-on-architecture/), [DHCPv6 server](https://manual.mikrotik.com/docs/network-management/dhcp/dhcpv6-server/), and [package management reference](https://manual.mikrotik.com/docs/cli-reference/system/package/).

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

## Service controls, defaults and current implementation changes

This audit treats **configured**, **enabled**, **running**, and **responding correctly** as separate facts. A saved configuration is not an instruction to start every optional daemon. An enabled flag is desired state. A matching owned process and its sockets are observed state. Protocol transactions, peer authentication and convergence require their own tests or observations.

### Core initial setup and optional services

The factory policy supplies a basic routed LAN: a protected management plane, IPv4 WAN DHCP, a LAN address, LAN DNS, DHCPv4, a LAN-to-WAN rule and IPv4 masquerade. The firewall and controller infrastructure are core components. The optional UTM, VPN, routing, HA and operational daemons start only when their effective configuration enables them. The DHCP migration retains existing enabled pool/row intent. One deliberate access-control exception is separate: an older SSH-on flag without the required typed SSH configuration is migrated to disabled until properly configured.

| Service or component | Factory intent | Control and retained configuration | Observation boundary |
| --- | --- | --- | --- |
| Firewall, controller and guarded network owner | Core, active | Protected baseline plus individual enabled user rules; supervised network transactions | Native apply/health and controller state; a generated rules preview is not continuous kernel drift attestation |
| HTTPS management and local setup console | Core, active on authorized management scope | Management interface and source restrictions; credential rotation | Listener and protected frontend/controller health; one administrator authority |
| IPv4 WAN address client | Enabled on the example WAN | Per-interface mode, identity, address and fallback controls | Lease/address/route observations; no general ISP compatibility guarantee |
| Router DNS client | Enabled through default DNS intent | Independent router-client switch and upstream policy | Dedicated system resolver when required, separate from LAN serving intent |
| LAN DNS server | Enabled for the example LAN | DNS server switch, interfaces, upstreams, records and forwarding zones | Exact owned process and DNS listeners; does not borrow a DHCP listener to claim DNS is running |
| DHCPv4 server | Explicitly enabled for the example LAN | Independent master switch; retained pools, reservations, lease settings and options | Separate DHCPv4 service state and owned UDP/67 observation |
| DHCPv6 server | Explicitly disabled | Independent master switch; retained per-interface stateless/stateful configuration | Separate engine, configuration, PID, IPv6 lease file and owned UDP/547 observation |
| IPv6 router advertisements | Explicitly disabled | Independent RA master switch, retained interface modes, intervals and lifetimes | Owned engine/configuration and ICMPv6 socket observation; this alone does not prove an advertisement was transmitted |
| DHCPv4 and DHCPv6 relays | None configured | Each relay entry has enabled state and retained interface/server settings | Separate relay status; a relay socket cannot make a disabled local server appear running |
| DHCPv6 prefix delegation client | None configured | Per-client enabled state, uplink, IAID and downstream subnet choices | Owned client and delegated-prefix artifacts; not a downstream IA_PD server |
| DNSSEC validation | Disabled | Explicit DNSSEC switch and packaged trust-anchor configuration | Native validating-resolver tests; not inferred from a DNS process being alive |
| Routed Suricata IDS/IPS | Disabled | Inspection switch, selected interfaces, queue and explicit fail-open policy | Sensor ownership, generation, telemetry freshness and packet tests |
| Geographic policy | Disabled; all countries geographically allowed | Master and scope switches; imported data and country selection retained | Dataset/recovery status and separately tested nft enforcement |
| QoS | Disabled | Master switch, retained links/classes/classifiers and per-classifier enabled state | Native qdisc/class/filter and VLAN-map observation |
| Squid explicit proxy | Disabled | UTM master switch; listener, client scopes and ports retained | Exact owned process and acknowledged listener/reload state |
| TLS inspection | Disabled | Independent nested TLS switch and splice exceptions; explicit CA provisioning | CA/configuration status and strict TLS native transactions |
| Download antivirus / local ICAP broker | Effective state disabled with UTM off | AV preference defaults on within an explicitly enabled UTM; independent AV switch and limits | Separate native scanner and broker health; clean scan required before delivery when enabled |
| Automatic antivirus signature updater | Disabled | Explicit automatic-updates switch and 1–50 checks/day; manual update remains separate | Owned updater status and request/completion state; a wake request is not a successful update |
| Squid HTTP object cache | Disabled | Independent switch and memory/disk/object budgets | Supported when mandatory complete-object AV is disabled; not an unchecked AV bypass |
| Redis verdict metadata | Disabled | Independent switch, memory and TTL | Protected Unix socket only; metadata never skips a mandatory scan |
| NTP/NTS time service | Disabled | Enabled switch, selected servers, NTS requirement/trust and optional serving networks | Owned chrony process plus tracking observation; no synchronization claim from configuration alone |
| WireGuard | None configured | Per-interface enabled state, keys/references, addresses, peers and routes | Owned link/configuration; complete handshake/peer-health dashboard is absent |
| GRE/GRETAP/IPIP/SIT/VXLAN | None configured | Per-tunnel enabled state, parent, endpoints, MTU, key/VNI and applicable port | Owned native link readback; supported construction does not imply every routed/bridged deployment |
| VRFs | None configured | Per-VRF enabled state, table and membership | Device/membership support; complete per-VRF route and daemon policy is absent |
| BGP/OSPF routing | Disabled | Master switch, retained router ID, AS, peers, prefix policies and OSPF interfaces | Owned daemon state; detailed peer convergence and policy controls remain limited |
| VRRP and conntrack state synchronization | Disabled | HA switch, VIP/election and optional synchronization settings | Native bounded peer tests; no application-state HA or quorum/fencing guarantee |
| Remote audit forwarding | Disabled | Enabled switch, TLS destination/identity/trust retained | Reliable local queue and actual TLS delivery tests |
| Managed SSH/SFTP | Disabled | Explicit enable, scoped management binding, keys, optional rotated password and limits | Owned process/cgroup and actual authentication/session tests |
| AI automatic enforcement | Observe mode initially | Observe/Assist/Defend/Autonomous modes, freeze and bounded proposal authority | Fresh native evidence and validated actions; configured models do not imply automatic enforcement |

Source: [factory policy and DNS/DHCP compilers](../src/policy.rs), [operational schemas and lifecycle](../src/advanced.rs), [UTM dependencies](../src/utm.rs), [service observation](../src/services.rs), [owned family-engine observation](../src/services/native.rs), [SSH](../src/ssh.rs), and [appliance startup](../appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis).

The schema correction also makes a missing `enabled` flag default to false for new relay, IPv6-LAN, prefix-delegation, WireGuard, tunnel and VRF rows. This extends default-off behavior to direct API/JSON configuration, not only the UI examples. Existing typed snapshots serialize their row flags explicitly, so saved true/false choices remain intact. NTS authentication and passive-OSPF defaults stay true because they are safety preferences inside a separately enabled service. Handwritten new configurations must explicitly enable the desired rows.

### DHCPv4 and DHCPv6 separation

The previous shared-family compiler/startup design has been replaced by distinct managed family engines. The core DNS/DHCPv4 process uses `/run/aegis/dnsmasq.conf`, its own PID file and persistent IPv4 leases. The new IPv6 service process uses `/run/aegis/dhcpv6.conf`, a different PID file and persistent `leases6`; it has `port=0`, no resolver use, and no DHCPv4 serving directive. The DNS-only system resolver remains a separate role when LAN DNS is disabled but the appliance still needs name resolution. DNS and DHCPv4 may share the core engine; DHCPv4 and DHCPv6 no longer share that engine.

The public configuration has separate `dhcpv4_enabled`, `advanced.dhcpv6_enabled` and `advanced.router_advertisements_enabled` controls. A disable operation retains pools, reservations and IPv6 rows. New factory state explicitly enables only basic DHCPv4 and disables DHCPv6/RA. Missing flags in an older stored policy retain that policy's prior enabled-pool/row intent; the console normalizes that intent before editing rather than unexpectedly stopping an existing installation. Newly created console examples and IPv6 entries start disabled. Older Advanced API mutations that omit the two new master flags preserve the current effective switches; stored legacy deserialization remains a separate compatibility path. The guided, section-JSON and full-JSON editors also preserve those switches before submitting a changed row.

The IPv6 per-interface configuration supports SLAAC, stateless DHCPv6 information and stateful IA_NA address assignment, with lease time, RA interval, router lifetime and DNS server options. When DHCPv6 is off and RA is on, retained stateful/stateless rows become **RA-only SLAAC**. The UI warns about that effective behavior, and status exposes configured and effective modes. Disable both switches to stop these managed sources of IPv6 autoconfiguration. A disabled service does not revoke client addresses already obtained or suppress a different router's advertisements.

The DNS interaction required an additional correction. The pinned dnsmasq source suppresses its implicit DHCPv6 DNS and RA RDNSS defaults when its own DNS port is zero. After process separation, an empty DNS list therefore stopped inheriting the core LAN resolver. The compiler now explicitly selects the actual same-interface link-local resolver only when core LAN DNS is enabled and configured to listen there. With LAN DNS disabled or that interface excluded, no automatic DNS address is emitted. Explicit saved DNS lists remain unchanged, and the independent IPv6 process still has no DNS listener. The UI and operator guide explain the empty-list rule. The exact pinned source, Debian patch review, correction and matching qualification are recorded separately. [Evidence: DNS source review](validation/m06-dhcpv6-default-dns-source-review/RESULTS.json); [independent correction review](validation/m06-dhcpv6-default-dns-source-review/proposal-review/INDEPENDENT-REVIEW.json).

DHCPv6 status exposes its own leases, interfaces, engine/process state, listening observation and effective modes. It explicitly discloses two limits: there is no downstream-router IA_PD server, and the separate IPv6 lease file does not automatically populate dynamic names into the core DNS engine. Prefix delegation from an upstream provider to local downstream /64 networks is a different, implemented client feature.

Source: [independent-service audit](validation/m06-independent-dhcp-audit/AUDIT.md), [family source tests](../tests/services_independent.rs), [new native family controls](../tests/native_advanced_services.rs), [DHCP UI](../web/app.js), and [unified service view](../web/security-ui.js).

### Status and lifecycle semantics

The new service view exposes retained configuration, eligible enabled interface entries, master enable intent, observed running state, listening state when meaningful, interfaces, PID and detail. Retained disabled IPv6 or relay rows still count as configured. A master-on service with only disabled rows reports `no_enabled_interfaces`, distinct from missing configuration. Laboratory mode reports `not_observed` rather than fabricating a live daemon. Disabled service intent remains visible; an unexpectedly owned running process or listener is reported as an inconsistency. Relay, local server and DNS roles are represented separately even when a native process implements more than one role.

There is one retention/status boundary: disabling the DHCPv4 master leaves its pools in the service policy and preserves `configured=true`. Disabling an interface's DHCP-server preference or suppressing a pool because of an upstream lease can instead move the custom pool into the network manager's separate retained cache. With no remaining service-policy pool, `/api/services` can then report `not_configured`; the `retained_dhcp` field in `/api/network` and the DHCP page's inactive-pool panel still expose the saved scope. Re-enabling a compatible static/fallback interface restores it. The unified role count does not include this separate cache. The interface-retention test covers restoration after reopening the stored state; it does not assert the unified status at this boundary. [Source: `tests/services_independent.rs::interface_disable_keeps_custom_pool_for_reenable_after_restart`, `src/services.rs::status`, and `web/app.js` retained-pool display.]

Live family observation checks the managed executable, process name, effective identity, network namespace, start identity, fixed command-line arguments, exact compiled configuration and sockets owned by that process. It rechecks identity and inputs across observation, and returns unknown or stopped when it cannot establish them. DNS requires stable owned UDP and listening TCP port-53 sockets; DHCP families require their respective UDP/67 or UDP/547 socket. These observations do not independently prove every configured local-address/interface binding, a successful query or DHCP exchange, or full protocol conformance. RA raw-socket observation likewise does not prove transmission.

Configuration changes still use the supervised network transaction with confirmation and rollback. A service toggle can restart the core management/network group; zero-disruption individual daemon hot reload is not claimed. The same family-health predicate participates in configuration confirmation, update/restore health and recovery. Automatic core recovery keeps its bounded retry allowance across actuator restarts in a private boot-bound ledger reserved before requesting a restart. In-process check/recovery windows also use monotonic time. These changes correct the reset and wall-clock-adjustment problems identified during the audit; their matching test results are recorded separately.

The final qualification section binds test results to the exact source and image. Prepared tests, static inspection and historical passes are not labeled as a new native pass.

### Additional defects corrected by this audit

The console previously showed nested AV, TLS, Redis and direct-web settings as active even when the UTM master was disabled. Effective labels now include the master dependency, and decrypted-content coverage additionally requires TLS inspection. The DNS page uses DNS-specific status instead of treating a shared engine as proof of DNS service. Inspection selection now includes configured enabled managed WireGuard/tunnel interfaces. QoS editor limits match backend limits, and the mangle mark editor accepts the full unsigned 32-bit field.

The accepted but unused TLS certificate-days setting is now an honest **default for a future inspection-CA generation request**, with the legacy field accepted as an input alias. It does not silently rotate the current CA or cap the lifetime of generated origin certificates. Antivirus signature scheduling now has an explicit default-off switch independent of AV scanning. The HA configuration validator now admits a properly configured managed WireGuard synchronization link, matching the documented encrypted-sync configuration without admitting arbitrary unmanaged interfaces.

Source changes and their new source/DOM/native cases are preserved with the audit. These corrections improve actual service behavior and reporting; they do not fill every protocol and enterprise gap listed elsewhere in this report.

The current [operator service guide](SERVICE-CONTROLS-0.6.md) collects the family controls, effective-mode matrix, status definitions and remaining shared-master limits. Public architecture guidance was also corrected where older text still described removed behavior; the original version-specific validation records remain unchanged. The complete workflow review additionally exposed and corrected a CA-generation mutex re-entry. Its default preference is now read through the already-locked policy inside the same guarded administrative operation. A bounded actual-API regression generates real certificates for both the saved default and an explicit override, while preserving authentication, pending-change and active-UTM refusals. The exact focused and complete qualification results are recorded in the final evidence chapter.

## Security, traffic policy and UTM feature audit

This chapter audits the AEGIS source and preserved evidence on 25 November 2026. It covers firewall rules, country policy, queues and packet tags, routed inspection, the explicit web proxy, TLS inspection, antivirus and caching. The other chapters cover routing, VPN configuration, DHCP, time, HA, management and the complete supplied-package inventory.

**AEGIS implements substantial native enforcement, but the evidence does not establish comprehensive RouterOS parity, universal content inspection, or a finished qualification of the newest source.** The image10 product-supervisor test failed at an asynchronous Squid reload/listener boundary. The source17 engineering12 attempt then failed earlier, during its first UTM policy confirmation, before that reload boundary could receive whole-product acceptance. The source contains the reload correction and the separate source18 scheduling correction; their matching supervisor, full UTM and coexistence acceptance is tracked in the [source18 acceptance section](#source18-control-scheduling-correction-and-acceptance-status). Successful image10 component tests remain evidence for their exact historical inputs.

The audit distinguishes four things throughout: a typed configuration field; its actual compiler/lifecycle implementation; a management control or observation; and a completed native test. A shipped executable or a protocol number in a firewall menu is not proof of a managed service or protocol conformance. The companion `BINDINGS.json` records the inspected files and preserved reports. It is a snapshot, not a promise that concurrently edited UI/DHCP files remain unchanged afterward.

### 1. Defaults and independent controls

The factory policy is a protected router baseline. Input and forwarded traffic default to drop; output defaults to accept. A single IPv4 LAN-to-WAN forwarding rule and IPv4 masquerade rule are enabled. The example LAN is `192.168.50.1/24`; WAN uses DHCP. This baseline is not a claim that every installation must use those addresses. The essential firewall is always present, rather than an optional listener service. [Source: `src/policy.rs`, `Policy::example`, `compile_nft`.]

| Feature | Default intent | Independent control and retained settings | Actual dependency / observation |
| --- | --- | --- | --- |
| Basic input/forward/output filter | Essential baseline on; one LAN forwarding rule enabled | Every user rule has `enabled`; add/edit/reorder/remove through policy/API/UI | Kernel nftables; protected rules are not user-disableable. API firewall view is a compiled preview, not live per-rule readback. |
| Granular filter | No rules; new typed rule disabled | Per-rule `enabled`, order, matches, diagnostics and verdict; guided common fields plus full typed options | Shares protected base chains; accepted forwarded packets still traverse enabled IPS. |
| IPv4 NAT | Example masquerade enabled | Per-entry enable/disable without deleting translation settings | Separate source/destination NAT chains; conntrack dependent. |
| Raw / mangle | Empty | Per-entry enable/disable | NOTRACK is rejected with any active NAT. |
| FTP/TFTP/SIP conntrack helpers | Empty | Per-entry enable/disable with explicit client/server/interface scope | Helpers support related flows; they are not FTP, TFTP or SIP application servers. |
| Country policy | Disabled; no blocked countries; unknown addresses allowed | Master switch; per-scope switch; retain imported datasets and country choices while off | Dedicated nft table; selected countries never grant ordinary firewall access. |
| QoS | Disabled; no links/classes/classifiers | Master switch and classifier `enabled`; link/class/VLAN-map removal currently substitutes for independent retained disable | HTB/FQ-CoDel and IFB; native queue observations are returned. No per-link/class/map enable flag currently exists. |
| Routed IDS/IPS | Disabled; fail-open false; queue 0, LAN selected | `ips.enabled`, interfaces, queue number and explicit fail-open | One Suricata NFQUEUE path. Alert-only signatures are possible, but there is no separate passive/mirror IDS service mode. |
| UTM explicit proxy | Disabled; loopback:3128 preset | Master `utm.enabled`; listener, clients, ports and limits retained | Squid starts only under the master switch. |
| TLS bump | Disabled | `proxy.tls.enabled`, splice exceptions and additive origin CA roots | Requires the proxy, an inspection CA and managed clients that trust it. |
| Direct web / QUIC restriction | Nested preset true; ineffective while UTM is off | `proxy.enforce_proxy` | Applies only to selected client networks and specified web ports; it is not a universal VPN/tunnel egress block. |
| Antivirus | Nested preset true; ineffective while UTM is off | `antivirus.enabled` and bounded scan settings | ClamAV and the authenticated local ICAP broker run together. Their independent availability is observed; ICAP is not offered as a public service. |
| Automatic signature updates | **New audited source defaults false** | `automatic_updates`, retained `update_checks_per_day` 1–50, default 12 | FreshClam starts only with UTM+AV+automatic updates enabled. Manual update/bootstrap remains an explicit separate operation. The preceding image implicitly started FreshClam with AV; this new control awaits qualification. |
| HTTP object cache | Disabled | Independent cache switch and budgets | Mutually exclusive with mandatory complete-object AV in this profile. |
| Redis verdict metadata | Disabled | Independent switch, memory and lifetime | Unix socket only; disposable metadata. It never authorizes skipping a mandatory scan. |
| Inspection CA | Not provisioned automatically | Explicit generate/import/public-export operations; UTM must be disabled and confirmed before rotation | Private identity is protected and included in encrypted backup; current and generated leaf validity are separate concepts. |

Source locations: `src/policy.rs`; `src/granular_firewall.rs`; `src/geo.rs`; `src/qos.rs`; `src/utm.rs::enabled_service_names`, `service_plan`, `status`; `src/extensions.rs::services_degraded`; `web/app.js`; `web/security-ui.js`. The nested AV/enforce-proxy defaults do not start services or alter forwarding when `utm.enabled=false`.

### 2. Firewall and packet classification

#### Base filter, address lists, raw and NAT

The basic filter has input, forward and output chains; accept, drop and reject verdicts; IPv4, IPv6 or inferred dual-family selectors; source/destination host or CIDR or named address list; ingress/egress interface; source/destination ports and inclusive ranges; connection state; per-rule logging; and enabled/disabled state. There are up to 64 individual ports and 32 nonoverlapping ranges per direction. Port matching requires TCP, UDP or SCTP. The five states are new, established, related, invalid and untracked. A combined 2048-rule budget covers basic filter, raw, mangle and NAT. There are at most 128 named lists and 16384 total address-list entries. [Source: `src/policy.rs::Rule`, `AddressList`, `Policy::validate`, `matcher`, `emit_rule`.]

The basic protocol selector supports any, TCP, UDP, SCTP, UDP-Lite, ICMP, IPv6-ICMP, IGMP, GRE, ESP, AH, IP-in-IP, IPv6 encapsulation, OSPF, PIM and VRRP. Family checks are explicit; a named protocol match only identifies packets. It does not establish an IPsec implementation, a multicast routing daemon, a PPP server, or any other application service. The granular rule schema additionally exposes an explicit 8-bit IP protocol number. [Source: `src/policy.rs::effective_family`, `matcher`; `src/granular_firewall.rs::Protocol`.]

NAT supports IPv4 masquerade, fixed source NAT, fixed destination NAT/port forwarding and local redirect. Selectors use literal IPv4 networks rather than address-list references. Port translation is TCP/UDP only and uses optional single destination/translated ports. Masquerade requires an outgoing interface. DNAT/redirect use ingress selectors; SNAT/masquerade use egress selectors. Redirect is constrained to a configured non-WAN ingress and cannot target protected management ports. There is no typed NAT66, NPTv6, NAT64, NETMAP, translation-address pool, load-balancing NAT policy, translated port range, or automatic UPnP mapping service. [Source: `src/policy.rs::NatRule`, NAT validation and compiler.]

Raw rules implement scoped prerouting drop and NOTRACK. They can match family, interface, source, destination and supported protocol. The current validator conservatively refuses any enabled NOTRACK rule while any NAT rule is enabled; it does not analyze whether their address scopes are disjoint. Mangle rules support prerouting, forward, output and postrouting packet marks, DSCP rewriting and fixed TCP MSS values. DSCP is 0–63 with a concrete family; MSS requires TCP and 536–65535. There is no route-MTU-derived MSS clamp setting. [Source: `src/policy.rs::RawRule`, `MangleRule`, validation and `compile_nft`.]

Explicit helper assignment is available for FTP/TCP, TFTP/UDP and SIP/TCP or UDP in IPv4 or IPv6. At most 32 helpers are accepted. Each requires a known ingress, a non-default client source network, a specific unicast server address outside that client network and a nonzero port. Related-return rules are scoped to that declared pair. There are no managed H.323, PPTP, IRC, RTSP or other helper controls in this schema. [Source: `src/policy.rs::ServicePort`.]

#### Granular filter fields

The independent granular list has a 1024-rule limit and runs before basic user filters and established-flow acceptance, after protected management and autonomous containment. Rule defaults are disabled, forward, drop, family any and protocol any. All typed fields remain available through the complete-configuration editor; the guided dialog exposes the most common subset. [Source: `src/granular_firewall.rs::Rule`, `validate`, `emit`; `web/security-ui.js::granularDialog`.]

| Area | Supported granular options |
| --- | --- |
| Address / interface / port | Source/destination host, network or named list; independent negation; interface sets and negation; TCP/UDP/SCTP port ranges and negation; protocol or numeric protocol and negation. |
| Connection tracking | Five connection states and negation; status mask/value using expected, seen-reply, assured, confirmed, SNAT, DNAT and dying; original/reply direction; conntrack zone; packet and connection mark mask/value comparisons. |
| Header fields | TCP FIN/SYN/RST/PSH/ACK/URG/ECN/CWR mask/value; ICMP type and code sets; DSCP, ECN, hop-limit/TTL and packet-length ranges; appropriate negation. Concrete family is required for family-specific header edits. |
| Connection volume | Packet and byte ranges, optionally original/reply direction. The appliance enables conntrack accounting before forwarding; flows created before accounting would not retroactively acquire historic counters. |
| Admission limits | Packet or byte rate with burst, second/minute/hour/day units and over/under predicate; per-rule or per-source scope; connection-count admission limits. Per-source guards require concrete family, over-limit drop/reject and bounded source capacity. |
| Verdicts | Accept, drop, reject or continue; reject modes default, TCP reset, no-route, host-unreachable, port-unreachable and administratively prohibited, subject to protocol validation. |
| Tags / rewrites | Masked packet mark assignment; masked connection mark assignment; masked copy between packet/connection marks; DSCP, ECN and packet-priority assignment. |
| Diagnostics | Kernel log levels error/warning/notice/info/debug; independent log rate/burst; optional NFLOG group, snap length and queue threshold; independent bounded nft trace marking. |

Per-source admission sets total at most 131072 entries across the policy. Their failure to admit another source blocks rather than creating a new unmetered allowance. A rate may be at most 1000000 packets per unit/burst, or 1073741824 bytes per unit with 67108864-byte burst. Connection limits are 1–1000000. Per-source rate refill life is bounded to seven days; source-rate and source-connection limits use separate ordered rules. Logging is 1–100 events/s with burst 1–1000; trace 1–10/s with burst 1–100. NFLOG requires a nonzero group, 1–256-byte snap length and 1–64 queue threshold. [Source: `src/granular_firewall.rs::validate`, source-capacity helpers and emitted guard chains.]

Logging/trace limits are separate from the rule's enforcement branch, so exhausting the diagnostic budget cannot disable a blocking verdict. Dynamic masked mark copying is lowered to kernel-compatible operations for the qualified 6.12 kernel. Enabled QoS reserves mark bits 16–27 (`0x0fff0000`); overlapping granular assignments/copies are refused, while ordinary mangle writes preserve those bits. These are actual packet/connection tags, not arbitrary application identity labels. [Source: `src/granular_firewall.rs::emit_objects`, mark emission; `src/qos.rs::QOS_MARK_MASK`; image10 native granular mark-copy report.]

Not present as first-class firewall options: per-rule calendar/time schedules, DNS-derived dynamic address lists, application/category identity, HTTP URL regular-expression filtering in the kernel, source-MAC/ether-type/802.1Q matching in this inet rule schema, RouterOS jump-chain language compatibility, FastTrack/hardware flow offload, packet modification of arbitrary headers/payloads, transparent authenticated user matching, or a built-in NFLOG/nft-trace capture viewer. Emitting NFLOG or trace marks does not establish a managed consumer, retention policy or UI for their packet events. Core connection telemetry and the Suricata alert stream are separate facilities.

#### Enforcement order and management boundary

The compiler protects authorized management traffic in raw and destination-NAT paths as well as the main filter; prevents arbitrary later accepts from admitting unauthorized management sources; preserves authorized response traffic; and blocks proxy-UID connections to local SSH/HTTPS management destinations. Country drops occur in separate priority -20 input/forward/output hooks. Proxy direct-web restrictions and autonomous host containment precede established-flow acceptance. Granular rules precede basic rules. Suricata's selected forward NFQUEUE hook is priority 10, after normal filter acceptance, so a normal accept does not bypass enabled routed inspection. [Source: `src/policy.rs::compile_nft`; `src/geo.rs::compile_databases`; image10 management and routed IPv4/IPv6 inspection receipts.]

The implementation replaces owned nft tables atomically after a native syntax check; it does not flush unrelated host tables. Policy changes use revision checks, staged confirmation and rollback. A configuration preview and a successful native apply are useful but are not continuous per-rule attestation: `/api/firewall` currently returns recompiled desired rules and the live-mode boolean, rather than `nft list` counters or a current configuration-drift digest. [Source: `src/runtime.rs::apply_nft`, `commit`, `export_nft`; `src/server.rs::firewall`.]

### 3. Country blocking and uploaded databases

The database upload is real: Aegis reads the uploaded bytes, parses, validates and stores the country ranges internally. No fixed host CSV path is used. The parser accepts IP2Location-style decimal start/end address columns followed by country code/name, with 4–32 consistent columns, optional supported header, quoted fields and UTF-8 BOM. It limits a file to 128 MiB, up to 2000000 ranges and 192 MiB compiled policy; malformed rows, overlapping/out-of-order ranges and ambiguous families are rejected. Extra columns do not become city/ASN filtering features. [Source: `src/geo.rs` parser/import; `src/server.rs::geo_import`.]

IPv4 and IPv6 datasets can be active together. The primary slot retains compatibility with single-family configurations; an additional IPv6 slot permits dual-family use. A country catalog merges names and range counts, and the global blocked-country selection applies to both families where present. Up to 512 distinct two-letter selections and 64 scopes are supported. Each scope has a stable ID, enabled bit, input/forward/output chain, inbound/outbound direction and up to 32 explicit interfaces. Input/outbound and output/inbound combinations are rejected. [Source: `src/geo.rs::GeoConfig`, `GeoScope`, `validate`, `load_bundle`.]

All countries are initially allowed by the geographic layer. The UI provides names, search, multiple selection, select/clear visible choices, block selected, allow selected and allow all, with allowed/blocked/selected-but-disabled badges. There is no separate whitelist-mode enum: to express a country allowlist, block the other represented countries and choose an appropriate unknown-address policy. The policy has explicit unknown allow/block behavior, including an uncovered address family when unknown-block is selected. A geographic allowance is never an ordinary firewall accept. [Source: `src/geo.rs::bundle_countries`, `compile_databases`; `web/security-ui.js` country page and actions.]

The WAN preset includes inbound input, inbound and outbound forward, and outbound output. Output scope matters because Squid's connection to the origin is generated by the appliance. A forward-only country policy does not cover that origin leg. The API reports configured output coverage and whether all configured WAN outputs are included, without asserting that those are every possible actual route. The uploaded original/metadata are content-addressed; up to eight stored datasets can be retained, and selected/referenced datasets cannot be casually deleted. Recovery can use the last committed compiled rules only when bound to the same policy/interfaces/management context. [Source: `src/extensions.rs::protection_coverage`, `geo_status`; `src/geo.rs` storage/recovery.]

There is no city/region/ASN UI, online Geo feed updater, country inference from TLS names, VPN-resistant geolocation, per-country traffic-rate control, automatic country policy learned from intelligence, or geographic decision lookup API. `/api/geo` observes the dataset/compiled-recovery state and configured policy, not the actual native table's present counters. Geo packet/counter behavior is established in named native tests, not by the country badge alone.

The historical capacity result used a 13,825,304-byte CSV with 284,067 rows and SHA-256 `4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428`; its [native result](validation/m06-components-kernel4/geo-capacity-run2.json) and [dataset-bound guest log](validation/m06-components-kernel4/geo-capacity-run2.guest.log) remain preserved. That original external CSV has not been recovered. The continuation uses a different provider CSV: 14,072,081 bytes, 288,385 rows and SHA-256 `9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714`. Its [identity receipt](validation/m06-continuation16/environment-recovery/CURRENT-GEO-DATASET.json) and [derived capacity profile](validation/m06-continuation16/geo-current-dataset-capacity/PROFILE.json) identify the new input explicitly; they do not reproduce the historical dataset or inherit its native pass, and no dataset freshness date is asserted. New capacity and installed results must remain bound to the CSV actually used.

A bounded read-only [search of nine archived diagnostic ISOs](validation/m06-continuation16/original-geo-archive-recovery/inspection/RESULTS.json) did not find the original CSV as a listed file. The original archive remained unchanged; the search does not establish absence from other historical artifacts. This recovery finding is separate from product or packet qualification.

### 4. Queues, fairness and packet tags

AEGIS implements Linux HTB class hierarchies with FQ-CoDel leaves, in both egress and ingress directions. Ingress uses owned IFB redirection and native TC flower/actions; egress classification uses the owned nft QoS table at postrouting priority -140. The first matching classifier selects a class; otherwise the link's default leaf class is selected. Actual native observation normalizes configuration without treating increasing traffic counters as ownership drift. Unknown preexisting root qdiscs/resources are not silently adopted. [Source: `src/qos.rs::plan`, `compile_nft`, ingress actions, `apply`, `healthy`, `status`.]

| Setting | Supported range / semantics |
| --- | --- |
| Links | Up to 16; interface, ingress/egress direction, 1–100000000 kbit/s bandwidth, default leaf class. |
| Classes | Up to 256 per link; ID 2–4095; optional parent; rate/ceiling within link and ancestor bounds; priority 0–7; parent cycle and child-guarantee validation. |
| HTB tuning | Burst 1600–16777216 bytes; quantum 256–65536 bytes. This burst is an HTB byte bucket, not RouterOS average/threshold/time burst semantics. |
| FQ-CoDel | Packet limit 16–1000000; memory 65536–268435456 bytes; flows 16–65536; target 1–1000 ms; interval between target and 10000 ms; ECN switch. Defaults: 4096 packets, 4 MiB, 1024 flows, 5 ms/100 ms, ECN on. |
| Classifier | Up to 1024; enabled bit; interface/direction; any/IPv4/IPv6; source/destination canonical CIDR; any/TCP/UDP; optional exact source/destination port; optional DSCP match; class ID. |
| Tags | Set DSCP while preserving ECN; packet priority 0–15; optional save class to connection-mark bits 16–27 on egress. Saving records the chosen class; there is no automatic reverse-direction restoration/classification guarantee. |
| Hardware TX queue mapping | Optional egress leaf queue index below 4096 and below actual reported interface queue count. This is software `skbedit` queue selection, not NIC QoS offload or RSS configuration. |
| VLAN priority | Up to 64 interface maps: received 802.1Q/802.1ad PCP 0–7→packet priority 0–15; outgoing packet priority→PCP. Actual VLAN identity/readback is required. |

Per-class rate/ceiling, FQ-CoDel parameters, classifier tags and VLAN maps have UI/config paths. GET `/api/qos` returns native qdisc/class/filter/VLAN readback in live mode; laboratory mode explicitly returns a plan without claiming host changes. The enabled master, classifier flags and retained values are independent. A link, class or VLAN map presently lacks its own retained enable bit; deletion or master disable is required. [Source: `src/qos.rs` schemas/validator/status; `web/security-ui.js` queue dialogs.]

Not implemented as managed queue choices: CAKE, PCQ, SFQ, RED, arbitrary selectable FIFO disciplines, RouterOS Simple Queue compatibility, dynamic per-user/PPP queue creation, application-identity classifiers, classifier port ranges/list syntax, MAC/VLAN-ID classifiers, hardware shaper offload or performance guarantees. The presence of additional kernel qdisc modules does not make those product controls available. Native both-family tests prove HTB/IFB/FQ-CoDel, DSCP/ECN and selected VLAN/TX queue behavior for their fixture topology; the combined UTM test proves actual class-byte growth on its loopback-origin path, not a throughput benchmark.

### 5. Routed IDS/IPS and rule management

The routed inspection switch starts an owned, constrained Suricata process and sends selected IPv4/IPv6 forwarded packets through NFQUEUE. It is not an appliance input/output sensor, passive mirror/SPAN capture mode, or a decrypted HTTP connection between Squid and Suricata. The user chooses interfaces, a 16-bit queue number and fail-open. Fail-open defaults false; explicitly enabling it adds queue bypass when a peer is unavailable. Disabled inspection withdraws the queue path and its process through the guarded network transaction. [Source: `src/policy.rs::IpsConfig`, IPS hook compiler; `src/runtime.rs::configure_inspection`; `src/sensor.rs`; `src/services.rs::status`.]

Enabling inspection requires an activated managed ruleset, a nonempty rule file, no installed-rule drift and no pending recovery. Rules may be uploaded manually or fetched from one of up to eight enabled HTTPS sources. Fetch requires an independently supplied expected SHA-256. Source URLs cannot carry credentials/query/fragment; private-network access requires its explicit setting and optional public CA. There is no automatic assertion that an HTTPS download is a signed threat feed. A mandatory manual source remains in the source catalog. [Source: `src/detection.rs::RuleSource`, `DetectionStore`, `FetchInput`; runtime activation gate.]

Rules are bounded to 1 MiB, 10000 rules and 16 KiB per complete single-line rule, with four retained versions. Supported header actions are alert, drop, pass, reject, rejectsrc, rejectdst and rejectboth, using `->` or `<>`. Every rule requires a unique nonzero SID. The native Suricata syntax checker remains authoritative for protocol/keyword support. Operators can disable selected SIDs or classification categories, stage/validate, activate or roll back. Lua, file-backed dataset/datarep and executable extensions are refused. At least one enabled rule is required; turning off the sensor is the complete inspection-disable operation. [Source: `src/detection.rs::prepare_rules_selected`, candidate/activation lifecycle.]

The fixed sensor profile uses workers, 1024 pending packets, 64 MiB stream and 64 MiB reassembly budgets, 1 MiB stream depth, inline reassembly, HTTP parsing with 100 KiB request/response body limits, alerts and totals statistics every 10 seconds. These values are not exposed as independent GUI controls. Other native decoder defaults and installed protocol libraries do not constitute an exhaustive qualified protocol list. There is no built-in full commercial threat feed, malicious-file verdict guarantee for every Suricata decoder, or UI to tune all Suricata YAML options. [Source: `appliance/buildroot/board/x86_64/overlay/etc/aegis/suricata.yaml`.]

Detection status distinguishes active/candidate/previous versions, file drift, recovery pending, native validation, sensor hardening/current-rule observation and stale observation time. `running_current_rules` requires an owned running/hardened sensor, matching rules digest and an observation within 30 seconds. A successful parse is not detection-efficacy evidence. The source audit found that the inspection dialog did not list enabled effective VPN/tunnel interfaces. The current UI includes them, and the completed source17 DOM/API matrix exercises the served UI; actual peer and packet behavior remain separate native observations. Its old IPv4-named eligibility predicate was also removed, but that predicate alone did not prove that a valid static IPv6-only configuration was hidden: `NetworkConfig` uses static mode for its configured address list and disabled mode suppresses all L3 addresses. Independent per-family address modes remain a separate design limitation. [Source: `src/detection.rs::status`; `web/app.js::inspectionDialog`; `src/network.rs` address-mode validation/application.]

### 6. Explicit web proxy and TLS

The managed Squid profile is an explicit forward HTTP proxy, with HTTPS through CONNECT and optional SSL bump. It binds one explicit numeric unicast address, unprivileged port, 1–64 unique canonical non-default client networks, 1–16 CONNECT ports, and 1–1024 connections per client. Default loopback:3128 is not a LAN-wide open proxy. Allowed web destinations are port 80 plus the selected CONNECT ports. It denies the manager interface and other clients/destinations, removes forwarded-for information, keeps Via, disables access/store logging, and bounds request headers, response headers and timeouts. [Source: `src/utm.rs::ProxyConfig`, `validate`, `compile`; full-policy internal-listener check.]

TLS bump uses the private managed CA and the shipped certificate generator, with a 16 MiB dynamic certificate cache. It peeks at step 1, splices configured domain exceptions and bumps the remaining supported flows. Upstream certificate errors are denied; system roots stay enabled and up to 16 bounded public CA certificates may be added for private origins. Private-key material or arbitrary trust-file paths are rejected from this policy bundle. Outgoing TLS has a fixed minimum 1.2 in the compiler; cipher/protocol matrices are not individually configurable, and the actual native identity matrix does not separately certify every protocol-version/cipher combination. [Source: `src/utm.rs::compile`, public CA validation and native preflight.]

The source-built engineering Squid 6.13 carries the preserved SAN2 changes: numeric identities use OpenSSL IP SAN validation, DNS identities use DNS SAN precedence with strict ordinary wildcard behavior, bracketed IPv6 is strictly normalized at both origin verification and SNI boundaries, numeric SNI is omitted, and chain verification remains enabled. The Buildroot 7.6 profile has a separately reviewed source port; a source patch is not a completed 7.6 native qualification. Exact native source, binary, patch, helper and rotation-probe provenance remain separate from the original signed Debian package closure. [Source/evidence: `docs/validation/m06-tls-candidate10`, Squid source/override manifests and corresponding-source receipts.]

The inspected `certificate_validity_days` field was previously accepted but unused. The new source gives it an honest, explicit replacement: `ca_default_validity_days`, with the legacy name accepted as a read alias and only the new name serialized. It selects the default for a later explicit CA-generation request that omits days, 1–825; an explicit request overrides it. It does not rotate/import a CA, change the current certificate's expiry, or cap bumped-leaf lifetime. Pinned Squid copies validated-origin NotBefore/NotAfter by default; its adaptation directives can select CA dates but do not provide a day-count leaf cap. The completed source17 Rust and DOM/API gates cover the integration and its new tests; native behavior is scoped separately. [Source: `src/utm.rs::TlsConfig`, `ca_generation_days`; pinned 6.13 `src/ssl/gadgets.cc::buildCertificate`, `src/cf.data.pre` sslproxy_cert_adapt.]

Not supported as inspected proxy modes: transparent/intercept/TPROXY, SOCKS, client-user authentication/AD/LDAP/RADIUS proxy policy, PAC/WPAD hosting, ICMP parent-cache selection, configurable cache peers, WCCP, QUIC/HTTP3 decryption, arbitrary pinned applications, client-certificate/mTLS end-to-end authentication, or universal tunneling-protocol inspection. Splice exceptions are explicitly uninspected. With bump disabled, CONNECT remains encrypted and cannot receive content antivirus merely because AV is enabled. The direct-egress helper blocks selected clients' TCP 80/443/configured CONNECT ports and UDP 443; other tunnel/proxy transports and arbitrary ports still need ordinary firewall policy. [Source: finite `ProxyConfig`/`TlsConfig`, Squid compiler, firewall forwarding helper.]

The synchronous data path is deterministic: nftables, Squid ACLs, ICAP and ClamAV. AI does not inspect every packet through a model. The proxy's origin leg is host output, requiring country output scopes; the routed Suricata queue does not see decrypted proxy HTTP. `protection_coverage` exposes this distinction rather than implying a combined decrypted Suricata path.

### 7. Complete-object antivirus and archive policy

Mandatory scanning uses authenticated local ICAP 1.0 RESPMOD before caching, with previews disabled and bypass off. Aegis holds the complete response object in private bounded spool storage before releasing original bytes. It rejects incomplete/partial 206 or Content-Range responses, length disagreement, ambiguous Content-Length/Transfer-Encoding framing, malformed chunks/headers, unsupported encoding, scanner failures and deadline/size failures. Encapsulated HTTP is 1.0/1.1; identity and gzip representations are supported. Brotli, HTTP `deflate` and other content encodings are not silently treated as clean. HEAD/204/304 no-body metadata is handled separately from scanned payloads. [Source: `src/content_scan.rs` response parser, transaction, `inspect_complete`; Squid compiler.]

The broker talks to ClamAV through bounded Unix-socket VERSION/INSTREAM operations, scans the original object and every independently expanded archive member, and only Clean authorizes delivery. Structured outcomes are clean, malware, unscannable, limit-exceeded, scanner-unavailable and policy-blocked. EICAR is a harmless positive test control; passing it is not an efficacy score against all malware families. ClamAV's signatures/heuristics and parsers are valuable, but there is no blanket guarantee that every virus, worm, ransomware family, macro exploit or new attack is recognized. [Source: `src/content_scan.rs::Verdict`, `ScanResult`, native scan path.]

Default resource limits are 32 MiB original object, 128 MiB total expanded data, 12 archive levels, 4096 archive entries, 4 concurrent scans,45 seconds scan deadline,120 seconds whole transaction and 72 hours maximum signature age. Validators allow 1 KiB–256 MiB original objects, expanded size at least that original limit and at most 1 GiB, 1–32 levels, 1–100000 entries, 1–32 scans, 1–120 seconds scan time, up to 600 seconds transaction, and 1–720 hours freshness. These are delivery constraints: an over-limit object is blocked, not partially approved. Cold full-database startup is bounded to 180 seconds based on actual full-signature guest load measurements. [Source: `src/utm.rs::AntivirusConfig`, validator and startup; native cold-profile report.]

Independent archive decoding supports ZIP stored/Deflate, gzip (including its required integrity/trailer checks) and POSIX ustar. It counts actual decompressed bytes across nested members; validates CRC, local/central ZIP agreement, offsets/contiguity, descriptors, member type, names and padding; and rejects encrypted, ambiguous, truncated, overlapping or unsupported structural forms. ZIP64, unsupported ZIP compression/encryption, TAR links/sparse/extended-header variants and recognized other archive formats are refused. Recognized unsupported signatures include 7z, RAR, CAB, XAR, bzip2, XZ, Zstandard, LZIP, Unix compress, ar, cpio and certain standalone ZIP records/zlib forms. The recognizer is finite: this is not proof that every arbitrary embedded/prefixed container format is recognized. ClamAV still inspects the full original object. [Source: `src/archive_inspect.rs`; archive regression corpus.]

This independent guard was necessary because the actual pinned ClamAV returned OK for a small ZIP expanding beyond configured limits. That original failure, fixed parser controls and full-database rerun are preserved. Cancellation retains worker/resource ownership until decoding completes, and the global deadline covers native member scanning. Native OK alone is not treated as proof of complete archive expansion. [Evidence: image10 cold-profile and full UTM reports; `src/archive_inspect_tests.rs`, content-scan cancellation tests.]

AV is currently a download/response capability. There is no ICAP REQMOD upload inspection, outbound DLP, mail gateway/SMTP spool, POP/IMAP interception, SMB/NFS/FTP data gateway, endpoint remediation, sandbox detonation service, proprietary cloud reputation lookup or automatic model-generated antivirus signature deployment. Disabling AV intentionally removes the hold/scan broker from the proxy path; the UI must report that reduced coverage.

### 8. Signature freshness, HTTP caching and Redis

The broker obtains the actual running ClamAV VERSION identity before each scan, requires a nonzero reported signature generation and timestamp within the configured age/future tolerance, and checks the identity again before accepting a clean result. A reload/change during inspection invalidates the clean result. FreshClam's signed download checks and ClamAV's database verification remain native responsibilities. [Source: `src/content_scan.rs::parse_engine_identity`, `engine_identity`, `inspect_complete`; detailed `m06-av-loaded-generation-review` audit.]

`loaded_engine_generation_observed:false` in the public signature-status object specifically means that status reads bounded on-disk daily database metadata rather than attesting to the running engine's complete loaded file set. It does not disable the broker's independent VERSION freshness gate. The engine may continue with a generation older than newly replaced disk files while still younger than the configured maximum age. The code does not promise immediate equality with the latest disk generation or per-file bytecode/local-signature attestation. FreshClam notifies/reloads and ClamAV also self-checks; the status must not turn that asynchronous intent into a completed-load claim. [Evidence: `docs/validation/m06-av-loaded-generation-review/REVIEW.json`.]

The new independent updater control defaults off. Manual bootstrap works while UTM is disabled and performs a bounded one-shot native update if no owned updater daemon exists. When the owned daemon is enabled, the manual operation uses a protected wake protocol rather than contending for its log/database lock. Requested/busy are separate from completed; an accepted wake is not a successful download. Retained update frequency is 1–50 checks/day. These controls do not weaken scanner age enforcement, fabricate current signatures or include a fresh-signature download guarantee in offline native cases. [Source: `src/utm.rs::update_signatures`, `wake_owned_updater`, `signature_status`, new optional schedule fields.]

Squid HTTP object caching uses real Rock storage and configured memory/disk/object budgets, but is rejected when mandatory AV is enabled. Squid's RESPMOD hook is pre-cache; this implementation avoids presenting cache hits as rescanned. There is no mixed per-URL/per-domain safe-cache exception policy yet. Redis stores only bounded clean-verdict metadata using object SHA-256, reported engine/generation identity and entire UTM policy digest, with TTL 1–3600 seconds. Every mandatory request still receives a fresh scan; `cache_hit=true` means matching metadata was found, not that scanning was skipped. A changed signature/policy identity invalidates that metadata match. [Source: `src/utm.rs::compile`, cache validator; `src/content_scan.rs::verdict_cache_key`, `cached_verdict`, `cache_clean`, `inspect_complete`.]

Redis has no TCP listener (`port 0`), a protected Unix socket, an ACL limited to the AV key namespace with GET/SET/PING, bounded memory/allkeys-LRU and no durable RDB/AOF. It is not a general-purpose published Redis service or a shared authoritative threat-policy database. HTTP cache and Redis have independent switches; neither is advertised as mandatory for baseline firewall/IPS.

### 9. AI containment and coexistence

Native AV malware findings and Suricata alerts can become source-bound evidence through the production readers. Offline imports are marked operator_import and do not acquire live enforcement authority. Action bounds include current policy revision, authorized zone, protected networks, severity, evidence freshness/distinctness, action count and duration. The allowed live response vocabulary is bounded; no model-provided shell, native configuration or executable patch is accepted. The adaptive memory stores bounded patterns and verified feedback, not locally trained model weights. [Source: `src/telemetry.rs`; UTM event ingestion in runtime/server; `src/policy.rs::validate_proposal`; `src/adaptive.rs`; provider/credential audit elsewhere.]

Host and destination actions become expiring nft sets. Proxy clients also receive exact host deny ACLs or source-zone-plus-destination ACL pairs, so a restriction in one zone does not become a global proxy destination denial. The full-object broker rechecks an authenticated bounded containment snapshot before release, using current expiry time and origin/client IP metadata. Host blocks additionally use protected nft proxy input/output drops before established acceptance to interrupt existing client-side transfers. [Source: `src/policy.rs::compile_nft`; `src/utm.rs::sync_actions`, `content_containment`; `src/content_scan.rs` release path.]

Limits are explicit. Bytes already released cannot be recalled. An active spliced/otherwise uninspected CONNECT stream is not guaranteed to be torn down by a later zone-destination ACL. Kernel TTL and broker expiry remain bounded if the controller is unavailable; Squid ACLs have no native TTL and can remain stricter until reconciliation. A country output rule and QoS on an origin path must be configured for that path; enabling those modules alone is not universal coverage. Decrypted HTTP Suricata inspection remains absent.

The actual image10 coexistence case used native ClamAV and Suricata observations from the same non-router LAN source, production ingestion/local defense, a 20-second automatic host block, routed and proxied denial, a benign client control, country denial/reallow, actual queue-byte growth and real expiry. It observed the action after approximately 1023 ms for that fixture. This is substantive evidence of the configured local adaptation path, not an external LLM efficacy benchmark, universal sub-millisecond response claim, model self-training, or encrypted-memory restore proof. [Evidence: `m06-adaptive-coexistence-candidate10/run2-passed/VALIDATION.json` and embedded native receipt.]

### 10. Control/API inventory and observability gaps

| Surface | Available operation | Important status distinction |
| --- | --- | --- |
| `/api/policy`, `/api/snapshot` | Typed whole-policy configuration; expected revision and staged confirmation | Desired policy, not every native service's health. |
| `/api/firewall` | Deterministic compiled owned rules | `live_enforcement` is execution mode; there is no per-rule live hit/readback table here. |
| `/api/connections` | Bounded current connection telemetry | Separate from rule matching/country lookup and not a packet capture service. |
| `/api/geo`, `/api/geo/import`, `/api/geo/delete` | Configure, upload/parse, delete unreferenced stored dataset | Database identity/coverage/recovery is observed; native nft counters are not returned by this endpoint. |
| `/api/qos` | Configure and observe queues | Live native qdisc/class/filter/VLAN states versus laboratory plan. |
| `/api/inspection` and detection lifecycle routes | Enable/interfaces/queue/fail-open; source/candidate/validation/activation/rollback | Installed rule file, current sensor generation, health and observation freshness are separate. |
| `/api/utm` | Proxy/TLS/AV/cache/Redis and new updater settings | Exact owned process state, proxy listener/reload acknowledgement, on-disk signature status, recent scan verdicts and configured path coverage. |
| `/api/utm/ca`, generate, import | Public CA/status; explicit CA creation/replacement | Private key is not returned; a future generation default is not current certificate expiry or a leaf cap. |
| `/api/utm/signatures/update` | Explicit background update/wake request | Requested, busy and completed are distinct. Disabled automatic updates do not disable this operation. |

The audit found real UI defects rather than backend service leaks: master-disabled UTM showed nested AV/direct-web/TLS/Redis settings as active; decrypted-content text omitted the TLS-enabled condition; QoS editor numeric bounds disagreed with backend bounds; the inspection interface chooser omitted enabled effective virtual interfaces; and mangle mark's guided numeric maximum was narrower than the backend's 32-bit field. These defects were corrected in the source preserved by source17. Independent read-only review confirmed the UTM gating, retained values and QoS bounds. The completed [source17 Rust gate](validation/m06-continuation16/source-final/source-results.json) and [270-assertion DOM/API matrix](validation/m06-continuation16/dom-final/RESULTS.json) cover the served UI and the updater/CA preference source and API paths. New optional-entry templates should start disabled; existing enabled configuration must remain enabled when edited. Those source/API results do not establish whole-product native acceptance: the [source17 UTM supervisor case failed at its first policy confirmation](validation/m06-continuation16/utm-supervisor-engineering12-failed/FACTS.json), and the corrected-source acceptance remains separately tracked below.

### 11. Qualification and remaining requirements

| Preserved exact-image10 evidence | Result and bounded meaning |
| --- | --- |
| Full TLS/ICAP/ClamAV/Redis/Geo/QoS packet case | PASS, 246.22 seconds. Complete-object positive/negative controls, scanner outage, cache metadata, containment, real Geo counters and queue-byte growth. |
| Strict TLS identity case | PASS, 22.26 seconds. Four bumped identity positives, five strict name negatives and untrusted-chain rejection. Does not qualify every TLS cipher/version, pinned application or mTLS. |
| Full signed-database cold/archive profile | PASS, 94.29 seconds, Clam readiness 90369 ms. Four actual Clam controls and two independent pre-scan parser refusals, not an online update proof. |
| Automatic native-evidence coexistence | PASS, 166.52 seconds. Actual AV+Suricata evidence, local adaptive action, benign control and expiry on the fixture topology. |
| Geo/QoS/topology, granular mark copy and management boundaries | Completed named image10 native cases; their readbacks/counters are retained in the native-case ledger. |
| Product-supervisor UTM activation/restart | **FAIL**, 109.04 seconds on R5. Configuration stage and confirm completed, then initial proxy connection was refused during an unnecessary asynchronous ACL reload. Earlier unlocalized reset is retained separately. |

The current reload correction serializes action snapshots/ACL files and receipts under the lifecycle lock. A no-op requires exact owned process, typed configuration, ACL bytes/digest and acknowledged listener. A changed ACL records a private pending intent before mutation/signal, publishes the hold/release constraints first, sends only an exact-owned pidfd signal, and waits for a distinct owned LISTEN socket before acknowledging the change. Interrupted or malformed receipts remain degraded and are withdrawn before candidate rewrite. Native source reviews establish this boundary for pinned non-SMP Squid 6.13/7.6. The source17 Rust and DOM/API gates completed, including the optional updater and CA preference source/API changes, but the source17 whole-product UTM attempt stopped at its first policy confirmation. That failure did not establish acceptance of the reload boundary. Matching source18 supervisor, full UTM and coexistence outcomes remain tracked in the [source18 acceptance section](#source18-control-scheduling-correction-and-acceptance-status); image10 is not retroactively relabelled with the later features.

The supplied RouterOS package contains additional component families, and this security feature inventory cannot establish that none were omitted. Within this scope, missing managed options include the NAT/queue/application/proxy modes and passive/decrypted inspection paths explicitly listed above. A comprehensive claim requires the complete inventory-to-feature matrix, source/build/installation gates and exact changed-image reruns. No vendor executable was incorporated or executed for this audit. The completed native runs and their exact image bindings are recorded in the evidence chapter.

#### Primary source and evidence index

- Typed policy and compiler: `src/policy.rs`; advanced filters: `src/granular_firewall.rs`.
- Geographic parsing/compilation/recovery: `src/geo.rs`; coordinating coverage/health: `src/extensions.rs`.
- Queue schema/native compiler/lifecycle/readback: `src/qos.rs`.
- Inspection service/rules/evidence: `src/sensor.rs`, `src/detection.rs`, `src/telemetry.rs`, `src/services.rs`, fixed Suricata YAML.
- Proxy/config/lifecycle/certificates/signatures: `src/utm.rs`; reload acknowledgement: `src/utm_reload.rs`.
- Full-object scan and ICAP: `src/content_scan.rs`; independent archive parsing: `src/archive_inspect.rs`.
- Administrative transaction/API/UI: `src/runtime.rs`, `src/server.rs`, `src/control.rs`, `web/app.js`, `web/security-ui.js`.
- Native case accounting: `docs/validation/m06-native-case-coverage/RESULTS.json` and its distinct historical revisions.
- Passed full UTM proof: `docs/validation/m06-native-case-coverage/utm-image10-r3`; the separate `docs/validation/m06-utm-candidate10` folder preserves the earlier failed attempt.
- Other component proofs: `docs/validation/m06-tls-candidate10`, `docs/validation/m06-clamd-coldload-candidate10`, `docs/validation/m06-adaptive-coexistence-candidate10/run2-passed`.
- Preserved supervisor defect: `docs/validation/m06-utm-supervisor-candidate10/run2-failed`.
- Reload source/independent review: `docs/validation/m06-squid-reload-source-review`, `m06-utm-reload-independent`.
- Loaded AV generation limits: `docs/validation/m06-av-loaded-generation-review`.
- Supplied-package provenance/inventory: `docs/ROUTEROS-ASSESSMENT.md`, `docs/analysis/routeros`.

## Supplied RouterOS package: routing, VPN and operational comparison

This is a source and static-package audit, not a claim of RouterOS feature parity. The two separately uploaded NPK files are byte-identical: one distinct 20,709,974-byte system NPK, SHA256 `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2`, labeled 7.24/stable/i386. The bounded inspector reproduced all 893 filesystem entries and 13 records byte-for-byte. Nine internal bundle directories are not nine separately supplied packages. The supplied installer image contributes fourteen additional distinct NPK containers beyond this system package, as recorded in the [15-container supplemental reconciliation](#supplemental-reconciliation-of-the-supplied-routeros-installer-image). No vendor program was executed, mounted or imported. See [identity](validation/m06-routeros-supplied-package-audit/IDENTITY.json), [reproduction](validation/m06-routeros-supplied-package-audit/REPRODUCTION.json) and [full inventory](validation/m06-routeros-supplied-package-audit/reproduced-inventory.json).

The [preserved comparison](validation/m06-routeros-supplied-package-audit/ROUTING-VPN-OPERATIONS.md), indexed on [25 November 2026](validation/m06-routeros-supplied-package-audit/INDEX.json), records the supplementary official manual as version 7.26. Its feature and architecture catalog is not proof of enabled or licensed behavior in the supplied 7.24 file. The comparison below relies on Aegis schemas, compiler/lifecycle code and explicitly scoped historical tests. [Software catalog](https://manual.mikrotik.com/docs/getting-started/software-specifications/), [architecture caveats](https://manual.mikrotik.com/docs/getting-started/software-specifications/feature-support-based-on-architecture/) and [DHCP role distinctions](https://manual.mikrotik.com/docs/network-management/dhcp/) are supplementary references.

### Qualification boundary

The historical image10 native passes remain valid for their exact old controller/image and diagnostic inputs. They are not inherited by the new provider-credential, Squid reload or independent-service changes. The earlier complete source pass contained 591 ordinary tests; explicitly ignored native cases are separate. Subsequent source run3 completed with 652 passes and two fixture failures, which were preserved and corrected. A separate uncovered IPv6 automatic-DNS regression was also corrected. The matching focused corrections and historical DOM/API and Python gates passed. The recovered run4 complete-source receipt remained unfinished; the fresh continuation completed a new 664-pass source gate and matching DOM/Python gates. Native results are tracked separately in the qualification chapter. Static package inspection itself did not execute vendor programs.

### Concrete controls and gaps

The audit found one actionable mismatch: the HA guide recommended managed WireGuard synchronization, while validation admitted only base interfaces. A narrow correction and four source cases now permit only an enabled WireGuard interface with an assigned local IPv4 and an allowed peer address. Existing owned-link creation/readback precedes conntrackd, which precedes keepalived. Combined encrypted synchronization still needs native qualification.

The remaining gaps below are functional scope limits: main-table routes do not implement PBR/ECMP or per-VRF route configuration; creating a VRF is not a complete VPN routing service; IPsec and PPP-derived VPNs are absent; PD client acquisition is not a PD server; protocol firewall matching is not protocol implementation. The base topology cannot bridge an advanced GRETAP/VXLAN device, and its VLAN parent validation explicitly excludes stacked tags.

### Interfaces

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **I01 Physical Ethernet, addressing and link ownership**<br>implemented_bounded | Stable physical identity, enabled state, label/zone, MTU, static IPv4/IPv6 and IPv4 DHCP/fallback are managed by network transactions. Interface/route/neighbour observations are exposed in the UI/API. | The typed topology has Ethernet, VLAN and bridge kinds only. No speed/duplex/autonegotiation, RSS/offload or universal NIC-driver qualification is exposed. A binary or kernel driver being packaged does not establish hardware support. | Historical image10 core gate: actual topology/address/management/rollback observations. Representative production NICs and load remain unqualified. |
| **I02 Linux bridge and STP**<br>implemented_bounded | Owned bridge creation, same-zone member selection, L3 transfer, membership readback, management reachability and an STP on/off control. The compiler sets Linux stp_state and bounded timers. | No RSTP/MSTP engine or per-port bridge priority/path-cost/edge/guard controls. No general bridge-family firewall UI, bridge MAC NAT, or broad transparent bridge IPS qualification. | Historical core includes actual bridge forwarding, topology rollback and native membership. This is not spanning-tree interoperability certification. |
| **I03 802.1Q VLANs and bridge admission**<br>implemented_bounded | VLAN child interfaces, explicit access/trunk/hybrid membership, tagged sets, PVID, router-port membership, default PVID zero, and bridge-family ingress admission are typed and read back. | VID 1–4094, at most 64 tagged VLANs per port and 256 total memberships. The compiler selects 802.1Q; it does not expose 802.1ad service tags. | Historical image10 core gate includes tagged-frame positive/negative controls and the actual generated admission artifact. |
| **I04 Q-in-Q / stacked VLAN interfaces**<br>not_implemented | Single-level 802.1Q controls are available. | Network validation explicitly rejects a VLAN parent that is itself a VLAN. No stacked VLAN or outer 802.1ad control exists. An 802.1Q module alone does not prove this feature in the supplied package. | No stacked-tag native qualification. |
| **I05 Bonding / LACP**<br>not_implemented | No managed bond kind, member policy or LACP mode is present. | Aegis does not expose bond hashing, link monitoring or failover controls. VRRP address election does not substitute for link aggregation. | No bond/LACP native qualification. |
| **I06 MACVLAN and general veth lifecycle**<br>not_implemented | veth interfaces are used by isolated diagnostics, not exposed as a product topology kind. | No managed MACVLAN or veth API/UI. A test namespace topology is not a product capability. | Only diagnostic use of veth; no managed feature claim. |
| **I07 Wireless, mesh, LTE and switching hardware**<br>not_implemented | Current appliance profile targets software networking on x86-64. | No Wi-Fi AP/client/CAPsMAN, proprietary mesh/Nv2/Nstreme, cellular modem policy, switch-chip SDK or L2/L3 hardware-offload controls. Exact proprietary feature behavior cannot be inferred from the ww2/mesh path names. | No wireless, modem or switch ASIC qualification. |



### Routing

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **R01 IPv4/IPv6 static routes**<br>implemented_bounded | Up to64 enabled/disabled routes: destination, stable interface, gateway, metric, on-link flag, and unicast/blackhole/unreachable/prohibit kind. Routes use reserved protocol242 with exact ownership journals and readback. | All managed static routes target the main table. Status explicitly distinguishes installation from reachability. No recursive gateway-health or multi-next-hop policy. | Historical core gate proves static-route install/readback, foreign route protection and rollback. No general path-availability guarantee. |
| **R02 Policy routing / ip-rule tables**<br>not_implemented | Firewall marks and packet classifiers exist, but the route schema exposes no table/rule selector. | No managed ip rule, source-based table choice, routing-mark-to-table mapping or rule-priority API. A packet mark by itself is not policy routing. | No managed policy-routing native case. |
| **R03 ECMP / multi-next-hop routes**<br>not_implemented | Kernel multipath observations are recognized as foreign/read-only. | Duplicate destination/metric configurations are rejected; the schema has one optional gateway and interface, no next-hop list/weight/resilient hashing. | No ECMP traffic/failure qualification. |
| **R04 VRF devices and membership**<br>implemented_bounded | Up to16 owned Linux VRF devices, table IDs and validated member lists. Management-interface moves, foreign master changes and reused ownership are rejected. | VRF membership is implemented, but static routes remain main-table-only and dynamic routing has no VRF field. No route leaking, VPN route targets/distinguishers or per-VRF services API. Membership does not establish full multi-tenant routing parity. | Historical Geo/QoS/link gate proves VRF routing and conflict/withdrawal behavior in its isolated topology. |
| **R05 BGP IPv4/IPv6 unicast**<br>implemented_bounded | FRR bgpd with global enable, local AS/router ID, up to 32 numeric peers, remote AS, explicit import/export prefix lists, max-prefix, optional multihop and originated prefixes. Native syntax and owned daemon lifecycle are managed. | No per-peer enable flag, peer password, address-family decoupling from transport, VRF, route-reflector/confederation, community/AS-path/MED/local-pref controls, EVPN or BFD binding. Status is process ownership, not adjacency convergence. | Historical Advanced gate proves IPv4 BGP peer exchange and route assertions. IPv6 BGP peer interoperability is not established by that case. |
| **R06 OSPFv2**<br>implemented_bounded | FRR ospfd with interface, area, cost and passive control; managed tunnel/WireGuard interfaces are accepted by OSPF validation. | No authentication, hello/dead timers, network type, stub/NSSA, redistribution or detailed adjacency UI. Up to64 OSPF interface entries across families. | Historical Advanced gate proves OSPFv2 route convergence with a real peer. |
| **R07 OSPFv3**<br>implemented_bounded | The same typed interface model selects FRR ospf6d with ipv6=true and generated IPv6 interface directives. | The source/compiler path is present; the historical peer suite's OSPF case is IPv4. No IPv6 adjacency/route exchange result is claimed. | Source/compiler and native parser evidence only for this family; new source and OSPFv3 peer case remain distinct. |
| **R08 RIPv1/v2 and RIPng**<br>not_implemented | No RIP/RIPng typed configuration or daemon lifecycle. | A generic route binary path does not prove the exact vendor protocol. These names come from the separately identified current catalog, not executed package behavior. | No native RIP qualification. |
| **R09 BFD**<br>not_implemented | No bfdd service or BFD session configuration is generated. | No fast-failure BFD peer controls or routing-protocol integration. Process supervision is not BFD. | No native BFD qualification. |
| **R10 MPLS / LDP / VPLS / VPN address families**<br>not_implemented | No label/FEC/LDP/VPLS/RSVP or VPN address-family schema/lifecycle. | VRF devices and VXLAN do not implement these control planes. Supplied MPLS module paths are static structural evidence only. | No MPLS interoperability or traffic-engineering qualification. |
| **R11 IGMP proxy / PIM multicast routing**<br>not_implemented | Firewall selectors can identify IGMP and PIM IP protocol numbers. | No IGMP proxy, PIM daemon, multicast route or snooping policy control. Allowing a protocol through a firewall does not provide its routing service. | No multicast routing qualification. |



### VPN and tunnels

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **V01 WireGuard**<br>implemented_bounded | Up to16 managed interfaces and 128 peers/interface, private/PSK references, numeric or DNS endpoints, IPv4/IPv6 allowed prefixes, addresses, MTU, listen port, keepalive and optional owned protocol243 peer routes. Private IDs are write-only and immutable; rotate by new ID. | No per-peer enable switch or dynamic peer provisioning. Current status reports exact link ownership, not handshake age, byte totals or peer reachability. No full remote-access identity/AAA portal. | Historical link gate proves actual handshake and payload plus ownership/recovery. Every peer/transport combination is not covered. |
| **V02 GRE and GRETAP**<br>implemented_bounded | Typed endpoint/parent/key/MTU/address controls create owned GRE or GRETAP links and scoped protocol47 admission. | Outer addresses are IPv4 only. No IP6GRE, checksum/sequence options or arbitrary tunnel nesting. The base topology cannot add an advanced GRETAP as a bridge member, so a managed complete L2 bridge service is not exposed. Tunnels are unencrypted. | Historical gate proves GRE payload; it does not establish GRETAP bridging interoperability. |
| **V03 IPIP and SIT**<br>implemented_bounded | Owned point-to-point IPIP and SIT links with endpoints, parent, MTU and addresses; IPIP inner IPv4 and SIT inner IPv6 validation. | Outer endpoints are IPv4. No automatic 6to4 policy, IP-in-IPv6 tunnel type or encryption. Module paths alone do not prove exact vendor modes. | Typed compilation/native syntax path; historical payload case covers GRE/WG, not every tunnel kind. |
| **V04 VXLAN**<br>implemented_bounded | Owned unicast VXLAN with IPv4/IPv6 outer endpoints, VNI1–16777215, explicit UDP port, parent, MTU and addresses. | No multicast group, FDB learning configuration, EVPN/BGP control plane, bridge integration through the base topology, or hardware VTEP offload. VXLAN itself is unencrypted. | Typed plan/parser coverage; no complete VXLAN fabric/EVPN interoperability gate. |
| **V05 IPsec / IKEv2**<br>not_implemented | ESP/AH firewall protocol matching is supported. | No IKE daemon, peer/SA/proposal/certificate/PSK lifecycle, XFRM policy or IPsec UI/API. Firewall protocol allowance is not an IPsec VPN. | No native IPsec peer or rekey qualification. |
| **V06 PPP and PPPoE**<br>not_implemented | No PPP link, PPPoE client/server, authentication or IP pool lifecycle. | IPv4 DHCP WAN support does not cover PPPoE uplinks. No MLPPP, BCP or PPP accounting. | No native PPP/PPPoE qualification. |
| **V07 PPTP and L2TP**<br>not_implemented | No managed PPTP or L2TP endpoint/server configuration. | GRE support is not PPTP, and UDP/protocol filtering does not implement L2TP or L2TP/IPsec. | No native peer qualification. |
| **V08 OpenVPN and SSTP**<br>not_implemented | WireGuard is the managed encrypted VPN in this implementation. | No OpenVPN/SSTP profiles, certificates/AAA, endpoint or server lifecycle. Squid TLS inspection is unrelated to SSL VPN transport. | No native OpenVPN/SSTP qualification. |
| **V09 Vendor overlay and management protocols**<br>not_implemented | Aegis implements its own HTTPS/SSH control planes. | No EoIP, RoMON, MAC-Telnet/Winbox, BTH or ZeroTier compatibility claim. Some catalog features depend on architecture and license; a file name such as bth is not proof it is usable on the supplied i386 system image. | No vendor-protocol interoperability qualification. |



### Address and name services

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **S01 Router DNS and LAN DNS**<br>implemented_bounded | Independent router-client and LAN-server policy; dnsmasq-based caching, upstream selection, local A/AAAA/CNAME/PTR/SRV/TXT and per-zone forwarding. LAN listener scope and upstream DHCP DNS observations are managed. | No general authoritative-zone transfer service or encrypted DNS client/server configuration. DNS and DHCPv4 still share the core process; their enabled settings are distinct. The independent IPv6 process has DNS listening disabled; its empty DNS list advertises the same-interface link-local resolver only when core LAN DNS is enabled and listens there. | Historical core DNS/UDP/TCP/cache/client/server/forward-zone tests passed on old image10. New separation/default-DNS source and DOM scopes have passed; matching guest qualification is tracked separately. |
| **S02 DNSSEC validation**<br>implemented_bounded | Typed DNSSEC switch, shipped trust anchor inputs and observed dnsmasq DNSSEC capability. | The package resolver path does not by itself prove vendor DNSSEC semantics. Aegis's offline peer gate uses an explicitly diagnostic trust anchor; it is not a live Internet trust-chain survey. | Historical native case accepts a valid signed answer and rejects a bogus signature with real dnsmasq and BIND peer. |
| **S03 DHCPv4 client**<br>implemented_bounded | DHCP and DHCP-with-fallback interface modes, lease/route/DNS observations, competing-server detection and persistent effective configuration. | No vendor class/client-ID/option-request customization or PPPoE substitution. Fallback and active upstream-lease suppression are separate states. | Historical core DHCP lease/fallback/service suppression and restart paths. |
| **S04 DHCPv4 server**<br>implemented_bounded | Per-interface range, lease duration, gateway, DNS, domain, NTP and classless routes; MAC/IP/hostname reservations. New retained global enable flag is being qualified with per-family process/status controls. | No arbitrary option bytes, DHCP RADIUS policy, lease scripts or explicit client-ID reservation model. The managed option set is bounded. | Historical native DORA/options/range controls; the new independent enable switches and process split need new source/native gates. |
| **S05 DHCPv4 relay**<br>implemented_bounded | Typed enabled relay row with client/local address, up to 4 servers and egress interface; now compiled only into the core IPv4 process. | No option82 circuit/remote-ID policy or arbitrary relay options. Base topology interfaces only; unrelated managed virtual interfaces remain excluded. | Historical real relay DORA checks offered/ACK identity, lease range and router option. New split helper retains those assertions. |
| **S06 DHCPv6 IA_NA / stateless options**<br>implemented_bounded | Typed stateful/stateless LAN service, leases and DNS options, constructor-based /64 ownership. Independent DHCPv6 process and retained server switch; explicit DNS addresses or a conditional same-interface automatic resolver. | Stateful suffix range is generated as ::100–::ffff; no custom IPv6 pool/DUID reservation model. This is address assignment, not a DHCPv6 PD server. | Historical real IA_NA exchange and RA flags passed. Source/DOM controls have passed; the new native case preserves eight family stages and adds three automatic-DNS/suppression stages. Guest results are tracked in qualification. |
| **S07 IPv6 router advertisements / SLAAC**<br>implemented_bounded | SLAAC, stateless and stateful modes; lease/RA interval/router lifetime/DNS controls with assigned or delegated /64 ownership. New independent RA switch retains interface rows. | No arbitrary ND prefix-list/preference/reachable/retransmit options. RA-only must not imply a DHCPv6 UDP547 listener; the added native test checks that explicitly. | Historical actual autonomous prefixes and M/O flags passed; new independently disabled/RA-only controls remain pending. |
| **S08 DHCPv6 prefix-delegation client**<br>implemented_bounded | dhcpcd acquires IA_PD (with IA_NA), persists identity/lease, and assigns selected subnet IDs to downstream /64s. Up to4 uplinks and 16 downstream rows per uplink. | Downstream prefix length is fixed to64. No general standalone upstream IPv6 client configuration without the PD model, arbitrary prefix hints or multiple prefix-policy controls. | Historical real Kea IA_PD, downstream RA, saved lease and restart reacquisition passed. New split RA helper still needs its matching run. |
| **S09 DHCPv6 prefix-delegation server**<br>not_implemented | Only PD client acquisition and downstream RA are implemented. | No server prefix pools/delegated lengths, DUID/IAID binding or downstream router IA_PD lease lifecycle. Diagnostic Kea is a peer, never a product PD-server implementation. | No product PD-server qualification. |
| **S10 DHCPv6 relay**<br>implemented_bounded | Typed IPv6 relay rows compile to the independent IPv6 process with family-scoped firewall permissions. | No relay option customization; original native relay DORA gate is IPv4. IPv6 relay interoperability needs a separate peer exchange. | Typed validation/compiler path exists; no full relay6 peer claim from the historical suite. |



### Time

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **T01 NTP client, NTS authentication and scoped NTP server**<br>implemented_bounded | chrony enable flag, up to 8 sources, NTS-required default, per-source system/private public trust selection, scoped served networks and initial clock-step threshold. Tracking CSV is observed. | The server side is scoped NTP, not an NTS-KE server. No arbitrary chrony directives, GPS/PPS reference clocks or per-source port control. | Historical native NTS authentication, actual time-source selection and trusted peer interaction passed. |
| **T02 PTP / GPS / hardware timestamping**<br>not_implemented | NTP/NTS is managed; no PTP daemon or reference-clock schema. | No PTP boundary/transparent clock, GPS/PPS setup or NIC hardware-timestamp policy. Device support in the vendor catalog is hardware-specific. | No PTP/GPS qualification. |



### High availability

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **H01 VRRP address election**<br>implemented_bounded | keepalived fixed VRRPv3 unicast, selected interface/local/peer, VRID, priority and VIPs; BACKUP startup, nopreempt and one-second advert interval; fixed protected hooks. | No VRRPv2/multicast selection, per-instance lists, arbitrary tracking scripts, configurable preemption/advert timer or quorum/fencing. IPv4/IPv6 election addresses validate, but historical peer gate is IPv4. | Historical actual backup/master transition and VIP promotion passed with script-security enabled. |
| **H02 Connection-state replication / promotion commit**<br>implemented_bounded | conntrackd FTFW with explicit IPv4 sync interface/source/peer, UDP3780, owned lifecycle, external cache and identity-checked fixed promotion commit. conntrackd starts before keepalived. | Sync transport is IPv4. No authenticated/encrypted FTFW by itself, application state, proxy-cache/session replication, configuration replication, quorum or partition fencing. A replicated kernel entry does not prove lossless established-flow continuity. | Historical peer cache replication and automatic promotion hook installing the selected conntrack entry passed; split-brain and continuous application traffic remain unqualified. |
| **H03 HA synchronization over managed WireGuard**<br>implemented_bounded_native_combination_unqualified | Audit exposed a guide/validation mismatch. The narrow correction permits an enabled managed WireGuard sync interface only when its local IPv4 is assigned and a peer allowed-prefix covers sync_peer. Other physical-only validations remain unchanged. | All WG topology is identity-read back before daemons; conntrackd readiness precedes VRRP. No handshake-gated promotion or WG+FTFW peer qualification is yet established. Other virtual tunnel interfaces are not silently admitted. | Four source cases passed in run3; its complete matrix had two unrelated fixture failures. The complete current-source result is reported separately. Historical WG and HA native tests were separate. |



### Operations and access

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **O01 Managed SSH and SFTP**<br>implemented_bounded | OpenSSH admin-only port22 bound to management addresses/source networks; supported public keys, optional rotated password, session/auth limits, internal SFTP and PTY. Private host identity is protected and included only in encrypted backups; cgroup ownership withdraws detached descendants. | One administrator role; no SSH user CA, RADIUS/PAM/2FA, port/tunnel/agent/X11 forwarding or arbitrary daemon options. The admin account has UID0; a distinct root login name is denied. | Historical native key/password/SFTP/PTY, forwarding refusal, disable/recovery and encrypted host-identity restore passed. Installed-disk/WAN qualification is a separate flow. |
| **O02 HTTPS/API and administration**<br>implemented_bounded | Authenticated HTTPS UI and protected controller operations, management interface/CIDR constraints, revision checks, staged confirm/rollback and audit. Aegis API and config schemas are independent. | No WinBox/WebFig compatibility, multiple-role RBAC/MFA, vendor terminal scripting or MAC-level login. Advanced services mostly use complete typed JSON editors with examples, not a fully guided per-field workflow. | Historical DOM/control/native management guards passed; newly added credential/service pages require the new complete UI/source gate. |
| **O03 Reliable TLS audit export**<br>implemented_bounded | syslog-ng forwards the controller audit.jsonl to a verified TLS hostname with system/selected public CAs, stable persistent positions and a 64MiB reliable queue. | Not a generic syslog receiver or all-engine-log exporter. No plaintext UDP option, message-based exactly-once acknowledgement or application-state replication. | Historical strict TLS delivery, disconnected queue retention across generation change and later drain/source-position checks passed. |
| **O04 SNMP and traffic-flow export**<br>not_implemented | Local interface/connection/Suricata counters and UI charts exist. | No SNMP agent/traps/MIB access policy or NetFlow/IPFIX exporter. Local EVE flows and charts do not constitute these wire protocols. | No SNMP/flow-export peer gate. |
| **O05 RADIUS, 802.1X and captive portal**<br>not_implemented | Local administrator authentication and managed SSH are present. | No subscriber AAA/accounting, HotSpot portal, 802.1X authenticator/supplicant or RADIUS policy. Generic firewall authentication boundaries do not provide those services. | No AAA or captive-portal native qualification. |
| **O06 Dynamic DNS and vendor cloud services**<br>not_implemented | Static DNS records and upstream resolution are managed. | No external DDNS update provider, vendor cloud tunnel or cloud-management enrollment. The current vendor architecture table itself has exclusions; package presence is insufficient. | No DDNS/cloud integration gate. |
| **O07 UPnP / NAT-PMP**<br>not_implemented | Explicit typed NAT rules can be configured. | No client-controlled port-mapping discovery/service or NAT-PMP/UPnP daemon. NAT alone is not those protocols. | No UPnP/NAT-PMP gate. |
| **O08 FTP / TFTP / SMB / general file services**<br>not_implemented | Managed SSH includes internal SFTP; encrypted backup/update transfers use protected application APIs. | No FTP/TFTP/SMB server UI/lifecycle or general network filesystem appliance. SFTP is a different service. | SFTP was tested in the managed SSH case; no FTP/TFTP/SMB qualification. |
| **O09 SOCKS / generic proxy variants**<br>partly_implemented_different_scope | Aegis uses an explicit managed Squid HTTP/CONNECT proxy with TLS inspection, ICAP/ClamAV and optional cache/Redis metadata; its detailed security scope is owned by the UTM audit. | No SOCKS service or general reverse-proxy/parent-proxy control. Explicit managed TLS inspection is not universal transparent traffic decryption. | Historical full UTM/TLS native evidence is separate from vendor proxy feature parity and from current reload changes. |
| **O10 Interactive network diagnostics**<br>no_managed_control | Bounded native observations, service logs, routes/neighbours and dedicated isolated qualification tools exist; a root administrator can use packaged shell tools where present. | No general UI/API ping/traceroute/capture/torch/bandwidth-test/traffic-generator/scanner workflow. Diagnostic test executables are not shipped product features. No vendor MAC-probe compatibility. | The isolated probes establish their specific tests only, not a supported arbitrary diagnostics service. |
| **O11 Schedulers, notifications and active monitoring**<br>partly_implemented_different_scope | Aegis has fixed service supervision, bounded health checks, rollback timers and source-specific update operations. | No general user script scheduler/netwatch action language, email/SMS delivery, Wake-on-LAN API or full profiler. Fixed safety/lifecycle code does not imply arbitrary automation support. | Historical lifecycle/rollback observations are scoped; current supervisor reload correction is still awaiting new native qualification. |
| **O12 UPS, serial and embedded-device peripherals**<br>not_implemented | The x86 appliance has local console/bootstrap and storage/update support. | No managed UPS protocol, serial-over-IP, modem dialer, display/LED or board-specific peripheral controls. | No corresponding hardware/peripheral qualification. |
| **O13 Vendor internal programs and opaque package roles**<br>not_a_compatibility_target | Aegis has independent typed configuration, process ownership, authenticated backups and updates. | These names are catalogued as paths only. Their proprietary behavior, privilege boundaries, licensing, internal ABI and dependencies were not reverse-engineered or executed. No one-to-one compatibility claim. | No vendor-code execution or import; static metadata only. |



### Kernel policy

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|
| **Q01 HTB/FQ-CoDel QoS and packet tags**<br>implemented_bounded | Typed ingress IFB/egress HTB classes with FQ-CoDel, classifiers, reserved mark bits, masked connection-mark save/restore, DSCP/ECN, VLAN PCP maps and bounded NIC TX queue choice; exact owned tree reconciliation. | No PCQ, arbitrary scheduler algorithms, every vendor burst/equalization knob or hardware queue guarantee. Queue bounds come from observed device capability; throughput/latency scale is unqualified. | Historical native v4/v6 queue/class bytes, DSCP/ECN, mark preservation, PCP, TX queues and foreign-tree refusal passed. |
| **Q02 Country-based IPv4/IPv6 filtering**<br>implemented_bounded | Independent imported family datasets, shared country selections, scoped input/forward/output address direction, unknown-address policy, interval sets, recovery receipts and protected management exceptions. | This is an Aegis feature, not a package-equivalence inference. No geographic certainty or identity attribution is implied by an IP range. Supplied CSV stays an external import/diagnostic input, never embedded in the product. | Historical dual-family packet counters, management boundary, and supplied284067-row/245-country native capacity case passed. |



### Defaults are not running-service assertions

This table describes named constructor/default and activation semantics, not an observation of a deployed appliance. Hardware bootstrap derives actual interface names/roles and fallback state; it must not be conflated with example-policy addresses.

| Service | Default configuration | Activation control | Limit |
|---|---|---|---|
| HTTPS/controller | Appliance startup service | Management listener/source policy; independent process health | Installed firmware alone does not mean any selected management path is reachable |
| LAN DNS | Policy::example enabled; live interface policy may alter listeners | dns.enabled | Core DNS/DHCPv4 process |
| Router DNS | client_enabled omission inherits dns.enabled | dns.client_enabled | Dedicated loopback resolver only when needed |
| DHCPv4 server | Example has a LAN pool; hardware bootstrap uses DHCP/fallback and suppression | dhcpv4_enabled plus configured pools/interface effective state | Retention/source/API controls passed focused scopes; exact current native/installed results remain separately required |
| DHCPv6 server | New factory AdvancedConfig explicit false | advanced.dhcpv6_enabled plus enabled IPv6 rows | Legacy omitted switch infers old intent; separate IPv6 process |
| Router advertisements | New factory AdvancedConfig explicit false | advanced.router_advertisements_enabled plus enabled IPv6 rows | Independent of DHCPv6 address service |
| Relay / PD client | Empty default lists | Per-row enabled and configuration | PD client is not a PD server |
| Suricata | ips.enabled false | ips.enabled plus selected interfaces/rules; enforce/drop behavior also depends on mode/rules | A packaged engine is not a running sensor |
| Squid / ICAP / ClamAV | utm.enabled false; antivirus.enabled true inside that disabled parent | Parent UTM and AV switches, CA/signatures/readiness | Nested default true does not start a service by itself |
| Automatic AV updates | automatic_updates false;12 checks/day retained | utm.enabled && antivirus.enabled && automatic_updates | Manual signed update operation remains separate |
| HTTP cache / Redis | Both disabled by default | Own flags inside enabled UTM | HTTP cache effective only when mandatory AV is disabled; Redis is disposable metadata |
| Geo / QoS | Both disabled defaults | Own typed flags and configuration | Kernel policy features, not daemons |
| NTS / BGP / OSPF / HA / audit | Disabled or empty Advanced defaults | Per-section or row enable | Process-running observations do not certify peer health |
| WireGuard / tunnels / VRF | Empty default lists | Per-row enabled | Owned kernel links, not service-process count |
| SSH | management.ssh_enabled false | Explicit authentication configuration and enable | Private host identity and permitted listeners must validate |
| Adaptive learning / AI enforcement | Adaptive memory enabled, AI mode observe | Observe/propose/defend and evidence/protection/budget rules | Enabled memory does not authorize autonomous enforcement in observe mode |


### Evidence map

[CAPABILITIES.json](validation/m06-routeros-supplied-package-audit/CAPABILITIES.json) binds each row to exact package paths, source files/hashes and historical reports. [PROGRAM-PATHS.json](validation/m06-routeros-supplied-package-audit/PROGRAM-PATHS.json) enumerates every regular-file/symlink entry in the observed nova/bin program trees; unmapped names remain opaque, not silently omitted or guessed. The full 893-entry metadata inventory remains available. This comparison does not copy vendor code into Aegis or certify ABI, license, signature authenticity or all hardware profiles.

## Protocol inventory and supported roles

This inventory separates a managed protocol endpoint, a routing/tunneling function, an inspection parser, and a firewall match. These are different capabilities. In particular, recognizing ESP, AH, PIM or a protocol number in a rule does not implement IPsec key management or multicast routing.

### Managed networking and operational protocols

| Protocol / mechanism | Implemented role | Scope and qualification limit |
| --- | --- | --- |
| Ethernet, ARP, IPv4 and IPv6 | Physical-interface ownership, addressing, bridge/routed forwarding, neighbor and route observations | Software x86-64 appliance profile; hardware-specific switching/offload is not established |
| 802.1Q VLAN | VLAN interface creation and explicit tagged/untagged/PVID bridge admission | No managed stacked VLAN/Q-in-Q or 802.1ad topology; VLAN PCP maps do not change that topology limit |
| Linux STP | Bridge STP enable and bounded timer settings | No RSTP/MSTP service or complete per-port controls |
| DHCPv4 client | WAN DHCP and DHCP-with-fallback, effective address/route/DNS handling | UDP 68/67; no general arbitrary client-option editor |
| DHCPv4 server | Ranges, leases, reservations, gateway/DNS/domain/NTP/classless-route options | Separate retained server activation and UDP/67 status; no arbitrary option bytes or RADIUS lease policy |
| DHCPv4 relay | Client-side/local address and selected servers/egress | Actual historical DORA peer exchange; no option-82 policy editor |
| DHCPv6 IA_NA and information service | Stateful address assignment or stateless options | Independent IPv6 engine and UDP/547 status; fixed generated stateful suffix range, no DUID reservation UI |
| DHCPv6 relay | Family-specific relay configuration and firewall allowance | Source/compiler support; a full relay6 peer exchange remains unqualified |
| DHCPv6 IA_PD client | Upstream delegated-prefix acquisition with persistent identity and downstream /64 selection | UDP 546/547; not an IA_PD server for downstream routers |
| ICMPv6 ND / RA / SLAAC | RA modes, intervals, lifetimes, DNS options and owned prefixes | Independent RA switch; only native packet tests establish emitted prefixes and flags |
| DNS over UDP and TCP | Appliance resolver and scoped LAN caching/forwarding server; static A/AAAA/CNAME/PTR/SRV/TXT | Port 53; no DoH/DoT product control, general authoritative zone-transfer service or separate DHCPv6-name synchronizer |
| DNSSEC | Optional validating resolver with the packaged trust-anchor configuration | Signed-answer/bogus-answer native case; not authoritative zone signing or a live Internet survey |
| BGP | FRR IPv4/IPv6 unicast configuration with explicit prefix lists and maximum-prefix bounds | TCP 179; historical peer exchange is IPv4; no EVPN/VPN address families or full advanced policy controls |
| OSPFv2 / OSPFv3 | FRR interface/area/cost/passive configuration | IP protocol 89; historical convergence is OSPFv2; OSPFv3 peer qualification is separate |
| WireGuard | Managed key references, UDP listener, peers, allowed prefixes, keepalive and optional routes | Port configured per interface; owned link support, not an IPsec/PPP implementation or complete peer-health dashboard |
| GRE / GRETAP | Managed IPv4 endpoint tunnels and key/MTU options | IP protocol 47; GRETAP creation exists but managed bridge attachment is absent |
| IPIP / SIT | Managed endpoint and MTU configuration | IPv4 encapsulation / IPv6-in-IPv4 subset; no arbitrary tunnel family/mode controls |
| VXLAN | Managed endpoint, VNI/key, UDP destination and link construction | No EVPN control plane, multicast federation or managed bridge membership |
| VRF | Linux device, table and interface-membership lifecycle | Not a complete per-VRF route policy or multi-tenant routing stack |
| NTP and NTS client authentication | chrony source selection, NTS-required policy and public trust selection | NTP client plus optionally scoped NTP serving; no NTS-KE server, PTP or reference-clock service |
| VRRPv3 | Fixed unicast HA election with configured interface, peer, priority and VIPs | No VRRPv2/multicast selector or fencing; historical peer evidence is IPv4 |
| conntrackd FTFW | Kernel connection-state cache replication and protected promotion commit | IPv4 UDP/3780; no inherent transport encryption, application-state replication or lossless-flow guarantee |
| TLS remote audit export | Verified syslog-ng TLS destination with durable queue | Configurable destination port; exports the controller audit stream, not every engine's log |
| SSH / SFTP | Optional scoped OpenSSH administrator endpoint, PTY and internal SFTP | TCP/22; no forwarding, tunnels, external AAA or multiple administrator roles |
| HTTPS and JSON API | Scoped management frontend, authenticated closed operations, guarded policy/lifecycle transactions | Not RouterOS WinBox/WebFig or vendor API compatibility |

Sources: [network](../src/network.rs), [DNS/DHCP and firewall](../src/policy.rs), [operational compilers and lifecycle](../src/advanced.rs), [independent service observation](../src/services.rs), [SSH](../src/ssh.rs), [management frontend](../src/frontend.rs), and the [routing/VPN/operations matrix](validation/m06-routeros-supplied-package-audit/CAPABILITIES.json).

The inspected engineering-image anchor file includes key tags 20326 and 38696. The latter is the KSK-2024 tag identified by [IANA's current rollover record](https://www.iana.org/dnssec/files) as signing since 11 October 2026. This check establishes packaged key-tag presence, not fresh S/MIME verification of the normative anchor XML or successful public-DNS resolution. See the [bounded anchor review](validation/m06-comprehensive-audit/ROOT-ANCHOR-REVIEW.json); the native signed/bogus-answer test uses its own diagnostic zone.

### Security and internal application protocols

| Protocol / data format | Implemented role | Explicit limit |
| --- | --- | --- |
| HTTP explicit proxy and CONNECT | Managed Squid listener, client networks, allowed CONNECT ports and connection budgets | Default preset port 3128; no universal transparent proxy or arbitrary tunnel inspection |
| TLS interception | Explicit CONNECT bump with managed inspection CA, strict origin chain/name checks and visible splice exceptions | Origin minimum TLS 1.2 in the configured bump path; no HTTP/3/QUIC decryption, arbitrary pinned-client support or end-to-end mTLS equivalence |
| ICAP 1.0 RESPMOD | Authenticated private complete-response inspection broker | Loopback TCP/11344; not a published ICAP service and no REQMOD upload inspection |
| Encapsulated HTTP/1.0 and HTTP/1.1 | Bounded response parsing, framing validation and complete-object hold | Identity/gzip supported; ambiguous framing, unsupported content encoding, partial objects and limits are refused |
| ClamAV VERSION / INSTREAM | Native scanner identity/freshness and object/member scans over a Unix socket | Mandatory scan does not establish universal malware recognition or endpoint remediation |
| ZIP / gzip / POSIX ustar | Independent bounded recursive archive decoding and integrity checks before accepting clean content | Supported ZIP stored/Deflate subset; encrypted, ambiguous and recognized unsupported forms are refused |
| Redis protocol | Protected Unix-socket GET/SET/PING verdict metadata | No TCP listener, durable threat database or scan-skipping authorization |
| Suricata EVE JSON | Managed native alert and stats emission; the reader also recognizes flow/DNS/TLS/anomaly EVE records | Untrusted observations with attribution checks; not cryptographic sensor attestation |
| NFQUEUE | Routed inline inspection after ordinary forward filtering | No separate passive/mirror IDS mode and no decrypted-proxy Suricata pipeline |
| nftables, TC, IFB and Netlink | Owned firewall/Geo/classification, queue shaping and resource readback | Linux implementation interfaces, not external application protocols or hardware-offload certification |
| Provider HTTP/JSON APIs | Ollama, OpenAI-compatible, Anthropic and Gemini adapter shapes | HTTPS verification or explicit bounded private HTTP; no automatic provider consensus/fallback or arbitrary API compatibility guarantee |
| X.509 PEM, Ed25519 and authenticated backup formats | Managed public trust/inspection identity, signed updates, encrypted backup/restore | No UEFI Secure Boot chain or comprehensive external enterprise PKI enrollment |
| IP2Location-style country CSV | Uploaded, internally parsed IPv4/IPv6 range databases | Country names/codes/ranges; additional CSV columns do not become ASN/city services |

Sources: [UTM](../src/utm.rs), [complete-object broker](../src/content_scan.rs), [archive parser](../src/archive_inspect.rs), [sensor](../src/sensor.rs), [telemetry](../src/telemetry.rs), [AI adapters](../src/ai.rs), [country parser](../src/geo.rs), [updates](../src/updates.rs), and [backup](../src/backup.rs).

### Packet matching is broader than the endpoint inventory

Basic rules can identify TCP, UDP, SCTP, UDP-Lite, ICMP, IPv6-ICMP, IGMP, GRE, ESP, AH, IP-in-IP, IPv6 encapsulation, OSPF, PIM and VRRP, plus “any.” Granular rules additionally accept an explicit 8-bit IP protocol number. The configured filter can therefore permit or deny traffic for services that AEGIS does not itself provide. This is not evidence for a managed IPsec, PIM, PPP, SMTP, SMB or other server.

Suricata application-aware rules can use parsers supported by the installed sensor, including HTTP, DNS, TLS metadata, SSH and SMTP. No blanket claim is made for every upstream parser, rule keyword, protocol version or encrypted payload. Rule candidate validation and the installed sensor generation determine the usable profile; particular protocols need representative traffic tests before interoperability claims.

The omitted protocol families and advanced options remain in the detailed comparison and gap register. No “all protocols supported” or one-to-one RouterOS compatibility claim is warranted by this inventory.

## AI, management, operating system and recovery audit

This chapter describes the implemented AEGIS 0.6 source. Qualification results are bound separately to exact binaries and images in the final evidence chapter. Historical candidate10 packet results do not qualify the changed controller.

### AI coordination and adaptive response

The implemented design has two response paths. The local playbook evaluates fresh native observations on a one-second schedule. External model analysis runs asynchronously through isolated provider workers. Both paths submit typed proposals to the same deterministic authorization broker; accepted containment is enforced by nftables. A slow or unavailable model does not suspend the existing firewall or the local playbook. This is implemented asynchronous response, not a hard real-time inference guarantee or an AI model inspecting every packet.

| Capability | Implemented controls and options | Operational boundary |
| --- | --- | --- |
| Operating modes | Observe, Assist, Defend, Autonomous; persistent freeze control; proposal review, activation and withdrawal | Fresh state uses Observe. Assist requires explicit activation. Defend enables local response; Autonomous also schedules the first configured provider. |
| Containment authority | Exact host or destination IP; authorized source zones; protected networks; maximum lifetime and active-action count; minimum severity, evidence count and freshness | Only block_host and block_destination are executable actions. Abstain creates no enforcement. No model-generated commands, arbitrary firewall syntax, software patches or privilege changes. |
| Local playbook | Distinct high-severity native Suricata alerts, grouped by source, destination and eligible zone; at least two observations; at most eight Suricata groups plus up to eight adaptive proposals per pass, all subject to the active-action cap; maximum 300-second local action or shorter configured ceiling | Sensor attribution remains a trust assumption. The loop is scheduled, and its end-to-end latency depends on telemetry arrival, broker work and kernel application. |
| Adaptive pattern memory | Enabled passive memory; bounded pattern count, retention, corroboration window, distinct malware-object threshold; cross-sensor and verified-pattern containment switches | Memory records observations and operator outcomes. It does not train model weights or create new executable exploit mitigations. Observe mode still prevents automatic containment. |
| Verified feedback | True-positive/false-positive outcomes; exact constituent-observation receipts; two disjoint confirmed incidents before learned promotion; rejection/suppression history | Reusing overlapping evidence cannot manufacture independent confirmation. Operator labels are not independently proven ground truth. |
| Model adapters | Ollama /api/chat; OpenAI-compatible /chat/completions; Anthropic /messages; Gemini /models/{model}:generateContent | Presets for compatible services are not separate vendor certifications. Native Bedrock signing/Converse, automatic provider fallback and consensus are absent. |
| Request configuration | Provider ID, API prefix, model, credential reference, explicit private-HTTP opt-in, custom public CA path, structured output, selected OpenAI token-limit field | HTTPS chain and hostname verification remain mandatory. Private HTTP is restricted and address-pinned. Redirects and ambient proxy settings are not used. |
| Worker isolation | Separate process; dedicated UID/GID in live privileged operation; cleared environment; only selected credential; no-new-privileges, resource/IPC/output/deadline bounds | No seccomp allowlist, private mount/network namespace, complete filesystem sandbox or provider-only egress policy. A normal-user lab worker shares that user's readable files. |
| Scheduling and concurrency | One in-flight model analysis; at least 60 seconds between reserved scheduled analyses; changed fresh evidence selection; shared request budget; policy/provider/credential rechecks | Scheduled operation uses the first provider only. A provider change, credential rotation, policy change or freeze can invalidate a returning result. |
| Telemetry | Bounded Suricata EVE ingestion; timestamps and provenance; rotation/truncation handling; capture/drop/reassembly health; native ClamAV findings | API imports are operator evidence and cannot authorize live containment. Logs are untrusted observations, not cryptographically attested sensor truth. |
| Model qualification | Built-in or bounded imported labeled corpora; reference replay and actual provider requests; cancellation/deadlines; retained report bindings and integrity checks | Reports never activate defense. Synthetic labels and small corpora do not establish field detection rates, zero-day coverage or model certification. |

Source: [policy](../src/policy.rs), [runtime](../src/runtime.rs), [adaptive memory](../src/adaptive.rs), [provider adapters](../src/ai.rs), [worker](../src/worker.rs), [telemetry](../src/telemetry.rs), [qualification](../src/qualification.rs), [assessment service](../src/assessment.rs), and [AI operating guide](AI-OPERATIONS.md).

#### Selected AI bounds

| Option | Default | Accepted bound |
| --- | --- | --- |
| Containment duration | 900 seconds | 1-86,400 seconds; local playbook additionally caps at 300 |
| Active actions | 128 | 1-1,024 |
| Evidence age | 300 seconds | 1-3,600 |
| Minimum severity | 7 | 1-10 |
| Required evidence | 2 | 1-16; local playbook requires at least 2 |
| Pattern limit | 256 | 1-512 |
| Pattern retention | 604,800 seconds | 3,600-2,592,000 |
| Corroboration window | 120 seconds | 10-3,600 |
| Distinct content objects | 3 | 2-16 |
| Provider timeout | 30 seconds | 1-120 |
| Provider response size | 131,072 bytes | 1,024-1,048,576 |
| Selected evidence per request | 64 | 1-128 |
| Output token limit | 2,048 | 128-8,192 |
| Retained runtime evidence / proposals | 512 / 128 | Fixed runtime bounds |
| Provider requests | 60 per hour | Shared fixed budget |
| Qualification corpus | Up to 32 cases | 16 evidence items per case; one retained report |

These are configuration and memory bounds, not throughput ratings.

### Persistent provider credentials

The console, authenticated API and stdin-only local CLI support write-only store, rotation and removal. Configuration contains a reference, not the credential value. Status reports whether the reference is stored, inherited, missing or explicitly removed, and which providers share it.

Stored values take precedence over inherited environment values. A persistent removal marker blocks inherited fallback after removal or restart. Removing the last provider referencing a value prunes it into a removal marker. Configuration generation and credential revision reject stale writes, and a changed credential revision invalidates an in-flight authenticated model result. Configuration changes have a private recovery journal; ambiguous durability blocks further mutations rather than reviving a revoked value.

The registry supports eight configured references and reserves capacity for at most 128 distinct references across configured-but-unset references and retained history, including removal markers. Shared references count once, and removal markers remain retained. Values contain 1-4,096 printable ASCII bytes. The same admission rule rejects an authenticated encrypted backup that would exceed this capacity before export, inspection, staging or pre-swap restore validation succeeds. The [credential regressions](../tests/provider_credentials.rs), [backup validation](../src/backup.rs), and [completed source17 result](validation/m06-continuation16/source-final/source-results.json) bind that source behavior; installed persistence and restore claims remain separate native scopes. The private registry is permission-protected and atomically stored, but is not a separate encrypted secret vault. Root and the selected worker's memory remain trusted. Encrypted backup uses the same precedence and includes revocation markers. Explicitly restoring an older backup intentionally restores its captured credential authority.

Source: [credential store](../src/provider_credentials.rs), [control operations](../src/control.rs), [API](../src/server.rs), [backup](../src/backup.rs), and [credential implementation receipt](validation/m06-provider-credentials-implementation/IMPLEMENTATION.json).

### Management, operator control and observability

| Component | Implemented functionality | Current limit |
| --- | --- | --- |
| Web console/API | LAN-scoped HTTPS management; network/interface and policy editors; guarded changes; service pages; evidence/actions; detection rules; country upload; QoS; UTM; providers; qualification; audit; update/backup workflows | One administrator authority. Full role separation, MFA, directory login and dual approval are absent. |
| Authentication | Shared local administrator password for console/web; salted SHA-512-crypt with 100,000 rounds; bounded helper execution; per-peer/global attempt limits; memory-only sessions | Factory credentials remain until explicitly changed. This is an engineering onboarding design, not a hardened enterprise credential lifecycle. |
| Session policy | One-hour lifetime, 15-minute idle expiry, maximum 64 sessions; credential changes invalidate existing sessions | No federated identity, hardware authenticator or fine-grained API scopes. |
| HTTP protections | Bearer authentication; exact-origin checks; bounded bodies; no-store, nosniff, restrictive CSP and frame protections; escaped display of untrusted values | Actual browser CSP behavior/rendering is a separate browser gate; DOM execution alone does not prove it. |
| Privilege separation | Unprivileged HTTPS frontend, root local actuator, peer-credential checked private Unix socket, closed typed operations and bounded frames; separate inference and validator identities | The privileged controller and native daemons remain trusted. A compromised frontend can observe submitted credentials and its TLS key. |
| Policy transactions | Revision checks; candidate validation; atomic nftables application; connectivity confirmation; timed rollback; durable state/audit and recovery | A passing syntax check alone is not packet-path validation. Network/service changes use their explicit supervised restart transaction. |
| Service supervision | Exact owned process/link state, bounded recovery and restart budgets; deliberate off state; independent new DHCP-family observations and controls | A process-running result is not protocol convergence, successful peer authentication, time synchronization or lossless failover. |
| Audit | Hash-linked JSONL records, validation on open, bounded rotation and previous file retention; optional TLS remote forwarding with disk queue | The chain detects changes against its retained structure; root can replace it. It is not an external immutable ledger or a certified SIEM. |
| SSH | Explicit opt-in; retained authorized public keys; optional already-rotated shared password; LAN management listener scope; persistent Ed25519 host identity; exact process/cgroup lifecycle | One admin account with privileged appliance authority. Forwarding, tunnels, agent forwarding and X11 are disabled; this is not multi-user RBAC. |
| SSH advanced settings | Login grace, authentication attempts, sessions, unauthenticated connections, keepalive interval/count; Ed25519, RSA 3,072-8,192 and ECDSA P-256/P-384/P-521 public keys | Imported private keys and per-key authorized_keys options are rejected. Host identity is currently Ed25519. |
| Operational visibility | Interfaces and traffic counters, route/neighbor observations, connection view, service state, sensor health, scan outcomes, installation/persistence, update and restore state | BGP adjacency, WireGuard handshake/transfer, end-to-end HA replication, hardware utilization and continuous performance qualification are not comprehensive. |

Source: [authentication](../src/auth.rs), [frontend](../src/frontend.rs), [control boundary](../src/control.rs), [server](../src/server.rs), [storage/audit](../src/storage.rs), [SSH](../src/ssh.rs), [maintenance](../src/maintenance.rs), and [threat model](THREAT-MODEL.md).

### OS, installation, signed updates and recovery

AEGIS implements a real read-only SquashFS root, an early SHA-256 check before root mounting, and explicit writable runtime and persistent-state mounts. Runtime status independently inspects root filesystem/mount properties, the boot integrity receipt, state mount, backing device identity, writeability and controller-state placement. The status does not equate an installer message with proven persistence.

Optical-media state reuse compares the typed release identity, not controller or root-filesystem hashes. The review found that earlier engineering candidates reused the same `0.6.0`/600/4 identity despite implementation changes. The next engineering image therefore needs its own explicit release version before its media-preservation gate; full qualification and the final image's exact identity are recorded separately. A shared label must not be interpreted as byte-identical software or permission for an older controller to rewrite newer stored configuration.

| Area | Implemented behavior | Qualification/coverage boundary |
| --- | --- | --- |
| Architecture and boot | x86_64 appliance image; GRUB BIOS/UEFI paths; optical boot and installed slots; installation status and explicit legacy-media compatibility guard | This does not establish every board, NIC, disk controller or hypervisor. The current engineering image and the source Buildroot image are separate artifacts. |
| Immutable root | SquashFS; pinned root digest verified before mount; read-only root and explicit writable mounts; rejection controls for changed root payloads | No UEFI Secure Boot chain, TPM measured boot or continuous dm-verity block verification. Boot environment and root remain trusted. |
| Persistence | Dedicated state storage; disk-only reboot tests; compatibility checks before optical media may reuse an installed state directory | New controller/image persistence needs matching fresh tests. Historical 0.5 completion is not inherited by a new 0.6 image. |
| A/B update | Ed25519 trust keys; bounded manifest and kernel/initramfs/SquashFS payloads; hashes; architecture/compatibility/state-schema checks; sequence floor and anti-downgrade; inactive-slot staging | No arbitrary executable update hooks. Production trust provisioning and key custody remain deployment responsibilities. |
| Trial and rollback | Staged, armed, booted, confirming, confirmed/cancelled/rollback phases; boot-ID and uptime-bound health windows; management, firewall, network, state and service checks | New service dependencies must participate in the health gate. Physical power-loss and hardware failure qualification remain separate. |
| Encrypted export | AES-256-GCM with authenticated header; PBKDF2-HMAC-SHA256 at 600,000 iterations; fresh salt/nonce; bounded allowlist of files | Live persistent state is not encrypted at rest. Backup passphrase quality and off-appliance custody matter. |
| Restore | Inspection before staging; authenticated bounded content; atomic directory exchange, durable journal, restart and health confirmation; previous directory retained for rollback | Cross-schema migration is explicitly limited. Restored transient actions/evidence do not acquire live authority. |
| Protected backup material | Configuration, detection rules, country databases, management certificate, inspection CA, provider credentials/removal markers, VPN secrets and SSH host identity | The encrypted artifact contains sensitive authority; ordinary configuration JSON uses references. |
| Build/provenance | Source freezer, compiler/test receipts, preserved diagnostic ELFs, native-engine identity/notice inventories, immutable image comparisons and preserved failed runs | A complete new Buildroot 2026.08.2 userland build has not been completed. The historical feasibility receipt records its then-missing source closure and workspace constraints; recovered engineering tools do not establish a complete new userland build. |

Source: [update manager](../src/updates.rs), [backup/restore](../src/backup.rs), [appliance observations](../src/appliance_status.rs), [boot implementation](../appliance/buildroot/board/x86_64), [appliance guide](APPLIANCE.md), [qualification record](VALIDATION-0.6.md), and [Buildroot feasibility evidence](validation/m06-buildroot-feasibility/RESULTS.json).

### Explicit enterprise gaps

The implemented security boundaries are useful engineering controls, but comprehensive RouterOS equivalence and enterprise qualification are not established. Missing areas include full RBAC/MFA/AAA, production model-quality and poisoning evaluation, automatic learned signature/code deployment, complete protocol/peer-health dashboards, full application-state HA and fencing, hardware throughput/latency/scale testing, crash/power-loss qualification, and a new complete source-built userland image. The network and security chapters enumerate their additional protocol-specific gaps. These remain visible work items, not implied features.

## Qualification, preserved failures and release decision

**Current report assembly is in progress.** This chapter will be finalized from the exact new source, DOM, Python and guest receipts before the report is delivered. No prepared run is counted as a pass.

### Evidence already established on earlier exact inputs

The original frozen 0.5 source-native, engineering BIOS installation/persistence/legacy-media, and source UEFI installation/persistence gates were completed on their recorded inputs. They remain historical milestones. Changes to the controller, root image, startup script or diagnostics require matching new results; those older passes do not qualify the new 0.6 candidate.

The last complete earlier source matrix contained 591 ordinary passes, zero failures and 20 explicitly ignored native cases. The ignored native cases were not host passes. Its controller hash was `aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b`. The later image10 added the native bridge executable while retaining that controller. It had substantial component/packet results, but its product-supervisor UTM test failed during an asynchronous Squid reload. Both the failed run and successful component runs are preserved.

| Earlier image10 result | What it established | What it did not establish |
| --- | --- | --- |
| Full UTM/Geo/QoS case: PASS | TLS/ICAP/ClamAV pipeline, complete-object controls, archive restrictions, outages, Redis metadata, country decisions and queue counters in the tested topology | Universal malware detection, arbitrary encrypted applications, production throughput or a later controller |
| Strict TLS identity case: PASS | Selected valid identity and mismatch cases, IPv4/IPv6 identity handling and untrusted-chain refusal | Every TLS version/cipher, pinned client or mTLS deployment |
| Full-signature cold/archive profile: PASS | Actual signed-database load, bounded startup and selected native/parser positive and negative controls | Successful fresh online updates or an efficacy score against all malware families |
| Adaptive native-evidence coexistence: PASS | Actual ClamAV and Suricata observations, bounded local response, routed/proxy denial, benign control and expiry | External model efficacy, self-training or hard real-time response guarantees |
| Advanced services case: PASS | Selected NTS, IPv4 BGP/OSPF, relay, IPv6 address/RA/PD, VRRP/FTFW and durable TLS audit behavior | IPv6 BGP/OSPF peer parity, relay6 exchange, combined WireGuard-encrypted HA or every advanced option |
| Managed SSH case: PASS | Selected key/password/PTY/SFTP, refusal and lifecycle/identity-restore controls | Enterprise AAA/RBAC or arbitrary installed-hardware deployments |
| Product-supervisor UTM case: FAIL | Exposed a refused initial proxy connection during an unnecessary asynchronous ACL reload | A successful whole-product activation/restart gate |

The current source addresses that reload boundary through exact owned-state checks, serialized ACL snapshots and a distinct acknowledged listener after a real reload. The source17 whole-product attempt failed earlier, at its first UTM policy confirmation. The corrected source18 supervisor and component/coexistence acceptance is tracked separately below; neither historical failure is replaced by a source-only pass.

### Interrupted and failed runs remain part of the record

Source candidate10 run1 produced a release controller and compiled 30 of its 36 planned test harnesses, but stopped without a completed source-result receipt. It is recorded as interrupted/incomplete, not as a full pass or an invented compiler failure. Its frozen archive, logs and controller identity remain preserved.

Candidate10 run2 then built a new production controller from 343 frozen inputs. Its browser, console and core-service DOM suites completed 202 assertions, but the security workflow exposed a deterministic CA-generation deadlock: the administrative operation already held the policy mutex, and the new default-validity lookup attempted to acquire that same mutex through `snapshot()`. The complete Rust run was deliberately interrupted with its inputs unchanged so the defect could be corrected. Neither the compiled controller nor the partial DOM results qualify that candidate. The failed workflow and interrupted compilation are preserved. At that checkpoint, the correction was required to retain current-policy serialization and the prohibition on rotating an active UTM authority, followed by fresh complete source/UI qualification. The focused corrective scope and later complete source17 Rust and DOM/API gates are recorded below; native acceptance remains separately bound to its exact image.

The first new independent-services scoped run compiled successfully but had seven passing and three failing library tests. All three failures were the new recovery-ledger tests' temporary-directory authority setup: the fixture lacked the private 0700 mode required by the product state directory. The authority checks refused the fixture. That run and its exact 342-input snapshot are preserved; the fixture was corrected at a clean boundary before rerunning. UI corrections discovered during independent review were also applied at that boundary, not during a frozen execution.

The corrective CA/API scope then passed all 11 integration tests, including bounded actual certificate generation with saved-default and explicit-override lifetimes, authentication refusal, pending-policy refusal and active-UTM refusal. Its complete 343-input snapshot remained unchanged. Source run3 used frozen manifest `9cc49c73d68ea091dd6a81455a3f1675d8d692038855cffb8aa4134f69059e40`. Its matching Python gate passed 138 registered methods, 219 separate namespace-guard cases and four actual SquashFS metadata checks. These are separate groups, not an additive count of packet or installed-appliance tests.

That production controller, SHA-256 `45ee2a38c00d4a73c745861cdc836eed513da875aa739b1bbfc940f0bf3907dc`, passed all 256 actual-controller DOM assertions: 106 browser-smoke, 53 console, 43 core-service and 54 security workflow assertions, with zero failures. All 343 frozen inputs remained unchanged. This exercises served application code, real local lab APIs and the isolated provider worker; it does not establish rendered pixel geometry, actual browser CSP behavior or native packet enforcement.

The complete Rust run3 then compiled successfully and finished all 39 harnesses plus the separate documentation-test stage: **652 passed, two failed, and 20 native-only cases were explicitly ignored**. All frozen inputs remained unchanged. The first failure was an older retained-pool test that still expected an interface disable to delete the custom pool cache, conflicting with the new retention contract. The second was a provider-backup fixture that omitted the administrator credential required by backup validation. The complete failed run is preserved. The correction updates the retention assertion while retaining readdress/rename checks and adding explicit-delete/reopen coverage; the backup fixture now performs a real disposable lab login and checks credential inclusion and restoration. Neither correction weakens product backup validation.

A separate review also found a real uncovered DNS regression: the independent DHCPv6 process's `port=0` suppressed dnsmasq's automatic DHCPv6 DNS and RA RDNSS when an operator left the DNS list empty. The existing native family fixture used explicit DNS addresses and did not exercise that case. Pinned source and Debian patch inspection established the cause. The compiler correction selects a same-interface link-local default only where core LAN DNS is enabled and configured to listen; explicit lists remain unchanged. At that checkpoint, new source and native coverage, UI guidance, and a fresh complete frozen qualification were required. The later complete source17 Rust and DOM/API gates cover the corrected source/UI; the managed-family packet result remains a separate exact-image qualification. The run3 controller and its positive DOM/Python scopes are not relabeled as qualification of the changed source.

The first corrective scope has passed **51 tests, with zero failures and one explicitly ignored native-fixture exporter**. Its 343 inputs remained unchanged. This comprises 15 retained-pool/library regressions, 11 independent-service cases, eight provider-credential cases and 17 Advanced cases; 218 other library tests were filtered out of this focused execution. The reviewed native DNS extension was then applied at a clean boundary. It preserves all eight existing family-switch stages and adds positive automatic-DNS, DNS-disabled and interface-excluded scenarios, plus two ordinary parser tests. The native positive requires a real query to the advertised resolver; negative cases require live DHCPv6 and RA responses without DNS options, so silence cannot count as a pass. The focused parser/compilation gate then passed three ordinary parser cases, with zero failures and the single native aggregate explicitly ignored. This confirms compilation and parser controls, not packet execution.

### Recovered checkpoint15 source revision

Candidate10 source run4 freezes 343 inputs under manifest `4da465ead14d4533f36764346c042539944951b49e0470dd25c184f3085327ea`. Eight source/test/UI paths differ from failed run3: the automatic IPv6 DNS correction and its coverage, the two fixture corrections, and their associated UI guidance. The production release build succeeded and produced the 9,300,664-byte controller `1d94dd4831c9907f816b4f9b2ca6f5ba3b142f306e3c2f5eaf73f5a82edc5332`, reporting version 0.6.0. The durable checkpoint captured its complete 39-harness Rust matrix and separate documentation-test stage while still running. A later conversational completion claim was not accompanied by a final receipt in the recovered files, so it is not substituted for the fresh continuation gate.

The matching Python gate passed 138 registered methods, 219 separate namespace-guard cases and four actual SquashFS metadata checks. The matching actual-controller DOM/API gate passed all 256 assertions across four suites, with zero failures. Both rechecked all 343 frozen inputs unchanged. The DOM result exercises the served application and real local lab APIs; it does not establish browser rendering, actual browser CSP behavior, packet enforcement or installed persistence. At checkpoint15, image11 construction and its native/BIOS/UEFI gates were still pending. This continuation instead builds the separately identified engineering12 image from its completed final source gate.

Evidence: [corrective 51-test scope](validation/m06-run3-corrective-scope/run1-passed/PRESERVATION.json), [native parser scope](validation/m06-run3-corrective-scope/native-parser-run1-passed/PRESERVATION.json), [run4 production identity](validation/m06-source-candidate10-run4-early-checkpoint/PRESERVATION.json), [matching Python gate](validation/m06-python-candidate10-run4/PRESERVATION.json), and [matching DOM/API gate](validation/m06-dom-candidate10-run4/PRESERVATION.json).

### Continuation16 browser synchronization finding

The first continuation DOM matrix preserved a real failed run: the browser workflow completed 71 assertions, then a detection-source save returned HTTP 422 because its expected revision was stale. The other suites completed 53 console, 43 core-service and 68 security assertions. Those 235 successful assertions do not make the four-suite matrix a pass.

The cause was the test's rollback barrier. It waited for the written rules file and a separate API observation, then used a UI condition that was already true before the UI's asynchronous refresh finished. A controlled 250 ms delay reproduced submission of revision 5 after the API had confirmed rollback revision 6. The server correctly refused that stale write. A scratch-only correction waits for the rendered Rules revision to equal the confirmed API revision before opening the next form. With the same delay and exact production controller, all 106 browser assertions then passed without changing product behavior or retrying a mutation. The reviewed test-only patch was applied at a clean source-freeze boundary and committed alone as `51df038544d975e1cbb35b06451af3234eae2ae8`. A fresh complete source gate and all four DOM suites then passed. The causal probe remains separately scoped evidence.

Evidence: [failed bound DOM matrix](validation/m06-continuation16/dom-current/RESULTS.json) and [synchronization triage](validation/m06-continuation16/dom-stale-revision-triage/).

### Completed source17 continuation and engineering image

Qualification16 and qualification17 each completed 664 ordinary Rust passes, zero failures and 20 explicitly ignored native registrations across 39 harnesses and the separate documentation target. Independent review reparsed all 40 target results and checked 125 command receipts and 250 logs for each run. The source17 345-input manifest is `0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9`. The only source-snapshot difference between those runs is the reviewed browser synchronization test; their production controller is byte-identical.

The source17 controller contains 9,301,560 bytes and has SHA-256 `5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6`, reporting version 0.6.0. The complete source17 results are bound by SHA-256 `4ded6280a18c83a61adcf9f5bc9f8ae4ed2c0b932279903c63115acde66e52f7`. Complete copies of both qualification directories retain the frozen source archive, controller, diagnostic binaries and every command receipt and log.

The source17 DOM/API matrix passed 106 browser-smoke, 53 console, 43 core-service and 68 security assertions, totaling 270. The security suite includes 54 real-controller workflows and 14 explicitly injected native-observation rendering checks. All four suites completed without a failed suite or JavaScript error, and all 345 inputs and the controller remained unchanged. These checks establish served-code and local laboratory API behavior; browser pixels, real CSP enforcement and native packets remain outside this DOM scope.

The source17 Python gate independently passed 155 registered methods, 219 namespace shell guards and four actual SquashFS metadata checks. All 345 source inputs again remained unchanged. Its builder checks are already included in the 155-method total. These groups are reported separately from Rust tests and native registrations.

The guarded builder produced `0.6.0-engineering12`, release sequence 600 and state schema 4. Its 114,589,696-byte ISO has SHA-256 `d9b36d9bad145d00bb92fbfd66b89f79303a9fa15802b5c57f9708a49cf61056`; the immutable root is `9f85aa07fc5d59f7f3cdf3a5b1ddb39ae2e5796bfe8bd77bcaeff134526e3be5`. Complete packaged-root comparison permits exactly `usr/bin/aegis`, `etc/init.d/S40aegis` and `etc/aegis/release.json` to change. The kernel, native engines and dependency foundation retain their pinned identities. Full root, bootstrap and ISO readback passed; the image manifest is `0efa3a363ea947534d6b6a2cc2821d9cb6d99e6f221216782a9d77eb51afeacf`. Image construction alone does not qualify runtime behavior.

The source17 diagnostic media contains its preserved diagnostic executables and the exact recovered peer-engine and signature inputs. Complete ISO readback verified 3,025 records; the 290,045,952-byte diagnostic ISO is `c0053f7c32c1fc444ce44ce96c5db55eeb885774900e557c9b7fc8d3f578fa37`. Three fixture exporters and the separately supplied current-country CSV import passed during preparation. Of the 20 registrations ignored by the ordinary source17 gate, these four ran successfully during preparation and nine distinct registrations later passed in the [native batch](validation/m06-continuation16/native-batch-production17/VERIFIED-RESULT.json). The UTM supervisor registration failed, and the other six registrations were not executed on source17 before that work paused. These dispositions remain separate from the 664 ordinary source passes and from the supplemental granular-firewall shell gate. The [source17 registration inventory](validation/m06-continuation16/source-final/source-results.json) and [preparation receipt](validation/m06-continuation16/native17-preparation/PREPARATION.json) preserve the exact accounting.

Evidence: [independent source transition](validation/m06-continuation16/source-transition/RESULTS.json), [complete source17 result](validation/m06-continuation16/source-final/source-results.json), [source17 DOM result](validation/m06-continuation16/dom-final/RESULTS.json), [source17 Python result](validation/m06-continuation16/python-final/RESULTS.json), [image identity](validation/m06-continuation16/engineering12-build/IMAGE-MANIFEST.json), and [source17 diagnostic preparation](validation/m06-continuation16/native17-preparation/PREPARATION.json).

### Engineering12 native results from source17

The source17 diagnostic batch passed nine ignored native registrations: five control-boundary cases, mark copying, geographic/QoS enforcement, geographic management, and DNSSEC. The unknown-peer control case actually ran as the unprivileged `nobody` account. The same batch also passed the separate granular-firewall compiler/readback shell gate, which observed 13 chains, two sets and 34 rules. The shell gate is additional evidence, not another Rust registration. This batch completed in 220.297 seconds with its source, image, media and harness identities unchanged.

The separate product-supervisor UTM case **failed** during the first policy confirmation after enabling UTM. The control client reported `Connection reset by peer` (OS error 104). The recorded policy activation took approximately 181 seconds while the antivirus engine loaded its preserved signed database; the controller and supervisor remained alive, and the subsequent exact-PID readiness check passed. This failure precedes the historical image10 initial-proxy-fetch failure and does not reproduce that earlier failure's stage. No successful source17 whole-product UTM activation/restart result is claimed.

A bounded source review found synchronous Runtime mutex waits inside the two async control workers, including EVE telemetry, autonomous maintenance and request handlers. Separate disposable-guest diagnoses observed control requests stall while an administrative transaction held the mutex, then recover when it released. The longer case held the lock for 170,012 milliseconds: all 33 Status probes and all 33 Health probes reached their independent two-second client deadlines. The single valid confirmation after release succeeded in 125 milliseconds, followed by exact-PID health in 12 milliseconds. Neither the short cases nor this longer case observed the original connection reset. Worker starvation is observed; the exact reset mechanism, including any admission-capacity race, remains a separate question. All 345 source17 inputs remained unchanged through both diagnoses, and the original failures and successful batch evidence remain intact.

Evidence: [source17 batch verification](validation/m06-continuation16/native-batch-production17/VERIFIED-RESULT.json) and [source17 UTM failure facts](validation/m06-continuation16/utm-supervisor-engineering12-failed/FACTS.json). Advanced-service, SSH, current-dataset capacity and installed lifecycle checks were not counted as source17 passes when execution paused for this defect.

### Source18 control scheduling correction and acceptance status

Commit `e508f0ad56e7257948f299805af44c08857e1402` changes exactly five frozen inputs. Complete control dispatch now runs on a blocking worker through the active runtime handle. One shared admission permit covers both physical dispatch completion and connection response handling. A reply deadline can abort work that has not started; started work may finish after timeout or disconnect and retains its permit until completion. Timeout does not imply transaction rollback. The eight-slot admission limit, authentication checks, framing bounds and policy-confirmation window are retained.

The complete EVE maintenance iteration, autonomous analysis iteration and detached provider-assessment run also execute off the async workers. The EVE reader retains its existing offsets and health accounting; the loops await each iteration. The assessment run retains its shared inference permit, cancellation/deadline checks, credential-generation checks and durable terminal update. Independent comparison found its original body and the EVE inner body unchanged except indentation.

Five ordinary host regressions cover current-thread runtime support, started nested work after reply timeout, abandoned waiters, backpressured response writing and cancellation of queued work. One added native registration tests actual Unix control responsiveness with two async workers and a held administrative lock, using a bounded number of requests below the admission limit. All five previous native control selectors remain, including the actual unprivileged-peer case. These are expected registration additions, not completed passes until their matching gates run.

Source18 is frozen at 345 inputs with manifest `2ee311975902052a2d4d99dc4cd82349cb6e369ccbac601e6725aa967e87ad81`. Its repeated Python gate passed 155 registered methods, 219 namespace checks and four SquashFS metadata checks with all inputs unchanged. The complete Rust rebuild and subsequent controller/image acceptance are in progress at this checkpoint. The original source17 controller remains explicitly identified until its qualified replacement is available. No source18 extended diagnosis has been executed. Admission saturation under a long operation and first-attempt native UTM confirmation remain acceptance questions; the added short transport regression alone cannot answer them.

### New full Buildroot image remains a separate blocker

The historical feasibility review checked the Buildroot 2026.08.2 archive and selected configuration/package/Cargo closure metadata and recorded source-download and workspace constraints at that time. This continuation recovered the exact Rust version and authenticated host/peer packages needed for its bounded engineering qualification, so the old network constraints are not presented as a new current access test. A full expanded Buildroot userland rebuild has still not been completed. The engineering derivative retains the separately pinned native-engine foundation; its identity and test results remain distinct from a new complete source-built appliance.

The engineering image uses separately pinned native engines and a source-bound controller. It is a useful and explicit test artifact, but it is not a substitute for a complete new Buildroot userland provenance and boot qualification. Disk/RAM planning values in the feasibility record are estimates, not measured minimum product requirements.

### Criteria for an enterprise release claim

The implemented source and successful individual cases must be followed by a complete exact-input source/DOM/Python result; a matching immutable image and native suite; BIOS and UEFI installed disk-only persistence, legacy-media preservation and update/restore results; a reproducible complete source build; and representative hardware, scale, latency, long-duration, failure and recovery qualification. Protocol and administration gaps in this report also remain product work, independently of test success.

A clean test matrix would establish the tested implementation's behavior. It would not turn absent IPsec, downstream IA_PD, RBAC, application-state HA or other missing features into implemented capabilities, nor establish a guarantee against all threats.

Evidence: [historical complete source](validation/m06-source-candidate9), [interrupted source](validation/m06-source-candidate10-interrupted-run1), [independent service contract](validation/m06-independent-dhcp-services/SERVICE-CONTRACT.json), [native case accounting](validation/m06-native-case-coverage/RESULTS.json), [preserved supervisor failure](validation/m06-utm-supervisor-candidate10/run2-failed), [Buildroot feasibility](validation/m06-buildroot-feasibility/RESULTS.json), and the exact new receipts added to the final revision of this chapter.

## Supplied program-path cross-reference

All 101 regular-file/symlink entries under the observed nova/bin trees are listed below. Matrix identifiers refer to the detailed routing/VPN/operations chapter. A cross-reference identifies a comparison topic, not runtime equivalence. Paths with no established mapping remain opaque. The complete 893-entry filesystem inventory is retained separately; neither this table nor the static inventory proves proprietary behavior.

| Observed package path | Kind | Bytes / target | Matrix topics |
| --- | --- | --- | --- |
| /bndl/advanced-tools/nova/bin/ddns | file | 34416 | O06 |
| /bndl/advanced-tools/nova/bin/fping | file | 21776 | O10 |
| /bndl/advanced-tools/nova/bin/macscan | file | 21924 | O10 |
| /bndl/advanced-tools/nova/bin/netwatch | file | 67440 | O11 |
| /bndl/advanced-tools/nova/bin/pspeed | file | 21812 | O10 |
| /bndl/advanced-tools/nova/bin/scanner | file | 38600 | O10 |
| /bndl/advanced-tools/nova/bin/wakeonlan | file | 17676 | O11 |
| /bndl/dhcp/nova/bin/dhcp | file | 305960 | S04, S05, S06, S09, S10 |
| /bndl/dhcp/nova/bin/dhcpclient | symlink | dhcp | S03, S08 |
| /bndl/hotspot/nova/bin/hotspot | file | 236036 | O05 |
| /bndl/ipv6/nova/bin/ippool6 | file | 38492 | S06, S08, S09 |
| /bndl/ipv6/nova/bin/radvd | file | 71512 | S07 |
| /bndl/ppp/nova/bin/ppp | file | 577776 | V06 |
| /bndl/ppp/nova/bin/ppp-worker | symlink | ppp | Opaque role; no equivalence claim |
| /bndl/security/nova/bin/ipsec | file | 491612 | V05 |
| /bndl/security/nova/bin/ipsec-worker | symlink | ipsec | V05 |
| /bndl/security/nova/bin/ssh | file | 212764 | O01 |
| /bndl/security/nova/bin/sshd | symlink | ssh | O01 |
| /bndl/ups/nova/bin/ups | file | 55000 | O12 |
| /bndl/ups/nova/bin/ups-waker | file | 17708 | O12 |
| /bndl/wifi/nova/bin/ww2 | file | 1169500 | I07 |
| /nova/bin/agent | file | 26036 | O13 |
| /nova/bin/apptraffic | file | 46680 | Opaque role; no equivalence claim |
| /nova/bin/arpd | file | 17676 | Opaque role; no equivalence claim |
| /nova/bin/backup | file | 22060 | Opaque role; no equivalence claim |
| /nova/bin/bridge2 | file | 268708 | I02, I03 |
| /nova/bin/btest | file | 79932 | O10 |
| /nova/bin/bth | file | 59176 | V09 |
| /nova/bin/cerm | file | 984328 | Opaque role; no equivalence claim |
| /nova/bin/cerm-worker | symlink | cerm | Opaque role; no equivalence claim |
| /nova/bin/cloud | file | 162004 | O06 |
| /nova/bin/crossfig | file | 104088 | O13 |
| /nova/bin/detnet | file | 67496 | O13 |
| /nova/bin/discover | file | 96260 | Opaque role; no equivalence claim |
| /nova/bin/diskd | file | 338764 | Opaque role; no equivalence claim |
| /nova/bin/dot1x | file | 116868 | O05 |
| /nova/bin/email | file | 46952 | O11 |
| /nova/bin/figman | file | 207936 | O13 |
| /nova/bin/fileman | file | 153944 | O08 |
| /nova/bin/ftpd | file | 34384 | O08 |
| /nova/bin/graphing | file | 140848 | O04 |
| /nova/bin/igmpproxy | file | 63212 | R11 |
| /nova/bin/installer | file | 129212 | Opaque role; no equivalence claim |
| /nova/bin/ippool | file | 34344 | S04 |
| /nova/bin/keyman | file | 55444 | Opaque role; no equivalence claim |
| /nova/bin/kidcontrol | file | 50932 | Opaque role; no equivalence claim |
| /nova/bin/lcdstat | file | 215136 | I07, O12 |
| /nova/bin/led | file | 83984 | I07, O12 |
| /nova/bin/letsencrypt | file | 116596 | Opaque role; no equivalence claim |
| /nova/bin/loader | file | 87092 | O13 |
| /nova/bin/log | file | 92244 | O03 |
| /nova/bin/login | file | 158284 | O02 |
| /nova/bin/logmaker | file | 63000 | O03 |
| /nova/bin/macping | file | 30232 | V09 |
| /nova/bin/mactel | file | 42712 | V09 |
| /nova/bin/mepty | file | 30332 | Opaque role; no equivalence claim |
| /nova/bin/mesh | file | 75460 | I07 |
| /nova/bin/mode | file | 75688 | Opaque role; no equivalence claim |
| /nova/bin/modprobed | symlink | moduler | Opaque role; no equivalence claim |
| /nova/bin/moduler | file | 694872 | O13 |
| /nova/bin/mproxy | file | 72188 | Opaque role; no equivalence claim |
| /nova/bin/mtget | file | 63388 | Opaque role; no equivalence claim |
| /nova/bin/natpmp | file | 46848 | O07 |
| /nova/bin/net | file | 1530168 | I01, R04, Q01, Q02 |
| /nova/bin/ntp | file | 71572 | T01, T02 |
| /nova/bin/panicsl | file | 13388 | O13 |
| /nova/bin/parser | file | 766028 | O13 |
| /nova/bin/ping | file | 46840 | O10 |
| /nova/bin/portman | file | 50984 | O12 |
| /nova/bin/profiler | file | 38544 | O11 |
| /nova/bin/ptp | file | 84028 | T02 |
| /nova/bin/quickset | file | 137320 | Opaque role; no equivalence claim |
| /nova/bin/radius | file | 55192 | O05 |
| /nova/bin/resolver | file | 153968 | S01, S02 |
| /nova/bin/resolver_ctl | file | 13476 | S01 |
| /nova/bin/romon | file | 88208 | V09 |
| /nova/bin/route | file | 1569168 | R01, R02, R03, R04, R05, R06, R07, R08, R09, R11 |
| /nova/bin/rproxy | file | 34588 | O09 |
| /nova/bin/rtrace | file | 21896 | Opaque role; no equivalence claim |
| /nova/bin/sermgr | file | 47012 | O12 |
| /nova/bin/sertcp | file | 42724 | O12 |
| /nova/bin/sniffer | file | 67380 | O10 |
| /nova/bin/snmp | file | 198992 | O04 |
| /nova/bin/socks | file | 67312 | O09 |
| /nova/bin/socksify | file | 38360 | O09 |
| /nova/bin/ssld | file | 124972 | Opaque role; no equivalence claim |
| /nova/bin/sstore | file | 42664 | O13 |
| /nova/bin/sys2 | file | 289948 | O13 |
| /nova/bin/telnet | file | 25956 | Opaque role; no equivalence claim |
| /nova/bin/telser | file | 34468 | Opaque role; no equivalence claim |
| /nova/bin/tftpd | file | 38680 | O08 |
| /nova/bin/traceroute | file | 38424 | O10 |
| /nova/bin/trafficgen | file | 104272 | O10 |
| /nova/bin/trafflow | file | 30172 | O04 |
| /nova/bin/undo | file | 34224 | O13 |
| /nova/bin/upnp | file | 141392 | O07 |
| /nova/bin/user | file | 80136 | O02 |
| /nova/bin/vrrp | file | 92116 | H01, H02, H03 |
| /nova/bin/watchdog | file | 34508 | O11 |
| /nova/bin/wproxy | file | 141996 | O09 |
| /nova/bin/www | file | 137840 | O02 |

Source: [complete static inventory](validation/m06-routeros-supplied-package-audit/reproduced-inventory.json) and [program index](validation/m06-routeros-supplied-package-audit/PROGRAM-PATHS.json).


## Supplemental reconciliation of the supplied RouterOS installer image

### Corrected scope of the supplied references

The supplied `install-image-7.24.img` contains **15 distinct NPK packages**, not only installer boot files. Its `/11.npk` is byte-for-byte identical to both separately uploaded system NPKs. The image therefore contributes **14 additional package containers** to the supplied reference set. This supplements the earlier system-only audit; the original inventory and its qualification limits remain preserved. No Aegis source feature changed during this reconciliation. [Evidence: `validation/m06-continuation16/routeros-reference-reconciliation/RESULTS.json`, `CONTENT-COMPARISON.json`.]

The two external files are each 20,709,974 bytes with SHA-256 `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2`. The 134,217,728-byte image has SHA-256 `7f8fee513d4572e11ee8427d517e01ee81272c7daadf7bfd62a50648e4f5abaa`. All three inputs were rechecked unchanged after inspection. The image is a FAT32 volume starting at byte zero, labelled `Install`, with SYSLINUX OEM identification, 512-byte sectors, 262,144 total sectors, two equal FAT copies and no hidden-sector offset. The bytes in the legacy partition-table area belong to the volume boot record and were not treated as a partitioned disk. [Evidence: `RESULTS.json`, `IMAGE-INVENTORY.json`.]

The complete live FAT directory inventory has 23 regular files and two directories. Fifteen files are NPKs; the other eight are `/ldlinux.sys`, `/linux`, `/ldlinux.c32`, `/syslinux.cfg`, `/CHOOSE`, `/autorun.scr`, `/EFI/BOOT/refind.conf` and `/EFI/BOOT/BOOTX64.EFI`. The two small boot configurations name `/linux` and installer command-line options. `/CHOOSE` and `/autorun.scr` are empty. The image’s `/linux` bytes exactly match the system package’s `/boot/EFI/BOOT/BOOTX64.EFI`, both in its SquashFS and its compressed boot record. This is content identity, not a successful boot or installation claim. [Evidence: `IMAGE-INVENTORY.json`, `CONTENT-COMPARISON.json`.]

### Complete package inventory

Every NPK carries the internal architecture label `i386`, channel label `stable` and raw four-byte version field `00661807`. The human-readable `7.24` version is the supplied media/filename label; this review preserves the raw internal encoding rather than assigning an unverified decoder to it. Architecture labels also do not describe every contained object: observed ELF headers include 171 32-bit x86 objects and 483 64-bit x86 objects across the packages. Package labels, opaque container records and file hashes do not authenticate vendor origin or establish a supported release. [Evidence: all `package-*.json` files and `PROGRAM-INVENTORY.json`.]

The counts below include each package root and count overlapping paths once per package. They are a sum of package inventories, not a merged installed filesystem. “Program metadata” selects executable-mode regular files, all ELF-header regular files and non-directory `bin`/`sbin` paths; it includes libraries, kernel modules and symlinks and is not a feature count.

| Image path / package | NPK bytes | Filesystem entries: directories / files / links | Program metadata entries |
|---|---:|---|---:|
| `/1.npk` — `calea` | 24,721 | 7: 5 / 2 / 0 | 2 |
| `/2.npk` — `container` | 1,163,409 | 280: 42 / 237 / 1 | 235 |
| `/3.npk` — `dude` | 1,409,169 | 157: 12 / 144 / 1 | 4 |
| `/4.npk` — `gps` | 24,721 | 13: 8 / 4 / 1 | 3 |
| `/5.npk` — `iot` | 589,969 | 23: 9 / 13 / 1 | 12 |
| `/6.npk` — `netinstall` | 77,969 | 13: 8 / 4 / 1 | 3 |
| `/7.npk` — `openflow` | 82,065 | 19: 12 / 6 / 1 | 4 |
| `/8.npk` — `option` | 2,007,185 | 419: 5 / 4 / 410 | 411 |
| `/9.npk` — `python3` | 16,994,449 | 2,529: 202 / 2,319 / 8 | 58 |
| `/10.npk` — `rose-storage` | 5,251,217 | 117: 38 / 75 / 4 | 76 |
| `/11.npk` — `system` | 20,709,974 | 893: 276 / 582 / 35 | 540 |
| `/12.npk` — `tr069-client` | 159,889 | 15: 8 / 6 / 1 | 5 |
| `/13.npk` — `ups` | 37,009 | 14: 8 / 5 / 1 | 4 |
| `/14.npk` — `user-manager` | 413,841 | 44: 20 / 23 / 1 | 4 |
| `/15.npk` — `wireless` | 1,151,121 | 45: 19 / 25 / 1 | 20 |

Across all 15 packages, the inventory contains **4,588 filesystem entries: 672 directories, 3,449 regular files and 467 symlinks**. Every regular file was content-hashed, covering 136,688,608 decoded bytes. The complete program metadata index has 1,381 entries. The additional 14 packages contribute 3,695 filesystem entries beyond the 893 system-package entries. Every package’s complete section hashes, file names, types, modes, sizes, regular-file hashes, symlink targets and observed ELF headers are retained in its JSON inventory. Symlink targets were recorded as data and never followed on the host. [Evidence: `PACKAGE-SUMMARY.json`, `PROGRAM-INVENTORY.json`, all `package-*.json` files.]

The historical system inventory was reproduced byte-for-byte: SHA-256 `fff40bc3ab647056d66644d2981496cb26ee5126066b3fd93481dde2a9a6014e`. Its 893 filesystem metadata records and all 11 previously selected file hashes agree with this broader scan. An independent native SquashFS reader reproduced the hash and length of the smallest nonempty and largest regular file in each package, **30 comparisons**, including the 24,457,000-byte Python interpreter. These are static decoder cross-checks, not vendor execution or native feature tests. [Evidence: `VERIFICATION.json`.]

Package containers are distinct even when some payload files overlap. All five regular files in the standalone `ups` package match the corresponding `/bndl/ups` files in `system`. Other nontrivial shared payloads include the `exportfs.ko` module in `container` and `rose-storage`, and the filesystem checker in `rose-storage` and `system`. No install selection, package mount order or file-override behavior was inferred from these matches. [Evidence: `CONTENT-COMPARISON.json`.]

### Additional package coverage and remaining Aegis gaps

The following comparison covers all 14 newly identified package containers. It distinguishes observed supplied paths from the managed features exposed by Aegis. The source review covers the closed `Policy`, `AdvancedConfig` and `NetworkConfig` structures, the API route registry, operational compilers and appliance build profile. `SOURCE-SCOPE.json` binds 49 reviewed source/configuration files and records supporting searches. A missing keyword alone is not treated as proof. No package-specific runtime parity is established by this comparison. [Evidence: `COVERAGE.json`, `SOURCE-SCOPE.json`.]

#### Additional package 1: calea — CALEA-labelled interception package

**Supplied contents.** `/nova/bin/calea` and a numeric console metadata file are present. The embedded package description identifies an electronic-surveillance role; this is a label observation. The binary and metadata were not used to derive an operational interception specification. [Evidence: `package-calea.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The granular firewall has bounded logging, NFLOG and trace fields. Remote audit export handles the controller audit stream. There is no managed CALEA service, interception target or collector lifecycle, delivery protocol, or compliance qualification. Firewall logging and audit export do not establish that product feature. [Source: `src/granular_firewall.rs::Logging/Nflog/Tracing`, `src/advanced.rs::RemoteLogging`, `src/advanced.rs::compile`.]

#### Additional package 2: container — Container and app management

**Supplied contents.** `/nova/bin/apps`, `/nova/bin/container`, associated metadata and kernel modules are present. Module paths include overlayfs, Ceph, netfilter and device drivers. These paths establish packaged objects; they do not show which workloads, privileges, devices or architectures the installer enables. [Evidence: `package-container.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis isolates its inference worker with a fixed process boundary and bounded typed requests. The product exposes no general container image registry, import, deployment, volume, network or workload lifecycle. The inference worker is an internal security boundary, not a container hosting API. [Source: `src/worker.rs::WorkerRequest`, `src/worker.rs`, `src/advanced.rs::AdvancedConfig`, `src/server.rs::router`.]

#### Additional package 3: dude — Network monitoring and management

**Supplied contents.** `/nova/bin/dudes` plus web and supporting assets are present. Their exact polling, discovery, mapping, agent and licensing behavior remains unqualified. [Evidence: `package-dude.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** `Monitor::snapshot` reports this appliance’s CPU, memory, disks, interface counters and bounded traffic history. There is no managed multi-device monitoring server, remote-device inventory, SNMP poller, topology-map editor or Dude interoperability layer. Local appliance observability is the bounded implemented scope. [Source: `src/dashboard.rs::Monitor::snapshot`, `src/server.rs::dashboard_get`, `src/server.rs::router`.]

#### Additional package 4: gps — GPS and reference clocks

**Supplied contents.** `/nova/bin/gps` plus web/console metadata are present under the GPS package label. No device or satellite receiver was exercised. [Evidence: `package-gps.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Time configuration selects network NTP/NTS servers, public trust material and optional scoped NTP serving. No GPS receiver, serial input, PPS source or chrony reference-clock configuration is exposed. A network time service is not evidence of managed GPS hardware support. [Source: `src/advanced.rs::TimeConfig`, `src/advanced.rs::TimeServer`, `src/advanced.rs::compile`.]

#### Additional package 5: iot — IoT-related programs and protocols

**Supplied contents.** Program paths are `/nova/bin/bluetooth`, `lora`, `lora-updater`, `lora-worker`, `modbus`, `mqtt` and `wiliot`. The full paths, hashes and ELF headers are retained. In particular, `wiliot` and helper names remain opaque roles without a reviewed runtime specification. [Evidence: `package-iot.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis provides typed IP interfaces, firewall policy and the separately enumerated advanced network services. There are no managed Bluetooth, LoRa, MQTT, Modbus or Wiliot service/device configurations, brokers, gateways, provisioning flows or native interoperability cases. Generic IP transport and port rules do not implement these endpoints. [Source: `src/network.rs::NetworkInterface`, `src/policy.rs::Policy`, `src/advanced.rs::AdvancedConfig`, `src/server.rs::router`.]

#### Additional package 6: netinstall — Network installer package

**Supplied contents.** `/nova/bin/netinstall` is present. The description label refers to installation between RouterBOARD devices; no wire protocol, device model or recovery behavior was verified. [Evidence: `package-netinstall.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The Aegis installation script handles selected local BIOS/UEFI media and eligible disks, with existing-state preservation and explicit boot identity checks. There is no RouterBOARD Netinstall protocol, network installer service or remote vendor-device recovery implementation. Aegis’s own local installation path has a separate native qualification boundary. [Source: `appliance/validation/install.sh`, `appliance/buildroot/board/x86_64/post-build.sh`, `src/appliance_status.rs`.]

#### Additional package 7: openflow — OpenFlow-labelled package

**Supplied contents.** `/nova/bin/ofclient` and `/lib/modules/5.6.3-64/misc/openflow.ko` are present. The package name and paths do not establish protocol versions, controller compatibility or working datapath behavior. [Evidence: `package-openflow.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis generates its own deterministic nftables policy and manages typed Linux topology. No OpenFlow controller endpoint, switch agent, flow-table API, controller discovery or protocol interoperability is exposed. [Source: `src/granular_firewall.rs`, `src/policy.rs::compile_nft`, `src/network.rs::NetworkConfig`, `src/server.rs::router`.]

#### Additional package 8: option — Shell/toolbox package and opaque helper

**Supplied contents.** The filesystem contains `/bin/busybox`, 410 symlinks across the package, `/bin/keygen` and two regular web metadata/assets. `busybox` has a 32-bit x86 ELF header; `keygen` has a 64-bit x86 ELF header. The name `keygen` is retained as an opaque program identity; no purpose, entitlement, licensing behavior or provenance is inferred from that name. [Evidence: `package-option.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The Aegis build profile configures its own BusyBox-based system and an ARPING fragment for interface transitions. No equality of applet selection, shell behavior, vendor tooling or the opaque helper is established. A common component name is infrastructure overlap rather than RouterOS package compatibility; none of these supplied binaries was imported. [Source: `appliance/buildroot/configs/aegis_x86_64_defconfig`, `appliance/buildroot/board/x86_64/busybox.fragment`, `appliance/buildroot/board/x86_64/post-build.sh`.]

#### Additional package 9: python3 — Python interpreter and library environment

**Supplied contents.** The package label describes Python 3.11.13. The inventory contains `/bin/python3.11` (24,457,000 bytes), interpreter aliases, pip/2to3/idle/pydoc helpers and library/test files. The interpreter’s bytes were hashed as bounded blocks and independently compared through unsquashfs; it was never run or imported. [Evidence: `package-python3.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Python is used by host-side build, image and validation helpers. The reviewed Buildroot profile and product API do not expose a managed Python application environment, package installation, script scheduling or general customer-code execution. Host build tools do not establish a target appliance scripting feature. [Source: `appliance/buildroot/board/x86_64/post-build.sh`, `appliance/buildroot/board/x86_64/post-image.sh`, `appliance/buildroot/configs/aegis_x86_64_defconfig`, `src/server.rs::router`.]

#### Additional package 10: rose-storage — Storage and network storage

**Supplied contents.** The package includes `btrfs`, `e2fsck`, `fio`, `mdadm`, `mkfs.xfs`, `nvme`, `rsync`, `sedutil-cli`, `smartctl`, `switchtec`, XFS tools and `/nova/bin/filesync`. Module paths cover RAID/device mapper, NVMe fabrics/TCP, iSCSI, NFS and related filesystems. The embedded description also names SMB. That label does not establish an active or interoperable SMB implementation. [Evidence: `package-rose-storage.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis observes local disk state and manages its own installation/state volumes. Its administrator SSH endpoint offers bounded internal SFTP. There is no managed RAID/storage-pool configuration, network block target, NVMe/TCP or iSCSI session lifecycle, NFS/SMB share service, or rsync/filesync administration. Recognizing an NVMe device name and installing to local storage does not establish network storage support. The installer explicitly excludes RAID/device-mapper candidates from automatic whole-disk selection. [Source: `src/appliance_status.rs::disk_name/disk_inventory`, `appliance/validation/install.sh`, `src/ssh.rs::compile`, `src/advanced.rs::AdvancedConfig`.]

#### Additional package 11: tr069-client — TR-069/CWMP remote provisioning

**Supplied contents.** `/nova/bin/tr069-client`, `/nova/bin/reset-cwmp` and `/nova/bin/httpbtest` are present. The package description identifies an agent/client. Neither ACS compatibility nor a supported management data model was tested. [Evidence: `package-tr069-client.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis has its own authenticated HTTPS management API and optional scoped SSH administration. No TR-069/CWMP client, ACS enrolment or periodic inform configuration, remote data-model mapping or provisioning lifecycle exists in the reviewed controls. [Source: `src/server.rs::router`, `src/auth.rs::AuthService`, `src/ssh.rs::SshConfig`, `src/advanced.rs::AdvancedConfig`.]

#### Additional package 12: ups — UPS monitoring and control

**Supplied contents.** `/nova/bin/ups` and `/nova/bin/ups-waker` occur alongside UI/console assets. All five regular files exactly match files under the system package’s `/bndl/ups` prefix after removing that prefix. The standalone NPK is still a distinct container with its own metadata. [Evidence: `package-ups.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis preserves installation and configuration state through its normal lifecycle. No managed UPS device, APC protocol, power telemetry, shutdown threshold or UPS-triggered shutdown service is exposed. State preservation is not UPS hardware control. [Source: `src/advanced.rs::AdvancedConfig`, `src/services.rs`, `src/server.rs::router`, `appliance/buildroot/configs/aegis_x86_64_defconfig`.]

#### Additional package 13: user-manager — User management, accounting and portal assets

**Supplied contents.** `/nova/bin/manager`, user-manager web endpoints/assets, report templates and voucher export/print templates are present. Payment-related image names and certificate files are static assets; no payment, billing, AAA or operational entitlement is inferred from their presence. [Evidence: `package-user-manager.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The local authentication service has a single `admin` identity sharing the appliance console password boundary; managed SSH permits the configured administrator authentication methods. There is no multi-user tenant/account management, RADIUS server, subscriber accounting, voucher issuance or billing portal. The administrator login service does not provide that broader package role. [Source: `src/auth.rs::AuthService/status/login`, `src/ssh.rs::compile`, `src/server.rs::router`.]

#### Additional package 14: wireless — Wireless interface and controller scope

**Supplied contents.** `/nova/bin/wireless`, radio driver modules and `capsman.ko`, `capsmanglue.ko`, `wlan.ko` paths are present. This is additional supplied content beyond the system package’s separate `/bndl/wifi` tree. No PHY, radio mode, channel, security option or controller protocol was exercised. [Evidence: `package-wireless.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The network schema validates Ethernet, VLAN and bridge kinds; advanced controls cover the specifically enumerated IP services and links. There is no managed Wi-Fi AP/client, SSID, radio/channel/regulatory configuration or CAPsMAN-compatible controller. Driver and module presence cannot establish hardware support or vendor feature parity. [Source: `src/network.rs::NetworkInterface`, `src/network.rs::NetworkConfig::validate`, `src/advanced.rs::AdvancedConfig`, `appliance/buildroot/configs/aegis_x86_64_defconfig`.]

### Interpretation and preserved evidence boundary

This reconciliation corrects the reference-set scope. It does not turn an opaque binary name, a module, an embedded description or a static string into a demonstrated protocol implementation. In particular, unknown helpers, numeric console metadata, package UI assets, the `option` package’s `keygen`, and vendor-specific names retain an unknown operational role unless separately documented and qualified. A supplied package can contain a feature-related object without that feature being enabled, licensed, supported on the target hardware or interoperable in a tested configuration.

The complete inventory is limited to live FAT directory entries and the exact NPK structures parsed from them. Deleted entries, unallocated sectors, arbitrary nested formats and every proprietary behavioral option are outside this scan. No vendor program was executed or imported, no vendor filesystem was mounted, no decoded vendor executable was saved, and no vendor signature was authenticated. The independent verification used only trusted local mtools and SquashFS readers. Retained outputs contain metadata, hashes, ELF-header fields and the two tiny boot configuration texts; they do not contain copied vendor executables. Compressed package bytes were passed to the independent reader through anonymous memory and did not become additional persisted vendor artifacts.

Aegis’s current source, engineering image, native runtime tests and installed persistence remain separately qualified objects. The extra package findings expand the comparison and expose additional missing managed features; they do not create implementation or release-parity claims. The original system-only evidence and its 25 tables remain preserved, followed by this supplemental package table.

### Supplemental evidence index and reproduction

The authoritative receipts are `RESULTS.json` for reference identity and scan counts; `IMAGE-INVENTORY.json` and `fat-directory.txt` for the live FAT volume; `PACKAGE-SUMMARY.json` and 15 `package-*.json` files for package content; `PROGRAM-INVENTORY.json` for the complete structural program index; `CONTENT-COMPARISON.json` for duplicates and overlaps; `VERIFICATION.json` for independent static decoding checks; and `COVERAGE.json` plus `SOURCE-SCOPE.json` for current Aegis source mapping. All are under `docs/validation/m06-continuation16/routeros-reference-reconciliation/`.

`reconcile-reference.py` and `verify-reference.py` reproduce the metadata with explicit `--repo`, `--reference-dir`, `--tools-root` and `--output-dir` arguments. Use a new output directory: both scripts refuse to overwrite their completed result receipt. Set `PYTHONDONTWRITEBYTECODE=1`; the scripts also suppress Python bytecode generation internally. The original trusted `scripts/inspect-npk.py` is hash-pinned and remains unchanged.
