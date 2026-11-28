<p align="center">
    <a>
    <img src="./images/banner.jpg" height="150" alt="AEGIS Network OS">
    </a>
</p>

<h3 align="center">
  An open-source, Linux-based firewall, router, and unified threat-management engineering platform with evidence-driven, policy-bounded automated defense.
</h3>

<br>

<p align="center">
  <a><img src="https://img.shields.io/badge/version-0.6.3-blue" alt="Version"></a>
  &nbsp;
  <a><img src="https://img.shields.io/badge/milestone-M28-blueviolet" alt="Milestone"></a>
  &nbsp;
  <a><img src="https://img.shields.io/badge/status-engineering%20candidate-orange" alt="Status"></a>
  &nbsp;
  <a><img src="https://img.shields.io/badge/target-x86--64%20Linux-informational" alt="Platform"></a
  &nbsp;
  <a href="https://github.com/Nobody-Home21/AEGIS-Network-OS/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="License"></a>
</p>
<!--<p align="center">
  <a href="><img src="" alt=""></a>
  &nbsp;
  <a href=""><img src="" alt=""></a>
  <a href=""><img src="" alt=""></a>
  &nbsp;
  <a href=""><img src="" alt=""></a>
</p>-->



> [!IMPORTANT]

> \*\*AEGIS 0.6.3 / M28 is a source and engineering candidate, not a production-qualified firewall release.\*\* Its code includes real configuration, management, and enforcement paths. The latest M28 Rust release build, new bootable image, physical NIC behavior, and measured protected throughput still require matching qualification. Do not infer tested hardware support, security efficacy, or line-rate throughput from source availability.



\## What is AEGIS?



AEGIS Network OS is a purpose-built network security appliance foundation built around a \*\*Rust controller\*\*, \*\*Linux networking\*\*, an \*\*authenticated browser management console\*\*, and native security services. It provides typed configuration and controlled application of routing, firewall, inspection, DNS/DHCP, VPN/tunnel, QoS, and selected UTM functions on a dedicated Linux appliance.



Its distinguishing capability is \*\*evidence-driven containment\*\*: it correlates native sensor evidence, applies fixed local-response rules, and can optionally ask configured AI models to propose temporary network restrictions. Model output is \*\*not privileged authority\*\*. A deterministic broker revalidates evidence, permissions, limits, protected targets, policy revision, and expiry before any action can take effect.



The project also includes Buildroot-based x86-64 appliance image tooling, state recovery, signed-update foundations, encrypted configuration backup and restore, and narrowly controlled NIC hardware-offload settings.



AEGIS is \*\*not\*\* a drop-in, feature-complete replacement for every commercial router, firewall, or UTM platform. The \[feature and protocol audit](docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md) identifies its implemented subsets and gaps.



\## Implemented capabilities in the inspected source



\*Implemented\* here means the current source contains a connected product configuration, compilation, lifecycle, or runtime path. It does \*\*not\*\* by itself mean that the newest image passed all deployment, throughput, or interoperability tests.



| Area | Current implemented scope | Boundaries |

| --- | --- | --- |

| \*\*Firewall and policy\*\* | Typed Linux nftables policy compilation; stateful IPv4/IPv6 rules, NAT-related policy, granular matching, address sets, logging, NFLOG/tracing, rate and connection admission, and guarded policy application. | Production kernel behavior must be verified on the exact target image and topology. |

| \*\*Network interfaces and routing\*\* | Physical Ethernet identity and management, IPv4/IPv6 interface addressing, IPv4 DHCP client/fallback, VLAN child interfaces, Linux bridges, access/trunk/hybrid VLAN admission, and managed main-table static routes. | No managed LACP/bonding, ECMP, general policy-based routing, RSTP/MSTP, or stacked Q-in-Q. |

| \*\*Geo blocking\*\* | Internal import, validation, country selection, and scoped nftables policy compilation for IPv4 and IPv6 IP-to-country CSV data. | Up to 10,000,000 data rows per family CSV; individual selected CSV and compiled-policy boundaries are 1,024 MiB. Actual kernel activation capacity remains hardware-dependent. |

| \*\*Traffic shaping and QoS\*\* | HTB/FQ-CoDel class plans, IFB ingress shaping, DSCP/ECN, connection-class marks, VLAN priorities, and validated transmit queue selection. | Not a demonstrated line-rate performance guarantee. |

| \*\*IDS/IPS\*\* | Suricata integration, detection-rule lifecycle, EVE ingestion, and inline fail-closed NFQUEUE inspection for configured routed paths. | Not every forwarding path, proxy mode, or traffic type is inspected. |

| \*\*Web proxy and antivirus\*\* | Managed Squid explicit proxy, optional TLS bump with managed client trust, complete-object ICAP inspection, ClamAV scanning and signature management, and bounded Redis verdict metadata. | Mandatory complete-object scanning and HTTP object caching cannot operate together in the current profile; TLS inspection is not universal. |

| \*\*DNS and addressing services\*\* | DNS resolver and LAN DNS configuration, DNSSEC-capable service configuration, typed local DNS records, DHCPv4, DHCPv6 IA\_NA, IPv6 router advertisements, and configured relay roles. | Some downstream DHCPv6 delegation, custom reservation, and advanced option controls are not present. |

| \*\*Network services\*\* | Configured WireGuard, GRE/IPIP/SIT/VXLAN tunnel roles, VRF devices, FRR BGP/OSPF services, chrony/NTS, SSH administration, and keepalived/conntrackd HA components. | These are bounded managed subsets, \*\*not\*\* claims of full protocol feature parity, interoperability, or stateful failover certification. |

| \*\*Threat intelligence and automated response\*\* | Per-host behavioral summaries, Suricata evidence correlation, deterministic temporary block playbooks, learned feedback patterns, operator correction, expiration, and optionally scheduled model analysis. | No autonomous model retraining, arbitrary generated mitigation code, guaranteed detection accuracy, or real-time inference promise. |

| \*\*AI model connectivity\*\* | Configurable adapters for native Anthropic Messages, Gemini GenerateContent, Ollama, compatible Chat Completions endpoints, and Microsoft Copilot Studio Direct Line 3.0. Task-based provider assignments and an editable provider catalog are included. | Copilot Studio support does \*\*not\*\* mean Microsoft 365 Copilot, GitHub Copilot, or Security Copilot integration. Provider credentials, access, and model behavior must be validated separately. |

| \*\*Management and telemetry\*\* | Authenticated web console, dashboard counters, interface/service readback, policy workflows, logs/audit, traffic and sensor status, and a live service-dependency view. | Lab mode deliberately does not apply firewall changes to the development host. Service status distinguishes configured, enabled, and observed. |

| \*\*Appliance lifecycle\*\* | Buildroot appliance profile, read-only SquashFS root, persistent controller state, guarded install workflow for blank or previously used disks, signed A/B update machinery, encrypted configuration backup and recoverable restore. | The exact new M28 ISO, installer and firmware boots remain to be qualified. Disk installation is destructive after explicit confirmation; it is not a secure wipe. |

| \*\*M28 hardware controls\*\* | UI and privileged Linux control for mutable PCI NIC receive checksumming, generic transmit checksumming, and IPv4/IPv6 TCP segmentation offloads. Checks dependencies and re-reads driver state. | Limited to eligible devices and driver capabilities; no flowtable/switchdev acceleration is installed. Settings are not automatically persisted across driver restart or reboot. |



\## How evidence-driven defense works



```mermaid

flowchart LR

&#x20;   A\[Network traffic] --> B\[nftables policy]

&#x20;   B --> C\[Optional Suricata inspection]

&#x20;   C --> D\[Permitted forwarding]

&#x20;   C --> E\[Fresh sensor evidence]

&#x20;   E --> F\[Local response playbook]

&#x20;   E --> G\[Optional isolated model worker]

&#x20;   G --> H\[Typed proposal]

&#x20;   F --> I\[Deterministic policy broker]

&#x20;   H --> I

&#x20;   J\[Authenticated operator] --> I

&#x20;   I --> K\[Temporary scoped policy action]

&#x20;   K --> B

```



A local response loop can act on corroborated sensor events even without a model endpoint. Optional model workers provide \*\*proposals\*\*, not executable firewall commands. Authorized temporary actions include `block\_host`, `block\_destination`, or `abstain`. The broker checks configured zone, evidence freshness, severity, protected addresses, policy revision, approval mode, request budgets, and action expiry. The fixed local playbook can issue a destination block for at most 300 seconds (or a lower configured limit). Kernel nftables timeouts expire temporary set elements independently of model response time.



AEGIS offers `observe`, `assist`, `defend`, and `autonomous` modes. Which actions are eligible depends on the mode and configured policy; \*\*autonomous\*\* does not mean unrestricted authority. AI-enabled decisions are not guaranteed correct or instantaneous.



\## Administration and security boundaries



The appliance separates the unprivileged HTTPS frontend from a privileged actuator that owns native configuration and enforcement. An inference worker is separately restricted. Authentication, IPC checks, typed API requests, revision validation, protected targets, bounded resource use, and auditable state changes are core design controls. The console also exposes live measurements as observations rather than inventing data for unavailable sensors or services.



Configuration and evidence may contain sensitive IP addresses and network data. Configured external model providers receive eligible evidence and policy context; this data is \*\*not automatically anonymized\*\*. Operators should review provider assignments, data handling, credentials, and network egress before enabling inference.



\## M28: guarded NIC offload control and forwarding qualification



M28 adds a per-interface \*\*Network → Interfaces → Hardware offload\*\* panel for supported PCI Ethernet ports. Each requested change is constrained by the NIC driver, active dependencies, inspection mode, upper links, HA/topology, XDP, traffic control, and current network state. The privileged actuator checks again on Apply, rejects stale previews, records an intent, changes one feature bit, reads back the complete driver feature set, and attempts verified restoration if an unexpected change occurs. Uncertain rollback blocks further changes until reconciled.



The milestone also includes two \*\*qualification harnesses\*\*, not published throughput results:



\- \*\*Isolated forwarding matrix:\*\* Linux namespaces, nftables, Suricata/NFQUEUE, iperf3, TCP stream counts of 1/4/8 in both directions, three trials per configuration, and firewall/IPS positive controls.

\- \*\*Physical NIC matrix:\*\* a separately invoked two-endpoint routed test that records receiver goodput, retransmissions, driver byte/error/drop counters, policy continuity, and fresh denial evidence.



AEGIS does \*\*not\*\* claim any measured Mbps/Gbps figure for M28, full hardware flow offloading, zero packet loss under load, or validated production performance across arbitrary NICs.



\## AI provider scope



Supported \*\*integration protocols and connection types\*\* include:



| Connection path | Examples / notes |

| --- | --- |

| Native provider adapters | Anthropic Messages, Google Gemini GenerateContent, local Ollama |

| OpenAI-compatible Chat Completions | OpenAI, xAI, Mistral, Groq, DeepSeek, Cohere, Microsoft Foundry, compatible Amazon Bedrock endpoint, OpenRouter, Hugging Face Inference Providers, NVIDIA, Together AI, Fireworks AI, Cerebras, and compatible private runtimes such as vLLM, llama.cpp and LM Studio |

| Agent connector | \*\*Published Microsoft Copilot Studio agent\*\* via Direct Line 3.0, with a configured bot ID, regional endpoint, secret, and correlated structured response |



M27 includes \*\*33 selectable catalog entries\*\* across named providers/runtimes and a custom connection. Catalog entries are editable templates, \*\*not proof\*\* that all named models exist, are reachable, are authorized by your account, or have passed inference qualification. Up to eight configured providers can be assigned among supported routing roles. There is \*\*no automatic provider failover, model voting, or cross-provider consensus\*\*.



\## Building from the M28 release archive



The published M28 handoff consists of an overlay-based complete-source ZIP and the companion `Build-AEGIS-M28.sh` build script. These are distinct from a fully populated Git clone. Keep the \*\*original\*\* ZIP and script together and supply the ZIP path if its filename differs from the builder's default.



\*\*Build host:\*\* x86-64 Ubuntu 24.04 or Debian 12/13, or Ubuntu 24.04 under WSL2. Use a Linux filesystem, an ordinary account with `sudo` available for dependency installation, Internet access for initial dependency downloads, and ample disk space and RAM.



```bash

\# Verify source and run portable source/UI/C-model checks

bash Build-AEGIS-M28.sh \\

&#x20; --archive './AEGIS-M28-Complete-Source.zip' --host-check



\# Compile and test the controller, including isolated forwarding qualification

bash Build-AEGIS-M28.sh \\

&#x20; --archive './AEGIS-M28-Complete-Source.zip' \\

&#x20; --controller-only --forwarding-check



\# Complete build: release controller, defense ISO and BIOS/UEFI test matrix

bash Build-AEGIS-M28.sh \\

&#x20; --archive './AEGIS-M28-Complete-Source.zip' --jobs 4

```



The builder checks the ZIP's pinned SHA-256 and reconstructs the source from the M22 base plus M23–M28 overlays. It runs relevant native, Rust, Python, and web tests, full Geo boundaries, firmware-image checks, and (unless explicitly skipped) an isolated forwarding matrix. A failed or skipped qualification remains \*\*failed or unqualified\*\*, respectively; simply invoking the builder is not evidence of success.



Default generated locations under `\~/aegis-m28-build/`:



| Artifact | Location |

| --- | --- |

| Reconstructed source | `source/aegis-network-os/` |

| Host controller | `controller-target/release/aegis` |

| Defense ISO | `buildroot-defense/build/images/aegis-x86\_64.iso` |

| Qualification reports | `qualification/` |

| Logs | `logs/` |



To run checks after obtaining the reconstructed tree, consult \[`docs/M28-RELEASE.md`](docs/M28-RELEASE.md), \[`docs/M27-RELEASE.md`](docs/M27-RELEASE.md), and \[`scripts/check-m28.sh`](scripts/check-m28.sh).



\## What has actually been verified?



The M28 preparation notes report:



| Verification | Recorded evidence |

| --- | --- |

| Linux ioctl/C offload test fixtures | Passed compiler warning-as-error and an undefined-behavior sanitizer run. |

| M28 web interface checks | Six focused checks passed; inherited service-flow, backup-transfer and 33-provider selection checks passed. |

| M28 Python cases | 24 passed. |

| Inherited appliance Python regression suites | 148 passed across 17 suites. |

| Isolated firewall fixture preparation | Compiled by a \*\*historical\*\* controller; it did not establish a newly built M28 forwarding result. |

| New M28 Rust release build, full ISO and firmware boot | \*\*Not qualified in the preparation environment.\*\* |

| Actual NIC driver transitions and physical protected throughput | \*\*Not qualified.\*\* |



Past image and controller test passes remain historical evidence for their \*\*specific\*\* source/artifact hashes. They must not be transferred to M28 merely because its source retains their features.



\## Explicit non-features and outstanding work



These are \*\*not\*\* currently supported or established as working end-to-end product claims:



\- \*\*Bonding/LACP, round-robin bond mode, managed link failover/load balancing, SD-WAN orchestration, ECMP, or policy-based routing\*\* in the examined M28 source.

\- Universal transparent bridge IPS, full TLS interception of all applications, HTTP/3 decryption, email gateway scanning, DLP, or malware detonation.

\- Native management for IPsec/IKEv2, OpenVPN, PPP/PPPoE, L2TP/PPTP, MPLS/VPLS, or the full spectrum of commercial router protocols.

\- Full RBAC/MFA/AAA, captive portal, SNMP/NetFlow/IPFIX, Wi-Fi/cellular/switch-chip management, or a complete secure-boot/TPM attestation chain.

\- Proven lossless stateful HA failover, full application-state replication/fencing, automatic malicious-code generation, model retraining, guaranteed AI decision quality, or hard real-time response.

\- Verified line-rate throughput, a universal hardware compatibility list, or production reliability/security certification for version 0.6.3.



For details, see \[`docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md`](docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md).



\## Documentation



| Document | Focus |

| --- | --- |

| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Process boundaries and management/control-plane architecture |

| [`docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md`](docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md) | Comprehensive implemented/not-implemented feature and protocol matrix |

| [`docs/SERVICE-CONTROLS-0.6.md`](docs/SERVICE-CONTROLS-0.6.md) | Service defaults, typed lifecycle and observation semantics |

| [`docs/AI-OPERATIONS.md`](docs/AI-OPERATIONS.md) | AI modes, budget, provider operations, authorization and correction |

| [`docs/DETECTION.md`](docs/DETECTION.md) | Detection signatures and inspection lifecycle |

| [`docs/UPDATES.md`](docs/UPDATES.md) | Signed updates, backup, compatibility and recovery |

| [`docs/M27-RELEASE.md`](docs/M27-RELEASE.md) | Geo limits, provider integrations, installer testing requirements |

| [`docs/M28-RELEASE.md`](docs/M28-RELEASE.md) | Offload safeguards and forwarding benchmark instructions |

| [`SECURITY.md`](SECURITY.md) | Security-related repository guidance |



\## License and project status



AEGIS Network OS source is provided under the \*\*Apache License 2.0\*\*; see [`LICENSE`](LICENSE). This statement applies to the project source and does not override licenses, trademarks, licensing restrictions, or separate terms of upstream dependencies and datasets.



\*\*Project status: active engineering / source candidate (0.6.3, M28).\*\* Contributions, testing, and issue reports should distinguish source-level behavior, isolated lab evidence, exact-image testing, and production hardware measurements. The next meaningful release gate is a reproducible full controller/ISO build and a passing protection-preserving throughput and stability qualification on the intended hardware.



