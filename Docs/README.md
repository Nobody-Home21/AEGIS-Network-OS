# AEGIS Network OS — Administrator & Engineering Documentation

> **Documentation baseline:** M38-HF3 UX7, OS version 0.6.6, release sequence 606. Generated for the supplied UX7 source, not a certified hardware image.

This is a source-grounded documentation library, designed to accompany the existing UX7 source release. **Do not add these files to a hash-verified source workspace without explicitly updating its manifest and builder verification policy.** This archive is documentation-only and does not change the source ZIP.

## Start here

1. [Product scope and usage conventions](01-Start-Here/Product-Overview.md)
2. [Build the ISO](02-Getting-Started/Build-the-ISO.md) and [install or upgrade](02-Getting-Started/Install-Live-Reinstall-Upgrade.md).
3. [First boot](02-Getting-Started/First-Boot-and-Initial-Access.md) and the [first-time setup wizard](02-Getting-Started/First-Time-Wizard.md).
4. [CLI primer](03-Administration/Router-Style-CLI.md), [API guide](03-Administration/Authenticated-API.md) and [configuration rollback](03-Administration/Transactions-Confirmations-and-Rollback.md).
5. [Preproduction acceptance checklist](11-Playbooks/Preproduction-Acceptance-Checklist.md).

## Scope and safety

- CLI commands are taken from `src/router_cli.rs`; read-only menus and GUI/API-only functions are clearly distinguished. **AEGIS is not a fully compatible RouterOS terminal.**
- GUI navigation is extracted from the UX7 `web/index.html` sidebar; API routes from `src/control.rs`. Field indexes show Rust declarations and must not be mistaken for complete, valid JSON payloads.
- Every example uses documentation-only addresses and placeholder identifiers. Retrieve actual interface IDs, revision numbers and session tokens from your appliance.
- Network and policy changes are staged. Verify/confirm in time or roll back, particularly when working remotely. Back up before partition changes or upgrades.
- Provider secrets must stay out of query strings, logs, issue reports and documentation.
- Features marked present in source are **not automatically production-certified**: full ISO, VM/hardware boot, network/UTM, failover, and update recovery require system tests.

## All guides

### 01-Start-Here: Product scope, architecture, capability overview

- [Architecture and trust boundaries](01-Start-Here/Architecture-and-Data-Flow.md)
- [Feature coverage and qualification matrix](01-Start-Here/Capability-Matrix.md)
- [AEGIS Network OS: product scope and documentation conventions](01-Start-Here/Product-Overview.md)

### 02-Getting-Started: Planning, build, deployment, first boot and setup wizard

- [Obtaining source and building the ISO](02-Getting-Started/Build-the-ISO.md)
- [First boot, authentication and initial access](02-Getting-Started/First-Boot-and-Initial-Access.md)
- [First-time Web UI setup wizard](02-Getting-Started/First-Time-Wizard.md)
- [Install, Live mode, reinstall and upgrade](02-Getting-Started/Install-Live-Reinstall-Upgrade.md)
- [Lab mode and controlled pilot workflow](02-Getting-Started/Lab-and-Pilot-Mode.md)
- [System requirements and deployment planning](02-Getting-Started/Requirements-and-Network-Planning.md)

### 03-Administration: Web console, native CLI, API, authentication and configuration transactions

- [Authenticated JSON API for advanced configuration](03-Administration/Authenticated-API.md)
- [Native aegis executable: command reference and examples](03-Administration/Native-Controller-Commands.md)
- [AEGIS RouterOS-style CLI: complete supported grammar](03-Administration/Router-Style-CLI.md)
- [Revision control, confirmations and rollback](03-Administration/Transactions-Confirmations-and-Rollback.md)
- [Web console: complete navigation and safe editing workflow](03-Administration/Web-Console-Navigation.md)

### 04-Network: Physical and logical interfaces, addressing, VLAN, bonds, routing and SD-WAN

- [Linux bonding: LACP, balance modes and safe migration](04-Network/Bonding-and-LACP.md)
- [IPv4 addressing: static, DHCP and fallback](04-Network/IPv4-Addressing-and-DHCP-Client.md)
- [IPv6 addresses, routes and WAN considerations](04-Network/IPv6-Addressing-and-Routing.md)
- [Ethernet interfaces, identity, MTU and MAC override](04-Network/Interfaces-and-MAC-Override.md)
- [NIC offload, traffic measurement and performance tuning](04-Network/NIC-Offload-and-Performance.md)
- [SD-WAN: uplinks, weighting, health, IPv6 and continuity limits](04-Network/SD-WAN-Health-and-Failover.md)
- [Static routes and neighbor observations](04-Network/Static-Routes-and-Neighbors.md)
- [802.1Q VLANs, bridges and VLAN filtering](04-Network/VLANs-and-Bridge-Switching.md)

### 05-Services: DHCP, DNS, SSH, tunnels, routing/HA and service management

- [DHCPv4 client: Renew, Release, route distance and peer DNS](05-Services/DHCPv4-Client-Renew-Release.md)
- [DHCPv4 server, pools, leases and reservations](05-Services/DHCPv4-Server-Reservations.md)
- [IPv6 DHCPv6, router advertisements and prefix delegation](05-Services/DHCPv6-RA-and-Prefix-Delegation.md)
- [DNS server, router resolver, records and forwarding](05-Services/DNS-Server-and-Client.md)
- [FRR BGP/OSPF and HA service configuration](05-Services/Dynamic-Routing-and-HA.md)
- [Operational services: time, DHCP relay, VPN, routing and logging](05-Services/Optional-Operational-Services.md)
- [SSH administration and authorized key management](05-Services/SSH-Remote-Administration.md)
- [Service status and live service dependency flow](05-Services/Services-Status-and-Flow.md)
- [WireGuard VPN, IP tunnels and VRF](05-Services/WireGuard-Tunnels-and-VRF.md)

### 06-Firewall: Filter/NAT, raw/mangle, granular controls, Geo filtering, QoS

- [Country-based Geo filtering and CSV data management](06-Firewall/Country-Geo-Policies.md)
- [Filter rules, address selection and native CLI examples](06-Firewall/Filter-Rules.md)
- [Firewall policy model, chains and default safeguards](06-Firewall/Firewall-Design-and-Policy-Basics.md)
- [Granular firewall predicates, logging and connections](06-Firewall/Granular-Filters-and-Connection-Tracking.md)
- [NAT, masquerade, SNAT, DNAT and redirect](06-Firewall/NAT-Port-Forwarding.md)
- [Queue shaping, prioritization and QoS](06-Firewall/Queues-and-QoS.md)
- [Raw, mangle, address lists and service ports](06-Firewall/Raw-Mangle-Lists-and-Service-Ports.md)

### 07-Security-AI: UTM, inspection, certificates, AI provider credentials, detection and response

- [AI providers: discovery, connection tests, safe saving and credentials](07-Security-AI/AI-Providers-Models-and-Credential-Vault.md)
- [Autonomous defense: evidence, policy gates and operator decisions](07-Security-AI/Autonomous-Response-and-Approval.md)
- [Behavior intelligence, learning and provider qualification](07-Security-AI/Behavioral-Intelligence-and-Qualification.md)
- [TLS certificates, trusted roots and management HTTPS](07-Security-AI/Certificates-TLS-and-Trust.md)
- [IPS/IDS, detection rule sources and sensor health](07-Security-AI/IPS-IDS-and-Detection-Rules.md)
- [UTM Web protection: proxy, TLS, ClamAV, ICAP and caching](07-Security-AI/Web-Protection-UTM-Proxy-Antivirus.md)

### 08-Operations: Monitoring, recovery, updates, logs and incident runbooks

- [Audit log, remote logging, time synchronization and evidence](08-Operations/Audit-Logging-and-Time.md)
- [Encrypted backups, local vault and safe restore](08-Operations/Backups-and-Recovery.md)
- [Dashboard, interface traffic and health troubleshooting](08-Operations/Dashboard-Traffic-and-Health.md)
- [Recovery procedures for failed changes and boot failures](08-Operations/Failure-Recovery-Runbook.md)
- [Incident triage, containment and recovery playbook](08-Operations/Incident-Triage-and-Containment.md)
- [Signed updates, activation, A/B slots and rollback](08-Operations/Signed-Updates-and-Rollback.md)
- [Troubleshooting: symptom-to-check decision trees](08-Operations/Troubleshooting-Decision-Trees.md)

### 09-Engineering: Source architecture, schemas, test gates, security and limitations

- [Typed configuration schema and safe update patterns](09-Engineering/Configuration-Schema.md)
- [UX7 limitations, unresolved integrations and nonclaims](09-Engineering/Known-Limitations-and-Roadmap-Boundaries.md)
- [Documentation versioning, source evidence and release maintenance](09-Engineering/Release-and-Documentation-Maintenance.md)
- [Security architecture, privilege separation and fail-closed behavior](09-Engineering/Security-and-Failure-Boundaries.md)
- [Source tree, architectural modules and development setup](09-Engineering/Source-Layout-and-Development.md)
- [Source, Rust, Buildroot and live-appliance validation matrix](09-Engineering/Validation-and-Test-Matrix.md)

### 10-Reference: API endpoints, CLI menus, GUI pages, fields, glossary and quick command list

- [Frequently asked questions and operational decisions](10-Reference/Frequently-Asked-Questions.md)
- [Glossary, operational file paths and conventions](10-Reference/Glossary-and-Key-Paths.md)
- [Quick operator command and API reference](10-Reference/Quick-Command-Reference.md)
- [REST API: exhaustive UX7 route registry](10-Reference/REST-API-Endpoint-Index.md)
- [Router-style CLI: complete parsed menu index](10-Reference/Router-CLI-Menu-Index.md)
- [Typed configuration structures: source field index](10-Reference/Typed-Configuration-Field-Index.md)
- [Web console: all UX7 sidebar pages and tabs](10-Reference/Web-GUI-Page-Index.md)

### 11-Playbooks: End-to-end setup samples, controlled changes and acceptance checklists

- [Example: protected backup, compatible upgrade and rollback rehearsal](11-Playbooks/Backup-Upgrade-and-Rollback-Drill.md)
- [Example: configure, verify and persist an AI provider](11-Playbooks/Configure-AI-Provider-Safely.md)
- [Example: active-backup or LACP bond with address transfer](11-Playbooks/Deploy-Network-Bond-Safely.md)
- [Example: guest VLAN and isolated Internet access](11-Playbooks/Guest-VLAN-with-DHCP-and-Firewall.md)
- [Example: one WAN, one LAN, DHCPv4 and DNS](11-Playbooks/One-WAN-Home-or-Small-Office.md)
- [Preproduction acceptance: complete evidence checklist](11-Playbooks/Preproduction-Acceptance-Checklist.md)
- [Example: adjust WAN DHCP metric, peer DNS and LAN resolver](11-Playbooks/Safe-DHCP-DNS-Change.md)
- [Example: two-WAN failover and its limits](11-Playbooks/Two-WAN-Failover-Expectations.md)
- [Example: two WANs with weighted SD-WAN](11-Playbooks/Two-WAN-Load-Balancing.md)

## How the references were compiled

All guides were drafted from the UX7 source code, its UI and version-specific milestone docs. The four auto-generated indexes cross-reference the **real** menu/parser (`src/router_cli.rs`), API operation allowlist (`src/control.rs`), sidebar (`web/index.html`) and public Rust typed structs (`src/*.rs`). Source pointers appear at the foot of most guides, allowing reviewers to check or update details as code changes.

## Validation notes

The `VERIFICATION.md` file describes static Markdown/source validation. It is not a substitute for compiling or running AEGIS, particularly when third-party providers, hardware, firewalls or recovery are involved.


[Documentation static validation and scope](VERIFICATION.md)
