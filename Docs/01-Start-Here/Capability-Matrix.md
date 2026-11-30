# Feature coverage and qualification matrix

This matrix describes **UX7 source surfaces**, not externally benchmarked product capabilities. The workflow column identifies where to configure or observe a feature; it does not imply independent runtime qualification.

| Capability | GUI | Native CLI | Other supported path / caveat |
|---|---|---|---|
| Dashboard traffic and interfaces | Workspace > Dashboard | `system/resource`, `interface print` | Last interface preference stored in browser localStorage |
| First-time setup | System > First-time setup | No one-command wizard | Three staged network/policy/service steps; in-browser draft |
| Physical interfaces, VLAN, bridge | Network | Metadata and addresses only | GUI/API for VLAN and bridge construction |
| Linux bonding / LACP | Network > Interfaces | `interface/bonding add/remove/set` | Validate switch and LACP partner independently |
| IPv4 and IPv6 addresses | Network > IP addresses | `ip/address`, `ipv6/address` add/remove | CLI add requires static mode |
| Static routes | Network > Routes | `ip/route print`, `ipv6/route print` | Route mutation GUI/API; CLI display only |
| SD-WAN and health | Network > SD-WAN | `routing/sdwan` enable switches/print | Multi-WAN detailed editing GUI/API; strict standby not implemented by wizard |
| WAN DHCP client / route metric / peer DNS | Services > DHCPv4 client | Observation via `interface print` | Renew/Release and preferences GUI/API; no direct CLI Renew verb |
| DNS server/client, DHCPv4/v6 | Services | `ip/dns print`, `system/service print` | Configuration GUI/API; offline compile commands exist |
| Firewall filter and NAT | Firewall | Limited add/remove via `/ip/firewall/*` | Advanced raw/mangle, lists and service ports GUI/API |
| Geo and QoS | Firewall | Toggle subset | Detailed editors GUI/API |
| UTM / proxy / antivirus | Firewall > Web protection | `security/utm set enabled=` | Detailed editor GUI/API, runtime qualification needed |
| IPS / detection | Firewall > Packet inspection; Defense | `security/ips set enabled=` | Detection lifecycle through GUI/API |
| AI providers/credentials | AI providers | Provider list/status; `aegis provider-credentials` | Discovery/test and provider edit GUI/API |
| Backup, restore, updates | System > Updates & recovery | Status/read-only; `aegis` offline commands | Staged signed update and encrypted recovery via UI/API |
| SSH admin | Services/System | `system/ssh set enabled=` | Detailed server policy and key provisioning GUI/API |
| VPN, tunnels, VRF, dynamic routing, HA | Services > Operational services | `system/service print` | Detailed typed configuration GUI/API |
| Audit, traffic inspection, qualification | Various pages | Read-only status/log | Qualification does not alter live enforcement |

**Not claimed:** general RouterOS command parity; blanket read-write support for every advertised filesystem; true zero-use standby from the quickstart's weighted failover profile; automatic cross-generation 1-3 -> 4 state migration; universal session survival across a public ISP address change; hardware-offloaded transparent IDS on every NIC.

When a GUI form does not expose a desired field, check `09-Engineering/Configuration-Schema.md`; the REST API supports typed full-object updates but should be used only with revision and validation checks.

---

**UX7 implementation references:** `web/index.html`, `src/router_cli.rs`, `src/advanced.rs`, `src/sdwan.rs`, `README-M38-UX7.md`.
