# Web console: all UX7 sidebar pages and tabs

**Source:** `web/index.html` sidebar navigation. These page IDs are **internal UI routes**, not controller CLI menus. Some pages share a `data-page` with different `data-tab` options.

| GUI group | Sidebar label | Page ID | Tab | Recommended guide |
|---|---|---|---|---|
| Workspace | ◈ Dashboard | `overview` | `—` | [Guide](../08-Operations/Dashboard-Traffic-and-Health.md) |
| Workspace | ◎ Threat intelligence | `intelligence` | `—` | [Guide](../08-Operations/Dashboard-Traffic-and-Health.md) |
| Network | · Interfaces | `network` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Network | · VLANs | `vlans` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Network | · Bridges | `bridges` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Network | · IP addresses | `addresses` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Network | · Routes | `routes` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Network | · SD-WAN | `sdwan` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Network | · ARP & IPv6 neighbors | `neighbors` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Network | · DHCP clients | `dhcp_clients` | `—` | [Guide](../04-Network/Interfaces-and-MAC-Override.md) |
| Services | · Service status | `services` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Services | · Live service flow | `flow` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Services | · DNS server & client | `dns` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Services | · DHCPv4 client | `dhcp_clients` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Services | · DHCPv4 server | `dhcp` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Services | · DHCPv6 server | `dhcpv6` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Services | · Operational services | `advanced` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Services | · DHCPv4 leases | `leases` | `—` | [Guide](../05-Services/Services-Status-and-Flow.md) |
| Firewall | · Filter rules | `firewall` | `rules` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Granular filters | `granular` | `—` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · NAT | `firewall` | `nat` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Raw | `firewall` | `raw` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Mangle | `firewall` | `mangle` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Address lists | `firewall` | `address_lists` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Service ports | `firewall` | `service_ports` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Connections | `connections` | `—` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Country access | `geo` | `—` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Queues & QoS | `qos` | `—` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Web protection | `utm` | `—` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Firewall | · Packet inspection | `inspection` | `—` | [Guide](../06-Firewall/Firewall-Design-and-Policy-Basics.md) |
| Defense | · Defense queue | `defense` | `—` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| Defense | · Detection rules | `detection` | `—` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| Defense | · Evidence | `evidence` | `—` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| Defense | · Learning | `learning` | `—` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| Defense | · Qualification | `qualification` | `—` | [Guide](../07-Security-AI/IPS-IDS-and-Detection-Rules.md) |
| Workspace | ⎔ AI providers | `providers` | `—` | [Guide](../07-Security-AI/AI-Providers-Models-and-Credential-Vault.md) |
| System | ✦ First-time setup | `quickstart` | `—` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| System | · Disk & installation | `installation` | `—` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| System | · Updates & recovery | `updates` | `—` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| System | · Audit trail | `audit` | `—` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| System | · Web access | `management` | `—` | [Guide](../08-Operations/Backups-and-Recovery.md) |
| System | · System & policy | `settings` | `—` | [Guide](../08-Operations/Backups-and-Recovery.md) |

The menu may collapse groups based on screen width; choose the indicated group first. The First-time setup wizard is available under System but should not be assumed to auto-display on every login. Navigation and write privileges depend on session state.

---

**UX7 implementation references:** `web/index.html`, `web/app.js`.
