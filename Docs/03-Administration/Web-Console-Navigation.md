# Web console: complete navigation and safe editing workflow

## Navigating the Web console

The UX7 left sidebar groups the following pages:

| Group | Pages |
|---|---|
| Workspace | Dashboard, Threat intelligence |
| Network | Interfaces, VLANs, Bridges, IP addresses, Routes, SD-WAN, ARP & IPv6 neighbors, DHCP clients |
| Services | Service status, Live service flow, DNS server & client, DHCPv4 client, DHCPv4 server, DHCPv6 server, Operational services, DHCPv4 leases |
| Firewall | Filter rules, Granular filters, NAT, Raw, Mangle, Address lists, Service ports, Connections, Country access, Queues & QoS, Web protection, Packet inspection |
| Defense | Defense queue, Detection rules, Evidence, Learning, Qualification |
| Independent | AI providers |
| System | First-time setup, Disk & installation, Updates & recovery, Audit trail, Web access, System & policy |

The Firewall pages for Filter/NAT/Raw/Mangle/Address lists/Service ports share a `firewall` renderer with tabs. The DHCP client is linked from both Network and Services; they refer to the same configuration.

## Safe modification pattern

1. Refresh to load the latest revision and observed state; check for pending changes.
2. Open the relevant **Manage**, **Add**, **Edit**, or **Configure** dialog.
3. Modify only the required typed fields. Save (or Stage). Errors are shown in the dialog; do not infer success from a closed dialog alone.
4. For network changes, check effective link/carrier and management access; confirm the transaction.
5. For policy/security changes, review compiled rule intent and confirm the policy transaction.
6. For service changes that use the same rollback boundary, confirm the network/service transaction before continuing.
7. Refresh and compare configured intent with observed health. Save an independent backup after acceptance.

Network and policy editing use revision-based optimistic concurrency. A transaction can fail if another administrator changed the revision while the dialog was open. Refresh and reapply the intended delta instead of blindly retrying an older full object.

## Signals worth checking

- **Pending**: rollback/confirmation deadline still running; never leave the device unattended.
- **Live appliance versus lab**: source configuration may be correct but not enforced on a lab host.
- **Configured versus observed**: service plan and actual running process/listener may differ.
- **Traffic selection**: last dashboard interface is stored locally in the browser, not distributed as a system-wide account preference.
- **AI provider save**: UX7 fixes a browser form-ID collision; check that current embedded assets are actually deployed.

## Session and browser recommendations

Use a modern browser with script support, a trusted certificate, and local management subnet. Refresh after a network change, but do not depend on browser localStorage for a pending wizard plan. Avoid putting API keys, model provider credentials or password values in URL parameters. Preserve a tested console recovery route before moving the management interface.

---

**UX7 implementation references:** `web/index.html`, `web/app.js`, `web/security-ui.js`, `src/network.rs`, `src/runtime.rs`.
