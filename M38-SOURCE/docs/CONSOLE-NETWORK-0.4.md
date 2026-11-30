# AEGIS 0.4 — operational console, services, topology, and installation

Release 0.4.0, sequence 400, adds an operational router console to the existing AEGIS controller. It remains an engineering validation release. Its build and test records describe the exact artifacts tested; earlier release results remain historical.

## Navigation and dashboard

The desktop navigation has its own bounded scroll area, so a short window does not hide lower menu entries. Network, Services, Firewall, Defense, and System expand into dedicated pages. At widths of 900 CSS pixels or less, a menu button opens the navigation drawer. Escape, the close button, or the backdrop closes it; keyboard focus returns to the menu button. Tables scroll inside their panels.

The dashboard reads CPU utilization, memory, uptime, kernel version, state volume capacity, connection count, and interface counters from the running system. Receive/transmit rates and packet rates require two samples. Missing observations and reset counters are shown as unknown. A selected interface's recent samples are graphed; bridge and member counters are not added together. Histories are bounded to 60 observations in the current browser session. In lab mode, CPU/memory/traffic are explicitly labeled as controller-host observations and are not presented as an emulated appliance.

Interface tables include type, role, link state, MTU, addressing, and receive/transmit traffic. The installation page separately establishes whether state is on a real writable persistent mount.

## Network configuration

Fresh defaults remain unchanged:

- With two or more physical NICs, NIC0 is WAN and NIC1 is LAN. Additional ports are present but disabled until configured.
- With one NIC, it is LAN and can provide web access.
- LAN requests DHCP first. Without a usable lease, it falls back to `192.168.0.1/24`.
- HTTPS management is restricted to selected LAN interfaces by default. The initial source-CIDR list permits any source arriving on those selected interfaces; administrators can narrow it in Web access. WAN access requires an explicit setting and selected interface.
- The local VGA console shows a login prompt, then a shell. There is no serial console. Fresh credentials are `admin` / `aegis`; a saved password remains the administrator credential on an installed system.

### Physical interfaces

Network → Interfaces provides naming, display labels, role, enable/disable, MTU, static addressing, DHCP client mode, DHCP-with-fallback mode, and DHCP server preference. Stable physical identity is retained by MAC address across renames.

### VLANs

Network → VLANs creates and edits tagged 802.1Q interfaces. Select an enabled Ethernet or bridge parent, a VLAN ID from 1 through 4094, a unique interface name, role, and MTU. Then use Manage to configure layer 3 addresses and services. The parent is a stable configuration ID, so physical renames do not orphan the VLAN.

The controller rejects duplicate parent/tag pairs, dependency cycles, invalid names, missing parents, and a VLAN MTU above its parent. Only explicitly owned logical links are eligible for cleanup, including an interrupted candidate no longer present in the restored configuration. Ownership is checked against the kernel identity; arbitrary host links are not deleted. New logical links are verified before any bridge member is attached or a logical interface is brought up.

### Bridges

Network → Bridges creates a software bridge with optional spanning tree. A bridge and its members must share one zone. Members have layer 3 addressing disabled; addresses and services belong on the bridge itself. A member can belong to only one bridge. STP is enabled by default.

When migrating an existing LAN, select the member and choose **Move addressing and management from** that interface. The UI transfers its IPv4 mode, static/fallback address, DHCP server preference, and management selection in the same candidate configuration. The backend recognizes the precise same-zone transfer and moves applicable policy/service selectors. An optional, initially unchecked control can also move VLAN children from that port onto the bridge. Those tags are then carried across its members; there is no per-port VLAN filtering table. The removal dialog can perform the reverse move onto a selected former member. Duplicate tags, MTU mismatches, and cycles are rejected. Ambiguous moves with unresolved dependencies are rejected. Removing a bridge that still owns management or referenced services is rejected until its dependencies are safely migrated.

This release provides bridge topology and routed IP filtering. It does **not** claim complete transparent layer 2 inspection of traffic switched between bridge members. VLAN-aware bridge filtering, trunks with per-port PVID policy, bonding, VXLAN, VRRP, MACsec, VPNs, and VRF management are not implemented by these controls.

### Confirmation and rollback

Network and service changes are revision checked, validated, staged, and followed by service reconciliation. Reconnect at the resulting management address, sign in if the service restarted, and select **Confirm connectivity** before the displayed deadline. Unconfirmed changes roll back. Local console access remains the recovery path when an address changes.

When an IPv4 address moves between a bridge and a physical NIC, startup announces its current owner so neighboring systems can replace the old MAC mapping. Disconnected interfaces defer this step; the monitor retries when their link is available. The same mechanism runs during rollback.

Lab mode runs the same validation and persists the effective configuration, including VLAN/bridge policy selectors, without changing host interfaces or services.

## DNS server and client

Services → DNS server & client exposes:

- Enable/disable, automatic or manual listening interfaces, and local domain.
- DHCP-learned upstream selection with configured fallback, or explicitly configured upstream DNS servers.
- Cache size and local-record TTL.
- Local A and AAAA record creation, editing, and removal.

The same hostname can have both A and AAAA records. User records are retained when other service settings change. Live candidates are checked by the installed `dnsmasq --test` before staging. DNS is not automatically exposed on WAN.

The appliance's own DNS lookups and LAN DNS service share the local dnsmasq process. Disabling DNS also disables the appliance's normal DNS-based hostname resolution; there is no separate system resolver control. Names supplied by `/etc/hosts` and literal IP addresses remain usable. The engineering image explicitly selects the loopback resolver; the source image initially relies on glibc's local-nameserver default when its resolver-file target is absent. [The resolver-path record](validation/m04-resolver-path.json) separates exact-image inspection, documented behavior and guest observations. The final source-image native-service gate also resolved its DNS-only local hostname to its own LAN address through the shipped BusyBox/libc path without changing resolver files. That local lookup passed within the complete recorded source gate; arbitrary upstream Internet resolution was not qualified by this observation.

The editor and schema retain a DNSSEC field, but DNSSEC is unavailable in both shipped profiles and must remain disabled. Neither image includes the configured `/etc/dnsmasq.d/trust-anchors.conf` file; the source profile's dnsmasq also lacks DNSSEC build support. Live service validation rejects enabling it before staging or restarting services. [The capability record](validation/m04-dnssec-capability.json) distinguishes exact-image inspection and a direct native configuration check from guest/API execution.

## DHCP server, reservations, and leases

Services → DHCP server provides a pool per configured server interface: start/end addresses, lease duration, gateway, and advertised DNS servers. The pool must fit a valid interface subnet and cannot include the appliance address. Adding a pool sets the interface's DHCP server preference; disabling an active pool clears that preference. A LAN with an upstream DHCP lease does not start a competing local server.

Reservations bind a unicast client MAC and fixed IPv4 address to one server interface. Hostnames are optional. Reservations can remain configured while their pool is inactive, but are emitted to dnsmasq only when the corresponding server pool is active. Interface renames and recognized bridge migrations preserve the selectors.

Services → DHCP leases reads actual lease observations, including address, MAC, hostname, interface association, reservation status, and expiry. It does not invent leases in lab mode. Parsing is bounded; malformed records and truncation are reported.

DHCP relay, DHCPv6 server, PXE provisioning, and arbitrary vendor-specific option editing are outside this release's UI.

## Firewall controls

Each section has individual create/edit/remove controls and enabled-state controls where applicable. Ordered entries can be repositioned while editing. The JSON policy editor remains available for complete typed configuration.

| Section | Implemented controls |
| --- | --- |
| Filter | Input/forward/output, accept/drop/reject, IPv4/IPv6 family, source/destination CIDR or address-list selectors, incoming/outgoing interface, logging, connection states, protocol, source/destination ports and ranges |
| NAT | IPv4 masquerade, SNAT, DNAT/port forwarding, and scoped LAN/DMZ redirect |
| Raw | Pre-tracking drop and NOTRACK; NOTRACK with active NAT is rejected |
| Mangle | Packet mark, DSCP, and TCP MSS adjustments |
| Address lists | Named IPv4 or IPv6 address/network sets |
| Service ports | Explicitly scoped FTP, TFTP, and SIP connection-tracking helpers |
| Connections | Bounded observed kernel connection table |

Protocol selectors include TCP, UDP, ICMP, IPv6 ICMP, IGMP, GRE, ESP, AH, SCTP, UDP-Lite, IP-in-IP, IPv6 encapsulation, OSPF, PIM, and VRRP, plus any protocol. Supported families and transports are validated. TCP/UDP/SCTP support port ranges. Matching a protocol does not implement its routing daemon, tunnel endpoint, or VPN negotiation service.

Management safeguards and the baseline are generated independently of manual entries. Policy changes require connectivity confirmation. Redirect cannot target protected management ports; IPv6 NAT is not included.

## Packet inspection

Firewall → Packet inspection presents the Suricata policy and observed health. Configure inspected routed interfaces, NFQUEUE number, and fail-open or fail-closed behavior. Detection rules are staged, natively checked, and activated through Defense → Detection rules before enabling inline inspection.

Application-protocol detection uses the installed Suricata parsers and validated rules. HTTP, DNS, TLS metadata, SSH, SMTP, and other supported parser keywords belong in those rules; the filter protocol dropdown represents IP/transport protocols. Encrypted application payloads remain encrypted. No LLM processes each packet inline, and no latency or throughput guarantee is inferred from these configuration tests.

The existing evidence, bounded response, feedback, provider integration, independent model qualification, audit, and recovery workflows remain available. Default AI mode remains Observe. A working configuration console does not establish that a particular model is qualified for autonomous deployment.

## Disk installation and persistence

Boot the appliance ISO with exactly one eligible blank disk for unattended installation. The disk must be non-removable, writable, use 512-byte logical sectors, and be between 512 MiB and 2 TiB. The installer checks signatures, existing data, mounts, holders, and blankness before writing. It preserves data-bearing disks and ambiguous selections. No remote web action silently formats an arbitrary disk.

Installation creates the boot and persistent state layout, reports structured progress/failure reasons, and preserves the normal VGA login and HTTPS startup. System → Disk & installation shows the actual state mount, block-device identity, filesystem, writable status, capacity, installation record, boot source, running slot, and disk inventory. Persistent status requires a writable ext4 state mount backed by the expected device; it is not inferred from a successful log message.

After successful installation, remove the ISO and boot from disk. Validate that the page reports installed-disk boot and persistent state. Existing data disks are not erased to make them installation targets. Booting newer optical media is not a signed upgrade of existing installed boot slots. When optical media does not match the installed last-good release, startup preserves the old disk and opens a fresh temporary live session; it does not load or rewrite that installed configuration. The console identifies this condition explicitly. Return to the installed disk to use its existing settings, or use a compatible signed update / fresh-disk export-and-restore migration. Matching-version media can reuse the persistent state. Release 0.4 declares state compatibility generation 2, so a 0.3 updater rejects it as an unsupported in-place transition. Encrypted backups from generation 1 can be imported into a fresh 0.4 installation only after their full contents pass the current typed validators; 0.4 exports are marked generation 2. A generation-2 signed A/B update requires a generation-2 source. This release does not include a trusted cross-generation update bundle.

See [INSTALL.md](../appliance/validation/INSTALL.md) for the exact installer contract, [APPLIANCE.md](APPLIANCE.md) for deployment, and [UPDATES.md](UPDATES.md) for signed updates and encrypted configuration recovery.

## Validation records

The release validation report identifies the frozen controller and ISO hashes, Rust regression results, console DOM checks, native configuration checks, and disposable-guest results. Rendered Chromium validation was blocked by the available execution and browser policies; no pixel, viewport-geometry, native-dialog, or browser-CSP pass is claimed. UI protocol fixtures, lab configuration tests, live packet checks, and installed boot evidence are distinct gates. Earlier reports are retained without relabeling them as new tests.
