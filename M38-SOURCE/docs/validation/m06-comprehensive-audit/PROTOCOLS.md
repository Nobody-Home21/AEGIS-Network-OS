# Protocol inventory and supported roles

This inventory separates a managed protocol endpoint, a routing/tunneling function, an inspection parser, and a firewall match. These are different capabilities. In particular, recognizing ESP, AH, PIM or a protocol number in a rule does not implement IPsec key management or multicast routing.

## Managed networking and operational protocols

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

Sources: [network](../../../src/network.rs), [DNS/DHCP and firewall](../../../src/policy.rs), [operational compilers and lifecycle](../../../src/advanced.rs), [independent service observation](../../../src/services.rs), [SSH](../../../src/ssh.rs), [management frontend](../../../src/frontend.rs), and the [routing/VPN/operations matrix](../m06-routeros-supplied-package-audit/CAPABILITIES.json).

The inspected engineering-image anchor file includes key tags 20326 and 38696. The latter is the KSK-2024 tag identified by [IANA's current rollover record](https://www.iana.org/dnssec/files) as signing since 11 October 2026. This check establishes packaged key-tag presence, not fresh S/MIME verification of the normative anchor XML or successful public-DNS resolution. See the [bounded anchor review](ROOT-ANCHOR-REVIEW.json); the native signed/bogus-answer test uses its own diagnostic zone.

## Security and internal application protocols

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

Sources: [UTM](../../../src/utm.rs), [complete-object broker](../../../src/content_scan.rs), [archive parser](../../../src/archive_inspect.rs), [sensor](../../../src/sensor.rs), [telemetry](../../../src/telemetry.rs), [AI adapters](../../../src/ai.rs), [country parser](../../../src/geo.rs), [updates](../../../src/updates.rs), and [backup](../../../src/backup.rs).

## Packet matching is broader than the endpoint inventory

Basic rules can identify TCP, UDP, SCTP, UDP-Lite, ICMP, IPv6-ICMP, IGMP, GRE, ESP, AH, IP-in-IP, IPv6 encapsulation, OSPF, PIM and VRRP, plus “any.” Granular rules additionally accept an explicit 8-bit IP protocol number. The configured filter can therefore permit or deny traffic for services that AEGIS does not itself provide. This is not evidence for a managed IPsec, PIM, PPP, SMTP, SMB or other server.

Suricata application-aware rules can use parsers supported by the installed sensor, including HTTP, DNS, TLS metadata, SSH and SMTP. No blanket claim is made for every upstream parser, rule keyword, protocol version or encrypted payload. Rule candidate validation and the installed sensor generation determine the usable profile; particular protocols need representative traffic tests before interoperability claims.

The omitted protocol families and advanced options remain in the detailed comparison and gap register. No “all protocols supported” or one-to-one RouterOS compatibility claim is warranted by this inventory.
