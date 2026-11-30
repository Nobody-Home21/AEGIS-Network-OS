# Supplied RouterOS package: routing, VPN and operational comparison

This is a source and static-package audit, not a claim of RouterOS feature parity. The two supplied files are byte-identical: one distinct 20,709,974-byte system NPK, SHA256 `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2`, labeled 7.24/stable/i386. The bounded inspector reproduced all 893 filesystem entries and 13 records byte-for-byte. Nine internal bundle directories are not nine separately supplied packages. No vendor program was executed, mounted or imported. See [identity](IDENTITY.json), [reproduction](REPRODUCTION.json) and [full inventory](reproduced-inventory.json).

The supplementary official manual currently identifies itself as 7.26. Its feature and architecture catalog is not proof of enabled or licensed behavior in this supplied 7.24 file. The comparison below relies on Aegis schemas, compiler/lifecycle code and explicitly scoped historical tests. [Software catalog](https://manual.mikrotik.com/docs/getting-started/software-specifications/), [architecture caveats](https://manual.mikrotik.com/docs/getting-started/software-specifications/feature-support-based-on-architecture/) and [DHCP role distinctions](https://manual.mikrotik.com/docs/network-management/dhcp/) are supplementary references.

## Qualification boundary

The historical image10 native passes remain valid for their exact old controller/image and diagnostic inputs. They are not inherited by the new provider-credential, Squid reload or independent-service changes. The latest complete historical source result was 591 ordinary tests; explicitly ignored native cases are separate. Current source10 run1 was interrupted before a complete test-build/result receipt. No Cargo, native guest or vendor execution was performed by this audit. Current approved service changes and new diagnostic cases are prepared and awaiting their next source/native gates.

## Concrete controls and gaps

The audit found one actionable mismatch: the HA guide recommended managed WireGuard synchronization, while validation admitted only base interfaces. A narrow correction and four source cases now permit only an enabled WireGuard interface with an assigned local IPv4 and an allowed peer address. Existing owned-link creation/readback precedes conntrackd, which precedes keepalived. Combined encrypted synchronization still needs native qualification.

The remaining gaps below are functional scope limits: main-table routes do not implement PBR/ECMP or per-VRF route configuration; creating a VRF is not a complete VPN routing service; IPsec and PPP-derived VPNs are absent; PD client acquisition is not a PD server; protocol firewall matching is not protocol implementation. The base topology cannot bridge an advanced GRETAP/VXLAN device, and its VLAN parent validation explicitly excludes stacked tags.

## Interfaces

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|

| **I01 Physical Ethernet, addressing and link ownership**<br>implemented_bounded | Stable physical identity, enabled state, label/zone, MTU, static IPv4/IPv6 and IPv4 DHCP/fallback are managed by network transactions. Interface/route/neighbour observations are exposed in the UI/API. | The typed topology has Ethernet, VLAN and bridge kinds only. No speed/duplex/autonegotiation, RSS/offload or universal NIC-driver qualification is exposed. A binary or kernel driver being packaged does not establish hardware support. | Historical image10 core gate: actual topology/address/management/rollback observations. Representative production NICs and load remain unqualified. |

| **I02 Linux bridge and STP**<br>implemented_bounded | Owned bridge creation, same-zone member selection, L3 transfer, membership readback, management reachability and an STP on/off control. The compiler sets Linux stp_state and bounded timers. | No RSTP/MSTP engine or per-port bridge priority/path-cost/edge/guard controls. No general bridge-family firewall UI, bridge MAC NAT, or broad transparent bridge IPS qualification. | Historical core includes actual bridge forwarding, topology rollback and native membership. This is not spanning-tree interoperability certification. |

| **I03 802.1Q VLANs and bridge admission**<br>implemented_bounded | VLAN child interfaces, explicit access/trunk/hybrid membership, tagged sets, PVID, router-port membership, default PVID zero, and bridge-family ingress admission are typed and read back. | VID 1–4094, at most 64 tagged VLANs per port and 256 total memberships. The compiler selects 802.1Q; it does not expose 802.1ad service tags. | Historical image10 core gate includes tagged-frame positive/negative controls and the actual generated admission artifact. |

| **I04 Q-in-Q / stacked VLAN interfaces**<br>not_implemented | Single-level 802.1Q controls are available. | Network validation explicitly rejects a VLAN parent that is itself a VLAN. No stacked VLAN or outer 802.1ad control exists. An 802.1Q module alone does not prove this feature in the supplied package. | No stacked-tag native qualification. |

| **I05 Bonding / LACP**<br>not_implemented | No managed bond kind, member policy or LACP mode is present. | Aegis does not expose bond hashing, link monitoring or failover controls. VRRP address election does not substitute for link aggregation. | No bond/LACP native qualification. |

| **I06 MACVLAN and general veth lifecycle**<br>not_implemented | veth interfaces are used by isolated diagnostics, not exposed as a product topology kind. | No managed MACVLAN or veth API/UI. A test namespace topology is not a product capability. | Only diagnostic use of veth; no managed feature claim. |

| **I07 Wireless, mesh, LTE and switching hardware**<br>not_implemented | Current appliance profile targets software networking on x86-64. | No Wi-Fi AP/client/CAPsMAN, proprietary mesh/Nv2/Nstreme, cellular modem policy, switch-chip SDK or L2/L3 hardware-offload controls. Exact proprietary feature behavior cannot be inferred from the ww2/mesh path names. | No wireless, modem or switch ASIC qualification. |



## Routing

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



## VPN and tunnels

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



## Address and name services

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|

| **S01 Router DNS and LAN DNS**<br>implemented_bounded | Independent router-client and LAN-server policy; dnsmasq-based caching, upstream selection, local A/AAAA/CNAME/PTR/SRV/TXT and per-zone forwarding. LAN listener scope and upstream DHCP DNS observations are managed. | No general authoritative-zone transfer service or encrypted DNS client/server configuration. DNS and DHCPv4 still share the core process; their enabled settings are distinct. New IPv6 separation is pending qualification. | Historical core DNS/UDP/TCP/cache/client/server/forward-zone tests passed on old image10. |

| **S02 DNSSEC validation**<br>implemented_bounded | Typed DNSSEC switch, shipped trust anchor inputs and observed dnsmasq DNSSEC capability. | The package resolver path does not by itself prove vendor DNSSEC semantics. Aegis's offline peer gate uses an explicitly diagnostic trust anchor; it is not a live Internet trust-chain survey. | Historical native case accepts a valid signed answer and rejects a bogus signature with real dnsmasq and BIND peer. |

| **S03 DHCPv4 client**<br>implemented_bounded | DHCP and DHCP-with-fallback interface modes, lease/route/DNS observations, competing-server detection and persistent effective configuration. | No vendor class/client-ID/option-request customization or PPPoE substitution. Fallback and active upstream-lease suppression are separate states. | Historical core DHCP lease/fallback/service suppression and restart paths. |

| **S04 DHCPv4 server**<br>implemented_bounded | Per-interface range, lease duration, gateway, DNS, domain, NTP and classless routes; MAC/IP/hostname reservations. New retained global enable flag is being qualified with per-family process/status controls. | No arbitrary option bytes, DHCP RADIUS policy, lease scripts or explicit client-ID reservation model. The managed option set is bounded. | Historical native DORA/options/range controls; the new independent enable switches and process split need new source/native gates. |

| **S05 DHCPv4 relay**<br>implemented_bounded | Typed enabled relay row with client/local address, up to 4 servers and egress interface; now compiled only into the core IPv4 process. | No option82 circuit/remote-ID policy or arbitrary relay options. Base topology interfaces only; unrelated managed virtual interfaces remain excluded. | Historical real relay DORA checks offered/ACK identity, lease range and router option. New split helper retains those assertions. |

| **S06 DHCPv6 IA_NA / stateless options**<br>implemented_bounded | Typed stateful/stateless LAN service, leases and DNS options, constructor-based /64 ownership. New independent DHCPv6 process and retained server switch are written and awaiting qualification. | Stateful suffix range is generated as ::100–::ffff; no custom IPv6 pool/DUID reservation model. This is address assignment, not a DHCPv6 PD server. | Historical real IA_NA exchange and RA flags passed; independent family/RA/socket cases are newly prepared, unexecuted. |

| **S07 IPv6 router advertisements / SLAAC**<br>implemented_bounded | SLAAC, stateless and stateful modes; lease/RA interval/router lifetime/DNS controls with assigned or delegated /64 ownership. New independent RA switch retains interface rows. | No arbitrary ND prefix-list/preference/reachable/retransmit options. RA-only must not imply a DHCPv6 UDP547 listener; the added native test checks that explicitly. | Historical actual autonomous prefixes and M/O flags passed; new independently disabled/RA-only controls remain pending. |

| **S08 DHCPv6 prefix-delegation client**<br>implemented_bounded | dhcpcd acquires IA_PD (with IA_NA), persists identity/lease, and assigns selected subnet IDs to downstream /64s. Up to4 uplinks and 16 downstream rows per uplink. | Downstream prefix length is fixed to64. No general standalone upstream IPv6 client configuration without the PD model, arbitrary prefix hints or multiple prefix-policy controls. | Historical real Kea IA_PD, downstream RA, saved lease and restart reacquisition passed. New split RA helper still needs its matching run. |

| **S09 DHCPv6 prefix-delegation server**<br>not_implemented | Only PD client acquisition and downstream RA are implemented. | No server prefix pools/delegated lengths, DUID/IAID binding or downstream router IA_PD lease lifecycle. Diagnostic Kea is a peer, never a product PD-server implementation. | No product PD-server qualification. |

| **S10 DHCPv6 relay**<br>implemented_bounded | Typed IPv6 relay rows compile to the independent IPv6 process with family-scoped firewall permissions. | No relay option customization; original native relay DORA gate is IPv4. IPv6 relay interoperability needs a separate peer exchange. | Typed validation/compiler path exists; no full relay6 peer claim from the historical suite. |



## Time

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|

| **T01 NTP client, NTS authentication and scoped NTP server**<br>implemented_bounded | chrony enable flag, up to 8 sources, NTS-required default, per-source system/private public trust selection, scoped served networks and initial clock-step threshold. Tracking CSV is observed. | The server side is scoped NTP, not an NTS-KE server. No arbitrary chrony directives, GPS/PPS reference clocks or per-source port control. | Historical native NTS authentication, actual time-source selection and trusted peer interaction passed. |

| **T02 PTP / GPS / hardware timestamping**<br>not_implemented | NTP/NTS is managed; no PTP daemon or reference-clock schema. | No PTP boundary/transparent clock, GPS/PPS setup or NIC hardware-timestamp policy. Device support in the vendor catalog is hardware-specific. | No PTP/GPS qualification. |



## High availability

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|

| **H01 VRRP address election**<br>implemented_bounded | keepalived fixed VRRPv3 unicast, selected interface/local/peer, VRID, priority and VIPs; BACKUP startup, nopreempt and one-second advert interval; fixed protected hooks. | No VRRPv2/multicast selection, per-instance lists, arbitrary tracking scripts, configurable preemption/advert timer or quorum/fencing. IPv4/IPv6 election addresses validate, but historical peer gate is IPv4. | Historical actual backup/master transition and VIP promotion passed with script-security enabled. |

| **H02 Connection-state replication / promotion commit**<br>implemented_bounded | conntrackd FTFW with explicit IPv4 sync interface/source/peer, UDP3780, owned lifecycle, external cache and identity-checked fixed promotion commit. conntrackd starts before keepalived. | Sync transport is IPv4. No authenticated/encrypted FTFW by itself, application state, proxy-cache/session replication, configuration replication, quorum or partition fencing. A replicated kernel entry does not prove lossless established-flow continuity. | Historical peer cache replication and automatic promotion hook installing the selected conntrack entry passed; split-brain and continuous application traffic remain unqualified. |

| **H03 HA synchronization over managed WireGuard**<br>new_fix_pending_qualification | Audit exposed a guide/validation mismatch. The narrow correction permits an enabled managed WireGuard sync interface only when its local IPv4 is assigned and a peer allowed-prefix covers sync_peer. Other physical-only validations remain unchanged. | All WG topology is identity-read back before daemons; conntrackd readiness precedes VRRP. No handshake-gated promotion or WG+FTFW peer qualification is yet established. Other virtual tunnel interfaces are not silently admitted. | Four new source cases are prepared, not executed. Historical WG and HA tests were separate. |



## Operations and access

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



## Kernel policy

| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |
|---|---|---|---|

| **Q01 HTB/FQ-CoDel QoS and packet tags**<br>implemented_bounded | Typed ingress IFB/egress HTB classes with FQ-CoDel, classifiers, reserved mark bits, masked connection-mark save/restore, DSCP/ECN, VLAN PCP maps and bounded NIC TX queue choice; exact owned tree reconciliation. | No PCQ, arbitrary scheduler algorithms, every vendor burst/equalization knob or hardware queue guarantee. Queue bounds come from observed device capability; throughput/latency scale is unqualified. | Historical native v4/v6 queue/class bytes, DSCP/ECN, mark preservation, PCP, TX queues and foreign-tree refusal passed. |

| **Q02 Country-based IPv4/IPv6 filtering**<br>implemented_bounded | Independent imported family datasets, shared country selections, scoped input/forward/output address direction, unknown-address policy, interval sets, recovery receipts and protected management exceptions. | This is an Aegis feature, not a package-equivalence inference. No geographic certainty or identity attribution is implied by an IP range. Supplied CSV stays an external import/diagnostic input, never embedded in the product. | Historical dual-family packet counters, management boundary, and supplied284067-row/245-country native capacity case passed. |



## Defaults are not running-service assertions

This table describes named constructor/default and activation semantics, not an observation of a deployed appliance. Hardware bootstrap derives actual interface names/roles and fallback state; it must not be conflated with example-policy addresses.

| Service | Default configuration | Activation control | Limit |
|---|---|---|---|

| HTTPS/controller | Appliance startup service | Management listener/source policy; independent process health | Installed firmware alone does not mean any selected management path is reachable |

| LAN DNS | Policy::example enabled; live interface policy may alter listeners | dns.enabled | Core DNS/DHCPv4 process |

| Router DNS | client_enabled omission inherits dns.enabled | dns.client_enabled | Dedicated loopback resolver only when needed |

| DHCPv4 server | Example has a LAN pool; hardware bootstrap uses DHCP/fallback and suppression | dhcpv4_enabled plus configured pools/interface effective state | New retained switch pending qualification |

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


## Evidence map

[CAPABILITIES.json](CAPABILITIES.json) binds each row to exact package paths, source files/hashes and historical reports. [PROGRAM-PATHS.json](PROGRAM-PATHS.json) enumerates every regular-file/symlink entry in the observed nova/bin program trees; unmapped names remain opaque, not silently omitted or guessed. The full 893-entry metadata inventory remains available. This comparison does not copy vendor code into Aegis or certify ABI, license, signature authenticity or all hardware profiles.
