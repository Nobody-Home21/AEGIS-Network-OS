#!/usr/bin/env python3
"""Write a read-only source/package capability comparison; never run vendor code."""
import datetime
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def binding(path):
    path = ROOT / path
    raw = path.read_bytes()
    return {"path": str(path.relative_to(ROOT)), "bytes": len(raw), "sha256": sha(raw)}


rows = []


def add(code, domain, feature, paths, status, implementation, limits, proof, sources):
    def prose(value):
        return re.sub(r"\b(up to|at most|and|all|a)(?=[0-9])", r"\1 ", value)
    implementation, limits, proof = map(prose, (implementation, limits, proof))
    rows.append({
        "id": code, "domain": domain, "feature": feature,
        "supplied_package_paths": paths.split() if paths else [],
        "package_interpretation": "Static path presence only; neither enabled runtime behavior nor compatibility was established.",
        "aegis_status": status, "implementation_and_control": implementation,
        "limits_and_missing_controls": limits, "historical_native_scope": proof,
        "source_paths": sources.split(),
        "new_source_native_qualification": "Pending; historical image10 evidence is not inherited by current service/credential/reload changes.",
    })


add("I01", "Interfaces", "Physical Ethernet, addressing and link ownership", "/nova/bin/net /bndl/extra-nic", "implemented_bounded",
    "Stable physical identity, enabled state, label/zone, MTU, static IPv4/IPv6 and IPv4 DHCP/fallback are managed by network transactions. Interface/route/neighbour observations are exposed in the UI/API.",
    "The typed topology has Ethernet, VLAN and bridge kinds only. No speed/duplex/autonegotiation, RSS/offload or universal NIC-driver qualification is exposed. A binary or kernel driver being packaged does not establish hardware support.",
    "Historical image10 core gate: actual topology/address/management/rollback observations. Representative production NICs and load remain unqualified.", "src/network.rs src/server.rs web/app.js")
add("I02", "Interfaces", "Linux bridge and STP", "/nova/bin/bridge2", "implemented_bounded",
    "Owned bridge creation, same-zone member selection, L3 transfer, membership readback, management reachability and an STP on/off control. The compiler sets Linux stp_state and bounded timers.",
    "No RSTP/MSTP engine or per-port bridge priority/path-cost/edge/guard controls. No general bridge-family firewall UI, bridge MAC NAT, or broad transparent bridge IPS qualification.",
    "Historical core includes actual bridge forwarding, topology rollback and native membership. This is not spanning-tree interoperability certification.", "src/network.rs src/bridge_vlan.rs web/app.js")
add("I03", "Interfaces", "802.1Q VLANs and bridge admission", "/lib/modules/5.6.3-64/kernel/net/8021q/8021q.ko /nova/bin/bridge2", "implemented_bounded",
    "VLAN child interfaces, explicit access/trunk/hybrid membership, tagged sets, PVID, router-port membership, default PVID zero, and bridge-family ingress admission are typed and read back.",
    "VID 1–4094, at most64 tagged VLANs per port and256 total memberships. The compiler selects 802.1Q; it does not expose 802.1ad service tags.",
    "Historical image10 core gate includes tagged-frame positive/negative controls and the actual generated admission artifact.", "src/network.rs src/bridge_vlan.rs appliance/validation/core-m05-network-selftest.sh")
add("I04", "Interfaces", "Q-in-Q / stacked VLAN interfaces", "/lib/modules/5.6.3-64/kernel/net/8021q/8021q.ko", "not_implemented",
    "Single-level 802.1Q controls are available.",
    "Network validation explicitly rejects a VLAN parent that is itself a VLAN. No stacked VLAN or outer 802.1ad control exists. An 802.1Q module alone does not prove this feature in the supplied package.",
    "No stacked-tag native qualification.", "src/network.rs")
add("I05", "Interfaces", "Bonding / LACP", "/lib/modules/5.6.3-64/kernel/drivers/net/bonding/bonding.ko", "not_implemented",
    "No managed bond kind, member policy or LACP mode is present.",
    "Aegis does not expose bond hashing, link monitoring or failover controls. VRRP address election does not substitute for link aggregation.",
    "No bond/LACP native qualification.", "src/network.rs src/advanced.rs")
add("I06", "Interfaces", "MACVLAN and general veth lifecycle", "/lib/modules/5.6.3-64/kernel/drivers/net/macvlan.ko /lib/modules/5.6.3-64/kernel/drivers/net/veth.ko", "not_implemented",
    "veth interfaces are used by isolated diagnostics, not exposed as a product topology kind.",
    "No managed MACVLAN or veth API/UI. A test namespace topology is not a product capability.",
    "Only diagnostic use of veth; no managed feature claim.", "src/network.rs src/advanced.rs tests/native_geo_qos_advanced.rs")
add("I07", "Interfaces", "Wireless, mesh, LTE and switching hardware", "/bndl/wifi/nova/bin/ww2 /nova/bin/mesh /nova/bin/lcdstat /nova/bin/led", "not_implemented",
    "Current appliance profile targets software networking on x86-64.",
    "No Wi-Fi AP/client/CAPsMAN, proprietary mesh/Nv2/Nstreme, cellular modem policy, switch-chip SDK or L2/L3 hardware-offload controls. Exact proprietary feature behavior cannot be inferred from the ww2/mesh path names.",
    "No wireless, modem or switch ASIC qualification.", "appliance/buildroot/configs/aegis_x86_64_defconfig src/network.rs")

add("R01", "Routing", "IPv4/IPv6 static routes", "/nova/bin/route", "implemented_bounded",
    "Up to64 enabled/disabled routes: destination, stable interface, gateway, metric, on-link flag, and unicast/blackhole/unreachable/prohibit kind. Routes use reserved protocol242 with exact ownership journals and readback.",
    "All managed static routes target the main table. Status explicitly distinguishes installation from reachability. No recursive gateway-health or multi-next-hop policy.",
    "Historical core gate proves static-route install/readback, foreign route protection and rollback. No general path-availability guarantee.", "src/routing.rs src/network.rs web/app.js")
add("R02", "Routing", "Policy routing / ip-rule tables", "/nova/bin/route", "not_implemented",
    "Firewall marks and packet classifiers exist, but the route schema exposes no table/rule selector.",
    "No managed ip rule, source-based table choice, routing-mark-to-table mapping or rule-priority API. A packet mark by itself is not policy routing.",
    "No managed policy-routing native case.", "src/routing.rs src/granular_firewall.rs src/qos.rs")
add("R03", "Routing", "ECMP / multi-next-hop routes", "/nova/bin/route", "not_implemented",
    "Kernel multipath observations are recognized as foreign/read-only.",
    "Duplicate destination/metric configurations are rejected; the schema has one optional gateway and interface, no next-hop list/weight/resilient hashing.",
    "No ECMP traffic/failure qualification.", "src/routing.rs")
add("R04", "Routing", "VRF devices and membership", "/nova/bin/route /nova/bin/net", "implemented_bounded",
    "Up to16 owned Linux VRF devices, table IDs and validated member lists. Management-interface moves, foreign master changes and reused ownership are rejected.",
    "VRF membership is implemented, but static routes remain main-table-only and dynamic routing has no VRF field. No route leaking, VPN route targets/distinguishers or per-VRF services API. Membership does not establish full multi-tenant routing parity.",
    "Historical Geo/QoS/link gate proves VRF routing and conflict/withdrawal behavior in its isolated topology.", "src/advanced.rs src/routing.rs tests/native_geo_qos_advanced.rs")
add("R05", "Routing", "BGP IPv4/IPv6 unicast", "/nova/bin/route", "implemented_bounded",
    "FRR bgpd with global enable, local AS/router ID, up to32 numeric peers, remote AS, explicit import/export prefix lists, max-prefix, optional multihop and originated prefixes. Native syntax and owned daemon lifecycle are managed.",
    "No per-peer enable flag, peer password, address-family decoupling from transport, VRF, route-reflector/confederation, community/AS-path/MED/local-pref controls, EVPN or BFD binding. Status is process ownership, not adjacency convergence.",
    "Historical Advanced gate proves IPv4 BGP peer exchange and route assertions. IPv6 BGP peer interoperability is not established by that case.", "src/advanced.rs tests/advanced.rs tests/native_advanced_services.rs web/security-ui.js")
add("R06", "Routing", "OSPFv2", "/nova/bin/route", "implemented_bounded",
    "FRR ospfd with interface, area, cost and passive control; managed tunnel/WireGuard interfaces are accepted by OSPF validation.",
    "No authentication, hello/dead timers, network type, stub/NSSA, redistribution or detailed adjacency UI. Up to64 OSPF interface entries across families.",
    "Historical Advanced gate proves OSPFv2 route convergence with a real peer.", "src/advanced.rs tests/native_advanced_services.rs")
add("R07", "Routing", "OSPFv3", "/nova/bin/route /bndl/ipv6", "implemented_bounded",
    "The same typed interface model selects FRR ospf6d with ipv6=true and generated IPv6 interface directives.",
    "The source/compiler path is present; the historical peer suite's OSPF case is IPv4. No IPv6 adjacency/route exchange result is claimed.",
    "Source/compiler and native parser evidence only for this family; new source and OSPFv3 peer case remain distinct.", "src/advanced.rs tests/advanced.rs tests/native_advanced_services.rs")
add("R08", "Routing", "RIPv1/v2 and RIPng", "/nova/bin/route", "not_implemented",
    "No RIP/RIPng typed configuration or daemon lifecycle.",
    "A generic route binary path does not prove the exact vendor protocol. These names come from the separately identified current catalog, not executed package behavior.",
    "No native RIP qualification.", "src/advanced.rs src/server.rs")
add("R09", "Routing", "BFD", "/nova/bin/route", "not_implemented",
    "No bfdd service or BFD session configuration is generated.",
    "No fast-failure BFD peer controls or routing-protocol integration. Process supervision is not BFD.",
    "No native BFD qualification.", "src/advanced.rs")
add("R10", "Routing", "MPLS / LDP / VPLS / VPN address families", "/lib/modules/5.6.3-64/drivers/net/mpls_fp.ko /lib/modules/5.6.3-64/kernel/net/mpls/mpls_router.ko /lib/modules/5.6.3-64/kernel/net/mpls/mpls_iptunnel.ko", "not_implemented",
    "No label/FEC/LDP/VPLS/RSVP or VPN address-family schema/lifecycle.",
    "VRF devices and VXLAN do not implement these control planes. Supplied MPLS module paths are static structural evidence only.",
    "No MPLS interoperability or traffic-engineering qualification.", "src/advanced.rs src/network.rs")
add("R11", "Routing", "IGMP proxy / PIM multicast routing", "/nova/bin/igmpproxy /nova/bin/route", "not_implemented",
    "Firewall selectors can identify IGMP and PIM IP protocol numbers.",
    "No IGMP proxy, PIM daemon, multicast route or snooping policy control. Allowing a protocol through a firewall does not provide its routing service.",
    "No multicast routing qualification.", "src/granular_firewall.rs src/policy.rs src/advanced.rs")

add("V01", "VPN and tunnels", "WireGuard", "/lib/modules/5.6.3-64/kernel/drivers/net/wireguard/wireguard.ko", "implemented_bounded",
    "Up to16 managed interfaces and128 peers/interface, private/PSK references, numeric or DNS endpoints, IPv4/IPv6 allowed prefixes, addresses, MTU, listen port, keepalive and optional owned protocol243 peer routes. Private IDs are write-only and immutable; rotate by new ID.",
    "No per-peer enable switch or dynamic peer provisioning. Current status reports exact link ownership, not handshake age, byte totals or peer reachability. No full remote-access identity/AAA portal.",
    "Historical link gate proves actual handshake and payload plus ownership/recovery. Every peer/transport combination is not covered.", "src/advanced.rs src/extensions.rs tests/native_geo_qos_advanced.rs web/security-ui.js")
add("V02", "VPN and tunnels", "GRE and GRETAP", "/lib/modules/5.6.3-64/kernel/net/ipv4/ip_tunnel.ko", "implemented_bounded",
    "Typed endpoint/parent/key/MTU/address controls create owned GRE or GRETAP links and scoped protocol47 admission.",
    "Outer addresses are IPv4 only. No IP6GRE, checksum/sequence options or arbitrary tunnel nesting. The base topology cannot add an advanced GRETAP as a bridge member, so a managed complete L2 bridge service is not exposed. Tunnels are unencrypted.",
    "Historical gate proves GRE payload; it does not establish GRETAP bridging interoperability.", "src/advanced.rs src/network.rs tests/native_geo_qos_advanced.rs")
add("V03", "VPN and tunnels", "IPIP and SIT", "/lib/modules/5.6.3-64/kernel/net/ipv4/ip_tunnel.ko /lib/modules/5.6.3-64/kernel/net/ipv6/ip6_udp_tunnel.ko", "implemented_bounded",
    "Owned point-to-point IPIP and SIT links with endpoints, parent, MTU and addresses; IPIP inner IPv4 and SIT inner IPv6 validation.",
    "Outer endpoints are IPv4. No automatic 6to4 policy, IP-in-IPv6 tunnel type or encryption. Module paths alone do not prove exact vendor modes.",
    "Typed compilation/native syntax path; historical payload case covers GRE/WG, not every tunnel kind.", "src/advanced.rs tests/advanced.rs")
add("V04", "VPN and tunnels", "VXLAN", "/lib/modules/5.6.3-64/drivers/net/vxlan2.ko", "implemented_bounded",
    "Owned unicast VXLAN with IPv4/IPv6 outer endpoints, VNI1–16777215, explicit UDP port, parent, MTU and addresses.",
    "No multicast group, FDB learning configuration, EVPN/BGP control plane, bridge integration through the base topology, or hardware VTEP offload. VXLAN itself is unencrypted.",
    "Typed plan/parser coverage; no complete VXLAN fabric/EVPN interoperability gate.", "src/advanced.rs src/network.rs tests/advanced.rs")
add("V05", "VPN and tunnels", "IPsec / IKEv2", "/bndl/security/nova/bin/ipsec /bndl/security/nova/bin/ipsec-worker", "not_implemented",
    "ESP/AH firewall protocol matching is supported.",
    "No IKE daemon, peer/SA/proposal/certificate/PSK lifecycle, XFRM policy or IPsec UI/API. Firewall protocol allowance is not an IPsec VPN.",
    "No native IPsec peer or rekey qualification.", "src/advanced.rs src/granular_firewall.rs src/policy.rs")
add("V06", "VPN and tunnels", "PPP and PPPoE", "/bndl/ppp/nova/bin/ppp /bndl/ppp/lib/modules/5.6.3-64/kernel/drivers/net/ppp/pppoe.ko", "not_implemented",
    "No PPP link, PPPoE client/server, authentication or IP pool lifecycle.",
    "IPv4 DHCP WAN support does not cover PPPoE uplinks. No MLPPP, BCP or PPP accounting.",
    "No native PPP/PPPoE qualification.", "src/network.rs src/advanced.rs")
add("V07", "VPN and tunnels", "PPTP and L2TP", "/bndl/ppp/lib/modules/5.6.3-64/net/pptp.ko /bndl/ppp/lib/modules/5.6.3-64/net/l2tp.ko", "not_implemented",
    "No managed PPTP or L2TP endpoint/server configuration.",
    "GRE support is not PPTP, and UDP/protocol filtering does not implement L2TP or L2TP/IPsec.",
    "No native peer qualification.", "src/advanced.rs")
add("V08", "VPN and tunnels", "OpenVPN and SSTP", "/bndl/ppp/lib/modules/5.6.3-64/misc/ovpn.ko /bndl/ppp/lib/modules/5.6.3-64/misc/sstp.ko", "not_implemented",
    "WireGuard is the managed encrypted VPN in this implementation.",
    "No OpenVPN/SSTP profiles, certificates/AAA, endpoint or server lifecycle. Squid TLS inspection is unrelated to SSL VPN transport.",
    "No native OpenVPN/SSTP qualification.", "src/advanced.rs")
add("V09", "VPN and tunnels", "Vendor overlay and management protocols", "/nova/bin/bth /nova/bin/romon /nova/bin/mactel /nova/bin/macping", "not_implemented",
    "Aegis implements its own HTTPS/SSH control planes.",
    "No EoIP, RoMON, MAC-Telnet/Winbox, BTH or ZeroTier compatibility claim. Some catalog features depend on architecture and license; a file name such as bth is not proof it is usable on the supplied i386 system image.",
    "No vendor-protocol interoperability qualification.", "src/advanced.rs src/server.rs src/ssh.rs")

add("S01", "Address and name services", "Router DNS and LAN DNS", "/nova/bin/resolver /nova/bin/resolver_ctl", "implemented_bounded",
    "Independent router-client and LAN-server policy; dnsmasq-based caching, upstream selection, local A/AAAA/CNAME/PTR/SRV/TXT and per-zone forwarding. LAN listener scope and upstream DHCP DNS observations are managed.",
    "No general authoritative-zone transfer service or encrypted DNS client/server configuration. DNS and DHCPv4 still share the core process; their enabled settings are distinct. New IPv6 separation is pending qualification.",
    "Historical core DNS/UDP/TCP/cache/client/server/forward-zone tests passed on old image10.", "src/policy.rs src/services.rs src/network.rs web/app.js")
add("S02", "Address and name services", "DNSSEC validation", "/nova/bin/resolver", "implemented_bounded",
    "Typed DNSSEC switch, shipped trust anchor inputs and observed dnsmasq DNSSEC capability.",
    "The package resolver path does not by itself prove vendor DNSSEC semantics. Aegis's offline peer gate uses an explicitly diagnostic trust anchor; it is not a live Internet trust-chain survey.",
    "Historical native case accepts a valid signed answer and rejects a bogus signature with real dnsmasq and BIND peer.", "src/policy.rs src/services.rs tests/native_dnssec.rs")
add("S03", "Address and name services", "DHCPv4 client", "/bndl/dhcp/nova/bin/dhcpclient", "implemented_bounded",
    "DHCP and DHCP-with-fallback interface modes, lease/route/DNS observations, competing-server detection and persistent effective configuration.",
    "No vendor class/client-ID/option-request customization or PPPoE substitution. Fallback and active upstream-lease suppression are separate states.",
    "Historical core DHCP lease/fallback/service suppression and restart paths.", "src/network.rs appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis")
add("S04", "Address and name services", "DHCPv4 server", "/bndl/dhcp/nova/bin/dhcp /nova/bin/ippool", "implemented_bounded",
    "Per-interface range, lease duration, gateway, DNS, domain, NTP and classless routes; MAC/IP/hostname reservations. New retained global enable flag is being qualified with per-family process/status controls.",
    "No arbitrary option bytes, DHCP RADIUS policy, lease scripts or explicit client-ID reservation model. The managed option set is bounded.",
    "Historical native DORA/options/range controls; the new independent enable switches and process split need new source/native gates.", "src/policy.rs src/network.rs src/services.rs web/app.js tests/native_advanced_services.rs")
add("S05", "Address and name services", "DHCPv4 relay", "/bndl/dhcp/nova/bin/dhcp", "implemented_bounded",
    "Typed enabled relay row with client/local address, up to4 servers and egress interface; now compiled only into the core IPv4 process.",
    "No option82 circuit/remote-ID policy or arbitrary relay options. Base topology interfaces only; unrelated managed virtual interfaces remain excluded.",
    "Historical real relay DORA checks offered/ACK identity, lease range and router option. New split helper retains those assertions.", "src/advanced.rs src/policy.rs tests/native_advanced_services.rs")
add("S06", "Address and name services", "DHCPv6 IA_NA / stateless options", "/bndl/dhcp/nova/bin/dhcp /bndl/ipv6/nova/bin/ippool6", "implemented_bounded",
    "Typed stateful/stateless LAN service, leases and DNS options, constructor-based /64 ownership. New independent DHCPv6 process and retained server switch are written and awaiting qualification.",
    "Stateful suffix range is generated as ::100–::ffff; no custom IPv6 pool/DUID reservation model. This is address assignment, not a DHCPv6 PD server.",
    "Historical real IA_NA exchange and RA flags passed; independent family/RA/socket cases are newly prepared, unexecuted.", "src/advanced.rs src/policy.rs src/services.rs tests/native_advanced_services.rs")
add("S07", "Address and name services", "IPv6 router advertisements / SLAAC", "/bndl/ipv6/nova/bin/radvd", "implemented_bounded",
    "SLAAC, stateless and stateful modes; lease/RA interval/router lifetime/DNS controls with assigned or delegated /64 ownership. New independent RA switch retains interface rows.",
    "No arbitrary ND prefix-list/preference/reachable/retransmit options. RA-only must not imply a DHCPv6 UDP547 listener; the added native test checks that explicitly.",
    "Historical actual autonomous prefixes and M/O flags passed; new independently disabled/RA-only controls remain pending.", "src/advanced.rs src/policy.rs tests/native_advanced_services.rs")
add("S08", "Address and name services", "DHCPv6 prefix-delegation client", "/bndl/dhcp/nova/bin/dhcpclient /bndl/ipv6/nova/bin/ippool6", "implemented_bounded",
    "dhcpcd acquires IA_PD (with IA_NA), persists identity/lease, and assigns selected subnet IDs to downstream /64s. Up to4 uplinks and16 downstream rows per uplink.",
    "Downstream prefix length is fixed to64. No general standalone upstream IPv6 client configuration without the PD model, arbitrary prefix hints or multiple prefix-policy controls.",
    "Historical real Kea IA_PD, downstream RA, saved lease and restart reacquisition passed. New split RA helper still needs its matching run.", "src/advanced.rs tests/native_advanced_services.rs")
add("S09", "Address and name services", "DHCPv6 prefix-delegation server", "/bndl/dhcp/nova/bin/dhcp /bndl/ipv6/nova/bin/ippool6", "not_implemented",
    "Only PD client acquisition and downstream RA are implemented.",
    "No server prefix pools/delegated lengths, DUID/IAID binding or downstream router IA_PD lease lifecycle. Diagnostic Kea is a peer, never a product PD-server implementation.",
    "No product PD-server qualification.", "src/advanced.rs src/policy.rs tests/native_advanced_services.rs")
add("S10", "Address and name services", "DHCPv6 relay", "/bndl/dhcp/nova/bin/dhcp /bndl/ipv6", "implemented_bounded",
    "Typed IPv6 relay rows compile to the independent IPv6 process with family-scoped firewall permissions.",
    "No relay option customization; original native relay DORA gate is IPv4. IPv6 relay interoperability needs a separate peer exchange.",
    "Typed validation/compiler path exists; no full relay6 peer claim from the historical suite.", "src/advanced.rs src/policy.rs tests/native_advanced_services.rs")

add("T01", "Time", "NTP client, NTS authentication and scoped NTP server", "/nova/bin/ntp", "implemented_bounded",
    "chrony enable flag, up to8 sources, NTS-required default, per-source system/private public trust selection, scoped served networks and initial clock-step threshold. Tracking CSV is observed.",
    "The server side is scoped NTP, not an NTS-KE server. No arbitrary chrony directives, GPS/PPS reference clocks or per-source port control.",
    "Historical native NTS authentication, actual time-source selection and trusted peer interaction passed.", "src/advanced.rs tests/native_advanced_services.rs")
add("T02", "Time", "PTP / GPS / hardware timestamping", "/nova/bin/ptp /nova/bin/ntp", "not_implemented",
    "NTP/NTS is managed; no PTP daemon or reference-clock schema.",
    "No PTP boundary/transparent clock, GPS/PPS setup or NIC hardware-timestamp policy. Device support in the vendor catalog is hardware-specific.",
    "No PTP/GPS qualification.", "src/advanced.rs appliance/buildroot/configs/aegis_x86_64_defconfig")
add("H01", "High availability", "VRRP address election", "/nova/bin/vrrp", "implemented_bounded",
    "keepalived fixed VRRPv3 unicast, selected interface/local/peer, VRID, priority and VIPs; BACKUP startup, nopreempt and one-second advert interval; fixed protected hooks.",
    "No VRRPv2/multicast selection, per-instance lists, arbitrary tracking scripts, configurable preemption/advert timer or quorum/fencing. IPv4/IPv6 election addresses validate, but historical peer gate is IPv4.",
    "Historical actual backup/master transition and VIP promotion passed with script-security enabled.", "src/advanced.rs tests/native_advanced_services.rs")
add("H02", "High availability", "Connection-state replication / promotion commit", "/nova/bin/vrrp", "implemented_bounded",
    "conntrackd FTFW with explicit IPv4 sync interface/source/peer, UDP3780, owned lifecycle, external cache and identity-checked fixed promotion commit. conntrackd starts before keepalived.",
    "Sync transport is IPv4. No authenticated/encrypted FTFW by itself, application state, proxy-cache/session replication, configuration replication, quorum or partition fencing. A replicated kernel entry does not prove lossless established-flow continuity.",
    "Historical peer cache replication and automatic promotion hook installing the selected conntrack entry passed; split-brain and continuous application traffic remain unqualified.", "src/advanced.rs tests/native_advanced_services.rs")
add("H03", "High availability", "HA synchronization over managed WireGuard", "/nova/bin/vrrp /lib/modules/5.6.3-64/kernel/drivers/net/wireguard/wireguard.ko", "new_fix_pending_qualification",
    "Audit exposed a guide/validation mismatch. The narrow correction permits an enabled managed WireGuard sync interface only when its local IPv4 is assigned and a peer allowed-prefix covers sync_peer. Other physical-only validations remain unchanged.",
    "All WG topology is identity-read back before daemons; conntrackd readiness precedes VRRP. No handshake-gated promotion or WG+FTFW peer qualification is yet established. Other virtual tunnel interfaces are not silently admitted.",
    "Four new source cases are prepared, not executed. Historical WG and HA tests were separate.", "src/advanced.rs tests/advanced_ha_wg.rs docs/validation/m06-ha-wireguard-control/PROPOSAL.json")

add("O01", "Operations and access", "Managed SSH and SFTP", "/bndl/security/nova/bin/ssh /bndl/security/nova/bin/sshd", "implemented_bounded",
    "OpenSSH admin-only port22 bound to management addresses/source networks; supported public keys, optional rotated password, session/auth limits, internal SFTP and PTY. Private host identity is protected and included only in encrypted backups; cgroup ownership withdraws detached descendants.",
    "One administrator role; no SSH user CA, RADIUS/PAM/2FA, port/tunnel/agent/X11 forwarding or arbitrary daemon options. The admin account has UID0; a distinct root login name is denied.",
    "Historical native key/password/SFTP/PTY, forwarding refusal, disable/recovery and encrypted host-identity restore passed. Installed-disk/WAN qualification is a separate flow.", "src/ssh.rs src/ssh_scope.rs tests/native_ssh.rs web/security-ui.js")
add("O02", "Operations and access", "HTTPS/API and administration", "/nova/bin/www /nova/bin/login /nova/bin/user", "implemented_bounded",
    "Authenticated HTTPS UI and protected controller operations, management interface/CIDR constraints, revision checks, staged confirm/rollback and audit. Aegis API and config schemas are independent.",
    "No WinBox/WebFig compatibility, multiple-role RBAC/MFA, vendor terminal scripting or MAC-level login. Advanced services mostly use complete typed JSON editors with examples, not a fully guided per-field workflow.",
    "Historical DOM/control/native management guards passed; newly added credential/service pages require the new complete UI/source gate.", "src/server.rs src/control.rs src/runtime.rs web/app.js web/security-ui.js")
add("O03", "Operations and access", "Reliable TLS audit export", "/nova/bin/log /nova/bin/logmaker", "implemented_bounded",
    "syslog-ng forwards the controller audit.jsonl to a verified TLS hostname with system/selected public CAs, stable persistent positions and a64MiB reliable queue.",
    "Not a generic syslog receiver or all-engine-log exporter. No plaintext UDP option, message-based exactly-once acknowledgement or application-state replication.",
    "Historical strict TLS delivery, disconnected queue retention across generation change and later drain/source-position checks passed.", "src/advanced.rs tests/native_advanced_services.rs")
add("O04", "Operations and access", "SNMP and traffic-flow export", "/nova/bin/snmp /nova/bin/trafflow /nova/bin/graphing", "not_implemented",
    "Local interface/connection/Suricata counters and UI charts exist.",
    "No SNMP agent/traps/MIB access policy or NetFlow/IPFIX exporter. Local EVE flows and charts do not constitute these wire protocols.",
    "No SNMP/flow-export peer gate.", "src/telemetry.rs src/server.rs src/advanced.rs")
add("O05", "Operations and access", "RADIUS, 802.1X and captive portal", "/nova/bin/radius /nova/bin/dot1x /bndl/hotspot/nova/bin/hotspot", "not_implemented",
    "Local administrator authentication and managed SSH are present.",
    "No subscriber AAA/accounting, HotSpot portal, 802.1X authenticator/supplicant or RADIUS policy. Generic firewall authentication boundaries do not provide those services.",
    "No AAA or captive-portal native qualification.", "src/server.rs src/ssh.rs src/advanced.rs")
add("O06", "Operations and access", "Dynamic DNS and vendor cloud services", "/bndl/advanced-tools/nova/bin/ddns /nova/bin/cloud", "not_implemented",
    "Static DNS records and upstream resolution are managed.",
    "No external DDNS update provider, vendor cloud tunnel or cloud-management enrollment. The current vendor architecture table itself has exclusions; package presence is insufficient.",
    "No DDNS/cloud integration gate.", "src/policy.rs src/advanced.rs src/server.rs")
add("O07", "Operations and access", "UPnP / NAT-PMP", "/nova/bin/upnp /nova/bin/natpmp", "not_implemented",
    "Explicit typed NAT rules can be configured.",
    "No client-controlled port-mapping discovery/service or NAT-PMP/UPnP daemon. NAT alone is not those protocols.",
    "No UPnP/NAT-PMP gate.", "src/policy.rs src/advanced.rs")
add("O08", "Operations and access", "FTP / TFTP / SMB / general file services", "/nova/bin/ftpd /nova/bin/tftpd /nova/bin/fileman", "not_implemented",
    "Managed SSH includes internal SFTP; encrypted backup/update transfers use protected application APIs.",
    "No FTP/TFTP/SMB server UI/lifecycle or general network filesystem appliance. SFTP is a different service.",
    "SFTP was tested in the managed SSH case; no FTP/TFTP/SMB qualification.", "src/ssh.rs src/server.rs src/advanced.rs")
add("O09", "Operations and access", "SOCKS / generic proxy variants", "/nova/bin/socks /nova/bin/socksify /nova/bin/wproxy /nova/bin/rproxy", "partly_implemented_different_scope",
    "Aegis uses an explicit managed Squid HTTP/CONNECT proxy with TLS inspection, ICAP/ClamAV and optional cache/Redis metadata; its detailed security scope is owned by the UTM audit.",
    "No SOCKS service or general reverse-proxy/parent-proxy control. Explicit managed TLS inspection is not universal transparent traffic decryption.",
    "Historical full UTM/TLS native evidence is separate from vendor proxy feature parity and from current reload changes.", "src/utm.rs src/content_scan.rs docs/UTM-PROXY.md")
add("O10", "Operations and access", "Interactive network diagnostics", "/nova/bin/ping /nova/bin/traceroute /nova/bin/sniffer /nova/bin/btest /nova/bin/trafficgen /bndl/advanced-tools/nova/bin/scanner /bndl/advanced-tools/nova/bin/fping /bndl/advanced-tools/nova/bin/macscan /bndl/advanced-tools/nova/bin/pspeed", "no_managed_control",
    "Bounded native observations, service logs, routes/neighbours and dedicated isolated qualification tools exist; a root administrator can use packaged shell tools where present.",
    "No general UI/API ping/traceroute/capture/torch/bandwidth-test/traffic-generator/scanner workflow. Diagnostic test executables are not shipped product features. No vendor MAC-probe compatibility.",
    "The isolated probes establish their specific tests only, not a supported arbitrary diagnostics service.", "src/server.rs src/control.rs src/routing.rs src/telemetry.rs")
add("O11", "Operations and access", "Schedulers, notifications and active monitoring", "/bndl/advanced-tools/nova/bin/netwatch /bndl/advanced-tools/nova/bin/wakeonlan /nova/bin/watchdog /nova/bin/email /nova/bin/profiler", "partly_implemented_different_scope",
    "Aegis has fixed service supervision, bounded health checks, rollback timers and source-specific update operations.",
    "No general user script scheduler/netwatch action language, email/SMS delivery, Wake-on-LAN API or full profiler. Fixed safety/lifecycle code does not imply arbitrary automation support.",
    "Historical lifecycle/rollback observations are scoped; current supervisor reload correction is still awaiting new native qualification.", "src/runtime.rs src/maintenance.rs appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-monitor")
add("O12", "Operations and access", "UPS, serial and embedded-device peripherals", "/bndl/ups/nova/bin/ups /bndl/ups/nova/bin/ups-waker /nova/bin/sermgr /nova/bin/sertcp /nova/bin/portman /nova/bin/led /nova/bin/lcdstat", "not_implemented",
    "The x86 appliance has local console/bootstrap and storage/update support.",
    "No managed UPS protocol, serial-over-IP, modem dialer, display/LED or board-specific peripheral controls.",
    "No corresponding hardware/peripheral qualification.", "src/advanced.rs src/maintenance.rs appliance/buildroot/configs/aegis_x86_64_defconfig")
add("O13", "Operations and access", "Vendor internal programs and opaque package roles", "/nova/bin/agent /nova/bin/crossfig /nova/bin/detnet /nova/bin/figman /nova/bin/loader /nova/bin/moduler /nova/bin/parser /nova/bin/panicsl /nova/bin/sstore /nova/bin/sys2 /nova/bin/undo", "not_a_compatibility_target",
    "Aegis has independent typed configuration, process ownership, authenticated backups and updates.",
    "These names are catalogued as paths only. Their proprietary behavior, privilege boundaries, licensing, internal ABI and dependencies were not reverse-engineered or executed. No one-to-one compatibility claim.",
    "No vendor-code execution or import; static metadata only.", "scripts/inspect-npk.py docs/ROUTEROS-ASSESSMENT.md")

add("Q01", "Kernel policy", "HTB/FQ-CoDel QoS and packet tags", "/nova/bin/net", "implemented_bounded",
    "Typed ingress IFB/egress HTB classes with FQ-CoDel, classifiers, reserved mark bits, masked connection-mark save/restore, DSCP/ECN, VLAN PCP maps and bounded NIC TX queue choice; exact owned tree reconciliation.",
    "No PCQ, arbitrary scheduler algorithms, every vendor burst/equalization knob or hardware queue guarantee. Queue bounds come from observed device capability; throughput/latency scale is unqualified.",
    "Historical native v4/v6 queue/class bytes, DSCP/ECN, mark preservation, PCP, TX queues and foreign-tree refusal passed.", "src/qos.rs tests/native_geo_qos_advanced.rs")
add("Q02", "Kernel policy", "Country-based IPv4/IPv6 filtering", "/nova/bin/net", "implemented_bounded",
    "Independent imported family datasets, shared country selections, scoped input/forward/output address direction, unknown-address policy, interval sets, recovery receipts and protected management exceptions.",
    "This is an Aegis feature, not a package-equivalence inference. No geographic certainty or identity attribution is implied by an IP range. Supplied CSV stays an external import/diagnostic input, never embedded in the product.",
    "Historical dual-family packet counters, management boundary, and supplied284067-row/245-country native capacity case passed.", "src/geo.rs tests/native_geo_qos_advanced.rs tests/native_geo_management.rs appliance/validation/geo-full-database-native-selftest.sh")

def main():
    inventory_path = ROOT / "docs/analysis/routeros/inventory.json"
    raw = inventory_path.read_bytes()
    assert sha(raw) == "fff40bc3ab647056d66644d2981496cb26ee5126066b3fd93481dde2a9a6014e"
    inventory = json.loads(raw)
    paths = {entry["path"] for entry in inventory["filesystem_inventory"]}
    for row in rows:
        for path in row["supplied_package_paths"]:
            assert path in paths, (row["id"], path)
    source_paths = sorted({path for row in rows for path in row["source_paths"]})
    # Artifact locations and all direct source files are bound; no runtime state,
    # secret bank, firmware execution or network operation is consulted here.
    sources = [binding(path) for path in source_paths]
    evidence = [binding(path) for path in (
        "docs/validation/m06-native-case-coverage/RESULTS.json",
        "docs/validation/m06-native-case-coverage/batch-image10/NATIVE-RESULT.json",
        "docs/validation/m06-native-case-coverage/advanced-image10/NATIVE-RESULT.json",
        "docs/validation/m06-core-candidate10-retry4/COMPLETION-VERIFICATION.json",
        "docs/validation/m06-managed-ssh-candidate10/VALIDATION.json",
        "docs/validation/m06-native-family-service-controls/RESULTS.json",
        "docs/validation/m06-coexistence-updater-control/RESULTS.json",
    )]
    default_table = [
        ["HTTPS/controller", "Appliance startup service", "Management listener/source policy; independent process health", "Installed firmware alone does not mean any selected management path is reachable"],
        ["LAN DNS", "Policy::example enabled; live interface policy may alter listeners", "dns.enabled", "Core DNS/DHCPv4 process"],
        ["Router DNS", "client_enabled omission inherits dns.enabled", "dns.client_enabled", "Dedicated loopback resolver only when needed"],
        ["DHCPv4 server", "Example has a LAN pool; hardware bootstrap uses DHCP/fallback and suppression", "dhcpv4_enabled plus configured pools/interface effective state", "New retained switch pending qualification"],
        ["DHCPv6 server", "New factory AdvancedConfig explicit false", "advanced.dhcpv6_enabled plus enabled IPv6 rows", "Legacy omitted switch infers old intent; separate IPv6 process"],
        ["Router advertisements", "New factory AdvancedConfig explicit false", "advanced.router_advertisements_enabled plus enabled IPv6 rows", "Independent of DHCPv6 address service"],
        ["Relay / PD client", "Empty default lists", "Per-row enabled and configuration", "PD client is not a PD server"],
        ["Suricata", "ips.enabled false", "ips.enabled plus selected interfaces/rules; enforce/drop behavior also depends on mode/rules", "A packaged engine is not a running sensor"],
        ["Squid / ICAP / ClamAV", "utm.enabled false; antivirus.enabled true inside that disabled parent", "Parent UTM and AV switches, CA/signatures/readiness", "Nested default true does not start a service by itself"],
        ["Automatic AV updates", "automatic_updates false;12 checks/day retained", "utm.enabled && antivirus.enabled && automatic_updates", "Manual signed update operation remains separate"],
        ["HTTP cache / Redis", "Both disabled by default", "Own flags inside enabled UTM", "HTTP cache effective only when mandatory AV is disabled; Redis is disposable metadata"],
        ["Geo / QoS", "Both disabled defaults", "Own typed flags and configuration", "Kernel policy features, not daemons"],
        ["NTS / BGP / OSPF / HA / audit", "Disabled or empty Advanced defaults", "Per-section or row enable", "Process-running observations do not certify peer health"],
        ["WireGuard / tunnels / VRF", "Empty default lists", "Per-row enabled", "Owned kernel links, not service-process count"],
        ["SSH", "management.ssh_enabled false", "Explicit authentication configuration and enable", "Private host identity and permitted listeners must validate"],
        ["Adaptive learning / AI enforcement", "Adaptive memory enabled, AI mode observe", "Observe/propose/defend and evidence/protection/budget rules", "Enabled memory does not authorize autonomous enforcement in observe mode"],
    ]
    result = {
        "schema": 1, "recorded_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "result": "READ_ONLY_SOURCE_AND_STATIC_PACKAGE_AUDIT",
        "scope": "Routing, VPN, interfaces, HA, addressing and operational protocols; not complete security/AI feature review or vendor compatibility certification.",
        "package_identity": binding("docs/validation/m06-routeros-supplied-package-audit/IDENTITY.json"),
        "static_reproduction": binding("docs/validation/m06-routeros-supplied-package-audit/REPRODUCTION.json"),
        "distinct_supplied_package_contents": 1, "upload_count": 2,
        "supplied_version_label": "7.24", "current_vendor_manual_version": "7.26",
        "catalog_note": "Supplementary current vendor catalog lists PBR, ECMP, RIP/RIPng, BFD, MPLS and multiple VPN families. Architecture and hardware exceptions apply. The current DHCP guide distinguishes address assignment from prefix delegation, and client, server and relay roles. This does not authenticate or execute the supplied 7.24 package.",
        "catalog_sources": [
            {"title": "Software Specifications", "url": "https://manual.mikrotik.com/docs/getting-started/software-specifications/", "source_ref": "turn593422234view0", "accessed": "2026-11-25", "version": "7.26"},
            {"title": "Feature support based on architecture", "url": "https://manual.mikrotik.com/docs/getting-started/software-specifications/feature-support-based-on-architecture/", "source_ref": "turn593422234view1", "accessed": "2026-11-25", "version": "7.26"},
            {"title": "DHCP", "url": "https://manual.mikrotik.com/docs/network-management/dhcp/", "source_ref": "turn593422234view2", "accessed": "2026-11-25", "version": "7.26"},
        ],
        "source_observation": {"files": sources, "frozen_complete_gate": False, "note": "Files were read while owners were implementing approved service controls. Hashes identify this observation, not a final source freeze."},
        "historical_evidence": evidence,
        "qualification_accounting": {"new_native_runs": 0, "new_cargo_runs": 0, "vendor_programs_executed": 0, "mounts_or_imports": 0, "old_source_591_tests_added": 0, "current_source_run1": "INTERRUPTED, no complete test-build/final receipt", "image10_results": "Historical only; not substituted for new controller/image gates"},
        "rows": rows, "row_count": len(rows), "status_counts": dict(Counter(row["aegis_status"] for row in rows)),
        "optional_service_defaults_and_state": [{"service": v[0], "default_configuration": v[1], "activation_control": v[2], "qualification_limit": v[3]} for v in default_table],
        "important_current_changes": [
            "Independent DHCPv4/DHCPv6/RA retained switches, separate IPv6 daemon/config/leases/status/firewall are written by OS owner; new source/native gates pending.",
            "HA WireGuard sync validation mismatch is corrected narrowly; new source tests exist, no combined WireGuard/HA native proof yet.",
            "Automatic AV updating now requires its own default-off opt-in; coexistence fixture explicitly opts in without weakening old assertions.",
            "Persistent provider credential controls and acknowledged Squid reload changes are outside this protocol comparison and still require their new full source/native gates.",
        ],
    }
    (OUT / "CAPABILITIES.json").write_text(json.dumps(result, indent=2) + "\n")
    # Every file or symlink in /nova/bin trees is enumerated, including opaque
    # internal names. Unknown roles remain unknown rather than guessed services.
    program_rows = []
    for entry in inventory["filesystem_inventory"]:
        if "/nova/bin/" not in entry["path"] or entry["kind"] not in ("file", "symlink"):
            continue
        exact = [row["id"] for row in rows if entry["path"] in row["supplied_package_paths"]]
        program_rows.append({"path": entry["path"], "kind": entry["kind"], "bytes": entry["bytes"], "mode_octal": entry["mode_octal"], "target": entry.get("target"), "direct_matrix_rows": exact, "interpretation": "Static observed path; role not independently established" if not exact else "Cross-reference is a source comparison, not runtime equivalence"})
    programs = {"schema": 1, "scope": "All regular-file/symlink entries under each observed /nova/bin tree; complete 893-entry filesystem inventory is retained separately.", "inventory_sha256": sha(raw), "count": len(program_rows), "entries": program_rows, "unmapped_names_remain_opaque": True}
    (OUT / "PROGRAM-PATHS.json").write_text(json.dumps(programs, indent=2) + "\n")
    parts = [
        "# Supplied RouterOS package: routing, VPN and operational comparison\n",
        "This is a source and static-package audit, not a claim of RouterOS feature parity. The two supplied files are byte-identical: one distinct 20,709,974-byte system NPK, SHA256 `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2`, labeled 7.24/stable/i386. The bounded inspector reproduced all 893 filesystem entries and 13 records byte-for-byte. Nine internal bundle directories are not nine separately supplied packages. No vendor program was executed, mounted or imported. See [identity](IDENTITY.json), [reproduction](REPRODUCTION.json) and [full inventory](reproduced-inventory.json).\n",
        "The supplementary official manual currently identifies itself as 7.26. Its feature and architecture catalog is not proof of enabled or licensed behavior in this supplied 7.24 file. The comparison below relies on Aegis schemas, compiler/lifecycle code and explicitly scoped historical tests. [Software catalog](https://manual.mikrotik.com/docs/getting-started/software-specifications/), [architecture caveats](https://manual.mikrotik.com/docs/getting-started/software-specifications/feature-support-based-on-architecture/) and [DHCP role distinctions](https://manual.mikrotik.com/docs/network-management/dhcp/) are supplementary references.\n",
        "## Qualification boundary\n",
        "The historical image10 native passes remain valid for their exact old controller/image and diagnostic inputs. They are not inherited by the new provider-credential, Squid reload or independent-service changes. The latest complete historical source result was 591 ordinary tests; explicitly ignored native cases are separate. Current source10 run1 was interrupted before a complete test-build/result receipt. No Cargo, native guest or vendor execution was performed by this audit. Current approved service changes and new diagnostic cases are prepared and awaiting their next source/native gates.\n",
        "## Concrete controls and gaps\n",
        "The audit found one actionable mismatch: the HA guide recommended managed WireGuard synchronization, while validation admitted only base interfaces. A narrow correction and four source cases now permit only an enabled WireGuard interface with an assigned local IPv4 and an allowed peer address. Existing owned-link creation/readback precedes conntrackd, which precedes keepalived. Combined encrypted synchronization still needs native qualification.\n",
        "The remaining gaps below are functional scope limits: main-table routes do not implement PBR/ECMP or per-VRF route configuration; creating a VRF is not a complete VPN routing service; IPsec and PPP-derived VPNs are absent; PD client acquisition is not a PD server; protocol firewall matching is not protocol implementation. The base topology cannot bridge an advanced GRETAP/VXLAN device, and its VLAN parent validation explicitly excludes stacked tags.\n",
    ]
    for domain in dict.fromkeys(row["domain"] for row in rows):
        parts.extend([f"## {domain}\n", "| Feature | Aegis control and implementation | Limit / missing control | Historical evidence |\n|---|---|---|---|\n"])
        for row in rows:
            if row["domain"] != domain:
                continue
            cells = [f"**{row['id']} {row['feature']}**<br>{row['aegis_status']}", row["implementation_and_control"], row["limits_and_missing_controls"], row["historical_native_scope"]]
            parts.append("| " + " | ".join(cell.replace("|", "\\|").replace("\n", " ") for cell in cells) + " |\n")
        parts.append("\n")
    parts.extend(["## Defaults are not running-service assertions\n", "This table describes named constructor/default and activation semantics, not an observation of a deployed appliance. Hardware bootstrap derives actual interface names/roles and fallback state; it must not be conflated with example-policy addresses.\n", "| Service | Default configuration | Activation control | Limit |\n|---|---|---|---|\n"])
    for row in default_table:
        parts.append("| " + " | ".join(row) + " |\n")
    parts.extend(["\n## Evidence map\n", "[CAPABILITIES.json](CAPABILITIES.json) binds each row to exact package paths, source files/hashes and historical reports. [PROGRAM-PATHS.json](PROGRAM-PATHS.json) enumerates every regular-file/symlink entry in the observed nova/bin program trees; unmapped names remain opaque, not silently omitted or guessed. The full 893-entry metadata inventory remains available. This comparison does not copy vendor code into Aegis or certify ABI, license, signature authenticity or all hardware profiles.\n"])
    (OUT / "ROUTING-VPN-OPERATIONS.md").write_text("\n".join(parts))
    print(json.dumps({"capability_rows": len(rows), "program_paths": len(program_rows), "source_files": len(sources), "artifacts": [binding(str((OUT / name).relative_to(ROOT))) for name in ("CAPABILITIES.json", "PROGRAM-PATHS.json", "ROUTING-VPN-OPERATIONS.md")]}, indent=2))


if __name__ == "__main__":
    main()
