# AEGIS 0.5 — core networking and name services

This milestone adds typed static routes, explicit bridge VLAN membership and admission, an independent router DNS client, additional local DNS record types, conditional DNS forwarding, and selected DHCPv4 options. The controls use AEGIS configuration, ownership, observation, and confirmation transactions. They are independent implementations using Linux networking and dnsmasq; the supplied RouterOS package informed the feature assessment, not the implementation code.

This document describes the implemented contracts and their limits. Artifact qualification belongs to the release's frozen build and test records under [validation](validation/). A successful unit test, native syntax check, or visible control does not independently establish packet behavior, performance, cold-boot persistence, or hardware support. Earlier 0.4 evidence remains historical.

## Existing deployment behavior

The defaults described in [CONSOLE-NETWORK-0.4.md](CONSOLE-NETWORK-0.4.md) remain: NIC0 is WAN and NIC1 is LAN when two or more NICs are present; a single NIC is LAN. LAN requests DHCP before falling back to `192.168.0.1/24`. Web management starts automatically on the selected LAN management path. WAN management requires an explicit change. The local VGA console presents login followed by a shell, with no serial console. Fresh credentials remain `admin` / `aegis`; persistent credentials are retained.

Installation, eligible blank-disk selection, signed updates, backup compatibility, and recovery are documented in [APPLIANCE.md](APPLIANCE.md) and [UPDATES.md](UPDATES.md). The new network objects and DNS/DHCP settings are persistent configuration; operational observations are not a substitute for an installed writable state volume.

## Static routes and neighbor observations

Network → Routes adds, edits, disables, and removes configured routes. The page distinguishes configured routes from kernel observations; Network → ARP & IPv6 neighbors observes IPv4 ARP and IPv6 neighbor entries. Both observations are bounded and are marked unavailable if a complete response exceeds their limits. An observed installed route proves that the kernel accepted an entry, not that its gateway answers or its destination is reachable.

`NetworkConfig.routes` is an optional array, defaulting to empty. A route has these fields:

| Field | Contract |
| --- | --- |
| `id` | Unique stable identifier: 1–64 ASCII letters, digits, `_`, or `-` |
| `enabled` | Explicit configured enable state |
| `destination` | Canonical numeric IPv4 or IPv6 network CIDR |
| `kind` | `unicast` by default, or `blackhole`, `unreachable`, `prohibit` |
| `interface_id` | Stable configured interface ID for unicast; absent for terminal route types |
| `gateway` | Optional numeric next-hop IP of the same family; absent for terminal routes |
| `metric` | Linux route metric: 0–1,000,000 for IPv4, 1–1,000,000 for IPv6 |
| `onlink` | Explicit permission to use a gateway outside the selected interface subnet; defaults to false |

Example route object; replace the interface placeholder with an ID returned by the network inventory:

```json
{
  "id": "office-services",
  "enabled": true,
  "destination": "10.20.0.0/16",
  "interface_id": "lan-interface-id",
  "gateway": "192.168.0.2",
  "metric": 100,
  "kind": "unicast",
  "onlink": false
}
```

The profile supports at most 64 routes and rejects duplicate family/destination/metric combinations. Enabled unicast routes require an enabled interface with layer 3 configuration, excluding bridge members. Self, unspecified, multicast, loopback, and reserved IPv4 `0.0.0.0/8` gateways are rejected. IPv6 routes require an interface MTU of at least 1280; link-local gateways are scoped by the selected interface. Off-subnet static gateways require explicit `onlink`. Gateways that are broadcasts in a configured static or fallback IPv4 subnet are rejected before staging, including with `onlink`. IPv4 `/31` and `/32` prefixes retain their host-address semantics.

A route whose DHCP interface is absent, lacks a usable address, or whose configured gateway is no longer on its observed subnet is deferred; explicit `onlink` permits the off-subnet case. If the observed DHCP/interface prefix makes the gateway a subnet broadcast, the configured-route status is `gateway_is_subnet_broadcast`, and AEGIS defers installation or withdraws only its exact previously owned entry. `onlink` does not override this check. These observations check address and prefix validity, not gateway liveness.

Routes use the main routing table. Metrics are kernel route preferences, not routing-protocol administrative distances. ECMP, policy-routing tables, VRFs, and dynamic routing protocols are outside this profile. The code contract is in [routing.rs](../src/routing.rs).

### Route ownership and recovery

AEGIS uses protocol number 242 together with an exact route-ownership journal. The protocol number alone does not authorize deletion or adoption. The journal records the family, destination, stable interface identity and current name, gateway, metric, route type, and on-link flag. It is private, locked, bound to the current boot, and isolated by network namespace under `/run/aegis/routing/net-<namespace-inode>/`.

An unknown route at the same destination/metric causes a conflict; AEGIS does not adopt it, replace it, or flush the routing table. Failed adds do not become proved ownership. Cleanup removes only exact owned entries. The operational journal survives controller-state bank exchanges, so service or restore rollback can reconcile entries created by the failed candidate. A reboot starts with an empty runtime journal and reapplies the persisted configuration. Stable interface IDs allow an owned route to follow a verified rename.

## Bridge VLAN membership and admission

Network → Bridges retains the existing software bridge and STP controls and adds explicit VLAN filtering. On a filtered bridge, every member must have exactly one port entry. The router/CPU port has its own membership; a VLAN allowed between external ports does not automatically reach an AEGIS layer 3 interface.

| Mode | Untagged traffic | Tagged traffic |
| --- | --- | --- |
| Access | Classified into the explicit PVID and emitted untagged on that port | Admission guard rejects tagged 802.1Q and 802.1ad frames |
| Trunk | No PVID; untagged frames are not admitted into a VLAN | Only explicitly listed VLAN IDs |
| Hybrid | Explicit untagged PVID | Explicit tagged VLAN IDs, excluding the PVID |

The optional `NetworkInterface.bridge_vlan` object applies only to a bridge. This example makes VLAN 10 the bridge's native management network and allows a tagged VLAN 20 router interface over the trunk; member IDs are illustrative:

```json
{
  "ports": [
    {"interface_id": "access-port-id", "mode": "access", "pvid": 10, "tagged": []},
    {"interface_id": "trunk-port-id", "mode": "trunk", "pvid": null, "tagged": [10, 20]}
  ],
  "router": {"pvid": 10, "tagged": [20]}
}
```

VLAN IDs are 1–4094. A port accepts at most 64 tagged IDs; the complete configuration has at most 256 memberships. Duplicate IDs, an ID used as both native and tagged membership, and missing or repeated member entries are rejected. Native bridge addressing requires a router PVID. An enabled VLAN child requires corresponding router tagged membership. Management on the bridge or a VLAN needs a permitted member path, including a present hardware path during staging and restore.

AEGIS constructs a filtered bridge with filtering enabled, default PVID 0, and links down. It holds affected members down through attachment and membership updates, checks exact kernel membership, and activates the links only after the guard and readback succeed. Access admission uses the owned `nft bridge aegis_vlan` table, whose ownership comment and actual matches/verdicts/counters are checked. An unrelated table using the same name is preserved and rejected as a conflict. Missing kernel, bridge utility, or nftables support causes a guarded failure, not a successful-looking configuration. See [bridge_vlan.rs](../src/bridge_vlan.rs) and the [Linux bridge documentation](https://docs.kernel.org/networking/bridge.html).

This implements software port membership and ingress admission. It does not establish switch-ASIC offload, full transparent layer 2 IDS/IPS, QinQ service-port configuration, MSTP, PVST, or independent per-port STP control. Routed firewall/Suricata enforcement and switching within a bridge remain separate paths.

## Independent router DNS and LAN DNS

Services → DNS server & client has separate switches for the appliance's own resolver and the LAN DNS service. `dns.enabled` retains its existing meaning as the LAN server switch. New `dns.client_enabled` is optional; omission inherits `dns.enabled`, preserving the intent of older configurations, including an explicitly disabled resolver.

| LAN server | Router client | Native arrangement |
| --- | --- | --- |
| Enabled | Enabled | One shared dnsmasq instance serves configured LAN interfaces and loopback; DHCP-derived names remain shared |
| Enabled | Disabled | The LAN/DHCP instance excludes loopback explicitly |
| Disabled | Enabled | The main instance is DHCP-only if pools exist; a separate loopback-only resolver serves the appliance |
| Disabled | Disabled | No DNS listener; independently enabled DHCP pools can continue |

The dedicated resolver serves configured records and upstream resolution, with normal native host-file behavior. It does not share dynamic lease names from the DHCP-only instance. The service status reports `mode: shared|dedicated|disabled`, process availability/state, and this limitation. Switching modes is a restart/confirmation transaction, not a competing second DNS listener added to the same address.

The source-image build now replaces its dangling stock resolver link with an explicit `nameserver 127.0.0.1` configuration. This corrects an implicit configuration dependency. It does **not** establish that source-image DNS was universally broken in 0.4: the historical source guest resolved its local DNS-only hostname through the shipped libc/BusyBox path, while the resolver target was absent. See [the preserved resolver-path evidence](validation/m04-resolver-path.json) and [the source service result](validation/m04-source-services/services-topology-results.json).

`compile-dnsmasq` generates the shared/LAN/DHCP configuration; `compile-system-dns` generates the optional dedicated configuration. The latter is a valid disabled `port=0` artifact when no dedicated resolver is needed. Both are checked before a live service candidate is staged. The launcher owns the persistent DHCP lease path; neither generated configuration can replace it with a policy-supplied path. The dedicated instance has a separate PID/config identity and closes the network transaction lock descriptors before daemonizing.

### Local DNS data and conditional forwarding

Existing A/AAAA records remain supported. The additional default-empty arrays are typed data:

```json
{
  "aliases": [{"name": "router.home.arpa", "target": "aegis.home.arpa"}],
  "ptr_records": [{"address": "192.168.0.9", "target": "directory.home.arpa"}],
  "srv_records": [{"name": "_ldap._tcp.home.arpa", "target": "directory.home.arpa", "port": 389, "priority": 10, "weight": 20}],
  "txt_records": [{"name": "_dmarc.home.arpa", "text": "v=DMARC1; p=reject"}],
  "forward_zones": [{"domain": "corp.example", "servers": ["192.168.0.9"], "allow_private_answers": false}]
}
```

CNAME chains must terminate at a configured local A/AAAA record. Unknown targets, cycles, duplicate aliases, and conflicts with other local owners are rejected. SRV uses `_service._tcp`, `_udp`, or `_sctp`, a hostname target, and a nonzero port; a configured CNAME cannot be its target. Underscore owner labels support directory-service and TXT naming. Explicit PTRs accept IPv4 or IPv6 addresses and must agree with the first local address record's automatically generated PTR when one exists. Redundant matching PTRs are not emitted twice. TXT data is at most 1024 printable ASCII bytes, including the valid empty string; quoting preserves literal quotes, commas, `#`, and backslashes without admitting new configuration directives.

There are at most 256 A/AAAA entries and 512 total local entries across supported types. Up to 32 conditional domains may each select 1–8 distinct numeric upstream IPs. Duplicate domains, wildcard/raw configuration syntax, exact replacement of the local domain, appliance addresses, loopback, multicast, unspecified addresses, and ambiguous unscoped IPv6 link-local upstreams are rejected.

Forwarding includes the configured domain and descendants. Private-answer exceptions are explicit and scoped. Native dnsmasq exceptions also apply to descendant domains independently of forwarding-server selection: a child zone cannot restore rebinding checks underneath a parent exception. AEGIS rejects a child that claims protected answers in that situation; remove the parent exception or explicitly acknowledge the child's private-answer permission. A narrower exception under a protected parent is supported. The underlying options and local-record semantics are documented in the [dnsmasq manual](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html).

Changing the local domain moves every managed appliance A/AAAA address without dropping the other address family or duplicating an equivalent IPv6 representation. References to an otherwise removed managed hostname follow the new name. Operator record owners remain unchanged. If operator addresses still serve the old hostname, CNAME/SRV targets remain attached to that explicit old name; PTRs for the moved managed addresses follow their new canonical name.

### DNSSEC observations

The API separately reports the configured switch, native binary build support, trust-anchor file presence, and whether those prerequisites permit native validation. Lab mode reports unavailable observations instead of inspecting host services. The build probe is bounded and read-only; anchor-file presence is not signature verification, a DNSSEC query test, or proof of correct system time.

The GUI cannot newly enable DNSSEC when prerequisites are unavailable. Live native configuration validation remains the final configuration gate. In particular, the existing source profile's dnsmasq build must not be described as DNSSEC-capable solely because the schema contains a switch. Neither preserved 0.4 profile's missing trust anchors are supplied by this feature. A future DNSSEC enablement needs the correct image build, a maintained trust anchor, reliable time, and signed/unsigned/bogus-answer tests.

## DHCPv4 options

Existing pools, reservations, observed leases, DHCP-client conflict suppression, and persistent lease storage remain. Three optional pool fields add selected client options:

| Field | Option and bounds |
| --- | --- |
| `domain_name` | Option 15; an optional validated client domain |
| `ntp_servers` | Option 42; up to four unique unicast IPv4 addresses |
| `classless_routes` | Option 121; up to 16 unique canonical IPv4 destinations and next-hop addresses inside the client subnet |

```json
{
  "domain_name": "home.arpa",
  "ntp_servers": ["192.168.0.2"],
  "classless_routes": [
    {"destination": "10.20.0.0/16", "gateway": "192.168.0.2"}
  ]
}
```

When classless routes are supplied without a `0.0.0.0/0` entry, AEGIS includes that default route through the pool's configured gateway. An explicit default entry replaces that implicit choice. This is necessary because clients implementing [RFC 3442](https://www.rfc-editor.org/rfc/rfc3442) must ignore the separate Router option when receiving the classless option. Option 121 advertises client routes; it does not install routes on AEGIS itself. Configure appliance routes separately in Network → Routes. The NTP option advertises a server and does not enable a local NTP daemon. The client-domain option does not rename the DNS server's local zone.

The classless profile requires a usable next-hop host in the client subnet; it does not expose the RFC's zero-gateway/on-link form. Arbitrary option bytes, vendor-specific option editors, DHCP relay, DHCPv6, RA, and prefix delegation are not implemented by these controls. Reservation names are compared as fully qualified names, so a bare hostname and its equivalent local FQDN cannot create duplicate lease DNS names.

## Transaction and qualification boundaries

Configuration operations validate typed input, use revision checks, stage the full network/service transaction, and require connectivity confirmation before the deadline. Reconnect after management restarts and confirm on the Interfaces workspace. Failure or timeout restores the previous configuration; local console access remains the recovery path. Native syntax checks and guarded kernel application occur before normal forwarding resumes. In lab mode, configuration and generated artifacts are real, while host interfaces, routes, firewall, and service daemons are unchanged.

The diagnostic fixture [core-m05-services-selftest.sh](../appliance/validation/core-m05-services-selftest.sh) requires a dedicated disposable appliance and a pristine child network namespace. Its [fixed-destination probe](../appliance/validation/core-m05-services-probe.rs) checks DNS UDP/TCP records, mode-specific listener boundaries, shared DHCP names, scoped rebinding, and actual DHCP ACK option bytes. Its existence is not a pass result; the release record must identify the precise controller, image, script, fixtures, probe, and observed outcome. The same distinction applies to the route/bridge packet topology versus a full product API transaction or cold boot.

Remaining work includes DHCP relay and IPv6 RA/DHCPv6/PD, a trustworthy time service, remote audit/flow export and bounded packet capture, traffic shaping, VPN control, dynamic routing, VRFs, bonding/tunnel families, and HA/state synchronization. Firewall protocol matching for GRE, ESP, OSPF, or VRRP does not implement the corresponding tunnel, VPN, routing, or election engine. This milestone does not add arbitrary LLM code execution, automatic model-weight training, unattended generated kernel patches, or a guarantee of flawless autonomous defense. See [AI-OPERATIONS.md](AI-OPERATIONS.md) for the existing bounded AI workflows.
