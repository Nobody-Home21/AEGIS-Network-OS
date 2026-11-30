# Service controls and independent DHCP families in AEGIS 0.6

This guide describes the current source contract. A service's configuration,
enable intent and observed runtime state are separate facts. The exact controller
and appliance qualification is recorded in [VALIDATION-0.6.md](VALIDATION-0.6.md)
and the [full feature audit](AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md). Historical
0.4/0.5 instructions do not supersede the independent controls below.

## Initial state

The factory policy provides the core firewall and management services, an IPv4
WAN client, a routed LAN, LAN DNS, DHCPv4 and the example outbound rule/NAT.
DHCPv6, router advertisements, relays, IPS, geographic enforcement, QoS, UTM,
TLS bump, automatic signature updates, Redis, HTTP caching, SSH, VPN/tunnels,
dynamic routing, HA and remote audit forwarding are not automatically activated.
AI starts in Observe mode; stored observations do not by themselves authorize
automatic containment.

Configure an optional service, explicitly enable its relevant master and rows,
apply the candidate, and complete the offered confirmation. Saving a disabled
configuration retains it without starting its daemons. New relay, IPv6-LAN,
prefix-delegation, WireGuard, tunnel and VRF rows default to disabled even when
the JSON omits their `enabled` field. Existing serialized true/false choices
remain intact.

## Console operation

The **Service status** page shows configured state, enabled intent and observed
state. Use **DHCPv4 server** for IPv4 pools, reservations and its master switch.
Use **DHCPv6 server** for IPv6 interface modes and the independent DHCPv6 and RA
switches. DNS server/client controls remain separate from both family masters.
The operational, packet-inspection, Geo, QoS and UTM pages contain their own
activation controls.

For a retained configuration, disabling the service is different from deleting
its rows. Use the switch to stop it while preserving settings. Network and
service changes use the supervised network transaction, including confirmation
and rollback. They can restart the shared management/network group; independent
family activation does not promise an uninterrupted sibling PID or zero packet
loss during reconfiguration.

## DHCPv4, DHCPv6 and router advertisements

| Role | Master setting | Retained configuration | Native ownership |
| --- | --- | --- | --- |
| DHCPv4 server | `dhcpv4_enabled` | IPv4 pools, reservations, lease/domain/DNS/NTP/route options | Core DNS/v4 process; `/run/aegis/dnsmasq.conf`, its PID, `/var/lib/aegis/dhcp/leases` |
| DHCPv6 server | `advanced.dhcpv6_enabled` | Enabled IPv6-LAN rows in stateless or stateful mode | Independent `/run/aegis/dhcpv6.conf`, `/run/aegis/dhcpv6.pid`, `/var/lib/aegis/dhcp/leases6` |
| Router advertisements | `advanced.router_advertisements_enabled` | Enabled IPv6-LAN rows and RA timing/lifetime | IPv6 engine, observed separately from DHCPv6 serving |
| DHCPv4 relay | Each relay row's `enabled` | Explicit local/client/upstream interface and servers | Core family engine; separate relay service status |
| DHCPv6 relay | Each relay row's `enabled` | Explicit local/client/upstream interface and servers | IPv6 engine; separate relay service status |

The IPv6 process has `port=0`, no resolver use and no DHCPv4 serving directive.
DNS and DHCPv4 can share the core process. DHCPv4 and DHCPv6 do not share that
process or lease file. A dedicated system-DNS process is available when the
router needs DNS but LAN DNS serving is disabled.

An empty IPv6 DNS-server list uses AEGIS's link-local resolver only when LAN DNS
is enabled and configured to listen on that same interface. Otherwise the IPv6
service advertises no automatic DNS server. Explicit IPv6 DNS addresses remain
the selected servers regardless of the LAN DNS switch. This rule applies to
both DHCPv6 information and RA RDNSS when their respective services are active;
it does not enable a DNS listener inside the IPv6 process. The compiler emits an
explicit link-local placeholder because dnsmasq suppresses its implicit DNS
defaults in a process with `port=0`.

Disabling a family master retains its settings. Disabling an interface's v4
server preference also retains a compatible custom pool by stable interface
identity. Explicit pool removal or an incompatible configured subnet can remove
that retained scope. Temporary suppression by an upstream lease is reversible.

| Saved IPv6 row | DHCPv6 master | RA master | Effective behavior |
| --- | --- | --- | --- |
| Disabled row | Either | Either | No service from that row |
| SLAAC | Either | On | SLAAC advertisements; no DHCPv6 server from this row |
| SLAAC | Either | Off | Neither DHCPv6 serving nor RA from this row |
| Stateless information | On | On | DHCPv6 information service and stateless-mode RA |
| Stateful addresses | On | On | DHCPv6 IA_NA address service and stateful-mode RA |
| Stateless or stateful | On | Off | DHCPv6 service without managed RA |
| Stateless or stateful | Off | On | **RA-only SLAAC fallback**, while retaining the saved mode |
| Stateless or stateful | Off | Off | Neither service; retained settings remain available |

The console warns about RA-only SLAAC fallback. To stop both managed sources of
IPv6 autoconfiguration, disable both masters. This does not revoke addresses
already obtained by clients or suppress advertisements from another router.

Stateful serving currently implements IA_NA addresses. It does not provide a
downstream IA_PD server, custom DUID reservation editor or arbitrary DHCPv6
option editor. The separate v6 lease file does not automatically populate
dynamic lease names in the core DNS engine. The upstream prefix-delegation
client is a different optional service: it requests prefixes and assigns
configured downstream /64 subnets.

## Reading observed service state

`GET /api/services` separates `dns_service`, `system_dns`, `dhcpv4`, `dhcpv6`,
`router_advertisements`, `dhcpv4_relay` and `dhcpv6_relay`. It includes configured
and eligible interface information, enable intent and available process/socket
observations. IPv6 status also reports configured and effective DHCP/RA modes.

| Fact | Meaning |
| --- | --- |
| Configured | Relevant settings or rows are retained in the current service policy, including disabled rows; the separate network-manager pool cache is described below |
| Eligible | At least one configured interface entry is enabled and applicable |
| Enabled | The effective service master or row authorizes activation |
| Running | The role is enabled, configured and eligible, and live observation establishes its expected owned process, configuration and required sockets |
| Listening | The required owned socket was observed when that role has a socket predicate |
| `not_configured` | No relevant configuration in the current service policy |
| `no_enabled_interfaces` | Configuration exists, but all applicable rows are disabled |
| `not_observed` | Lab mode deliberately does not inspect appliance processes or sockets |
| `unknown` | Live observation could not establish the required ownership, configuration or socket facts |

Disabling the DHCPv4 master preserves its pools in the service policy, so the
role remains configured. An interface-level DHCP disable or upstream-lease
suppression can instead move a custom pool into the network manager's retained
cache. If no current service-policy pool remains, `/api/services` can report
`not_configured` while the `retained_dhcp` field in `/api/network` and the DHCP
page's inactive pool panel still show the saved scope. Re-enabling a compatible static/fallback
interface restores it. This retained cache is not included in the unified
service role's configured count.

A relay socket cannot make a disabled local DHCP server appear running. The
observer checks executable/process identity, UID, start identity, network
namespace, fixed arguments, exact compiled configuration and owned sockets,
then checks stability across the observation. DNS requires owned UDP and TCP
listeners on port 53; DHCPv4 and DHCPv6 use UDP 67 and 547 respectively. RA
requires the owned ICMPv6 socket/configuration. These observations alone do not
prove every configured interface binding or a successful protocol exchange.

Protocol convergence and quality remain separate: a running chrony process is
not proof of synchronized time, a routing process is not proof of an established
peer, and a scanner process is not proof that every download is inspected.
Dedicated status and native packet tests provide those additional observations
where implemented. Unexpected owned processes/listeners are reported as
inconsistent with disabled intent rather than relabeled as successful activation.

## API edits and legacy state

`PUT /api/services` accepts `expected_revision`, the complete `dns`, `dhcp` and
`dhcp_reservations` settings, and the optional `dhcpv4_enabled` switch. Start from
the current snapshot and preserve unrelated settings. Omission of that switch
in a mutation retains the current effective v4 choice.

`PUT /api/advanced` accepts `expected_revision` and the complete Advanced
`config`. The two IPv6 master fields are part of that object. If an older client
omits them, the mutation preserves the previously effective choices. The guided,
section-JSON and full-JSON console editors also preserve them explicitly.
Concurrent revisions and invalid combinations are refused before activation.
These service edits use `/api/network/confirm` or `/api/network/rollback` for
their connectivity transaction.

Stored legacy policy loading is a separate compatibility operation: omitted
v4/v6/RA masters infer the existing enabled pool/row intent. New factory policies
write explicit masters, and new optional rows default off. A legacy SSH-on flag
without its required typed SSH configuration deliberately migrates to disabled.

## UTM dependencies and other granular controls

The UTM master enables only its configured dependencies. TLS bump has its own
switch and requires an explicitly provisioned authority. The nested AV preference
defaults on, but is ineffective while UTM is off. Redis and HTTP object caching
default off. Object caching cannot be combined with the current mandatory
complete-object AV mode; Redis metadata never authorizes skipping a scan.

`antivirus.automatic_updates` defaults false and requires UTM and AV as well as
its explicit opt-in. `update_checks_per_day` accepts 1–50, default 12. A manual
update request is separate, and an accepted wake request is not a completed
signature update. `proxy.tls.ca_default_validity_days` is a default for the next
explicit CA-generation request only; changing it does not rotate the current CA
or cap Squid's mimicked origin-certificate lifetime. UTM must be disabled and
its configuration confirmed before generating/importing a replacement CA.

WireGuard, tunnel, VRF, relay and prefix-delegation entries have per-entry
switches. Time, routing, HA and audit export have their own group switches.
Some finer controls remain shared: NTP client/serving share the time service,
and BGP/OSPF configuration shares the routing master. QoS has a master and
per-classifier switches; queue links/classes/VLAN maps do not yet have separate
retained-disable flags. These are current granularity limits, not hidden
independent controls.

## Recovery and evidence

Family health participates in network confirmation, update/restore health and
automatic recovery. Core recovery reserves a boot-bound restart allowance in a
private durable ledger before requesting a restart: at most three attempts in
300 seconds. Restarting the actuator does not reset that allowance. Invalid or
unsafe ledger state refuses recovery rather than creating a fresh budget.
In-process timing uses a monotonic clock.

The detailed source contract, mode matrix and test bindings are in
[SERVICE-CONTRACT-v2.md](validation/m06-independent-dhcp-services/SERVICE-CONTRACT-v2.md).
The feature audit records separately what was compiled, exercised through the
actual API/console, tested with native peers, and qualified on installed media.
