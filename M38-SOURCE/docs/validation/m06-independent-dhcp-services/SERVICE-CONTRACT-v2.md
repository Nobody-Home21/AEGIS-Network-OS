# Independent DHCP and service defaults: final source contract

The implemented correction gives DHCPv4 and DHCPv6 separate desired switches, generated configurations, native processes, PID records, lease files and service observations. Disabling either retains its saved settings. Router advertisements have a separate switch, and relay roles are reported independently from address-server roles. Optional service rows now default to disabled even when a new API/JSON row omits `enabled`.

This is the contract of the current source, not a qualification of a new appliance image. The exact source identities are recorded in [SERVICE-CONTRACT-v2.json](SERVICE-CONTRACT-v2.json). The preceding scoped run passed **142 host tests**, with **two exporter cases explicitly ignored**, and compiled the native Advanced fixture without executing it. That result predates the final defaults/status/API refinements and six new tests. The fresh complete source gate, DOM gate and new-image native gates must establish their own results. Historical image10 passes remain attached to their original implementation.

## The seven public service rows

`GET /api/services` returns the rows below. Service changes remain revision checked and use the existing network confirmation and rollback transaction. A service switch changes desired operation; status independently observes the exact managed process and its protocol socket.

| Row | Retained control and configuration | New-appliance default | Native process and protocol | What its running status establishes |
|---|---|---|---|---|
| `dns_service` | `dns.enabled`, listeners, upstreams and DNS records | Enabled for the initial LAN | Core dnsmasq; UDP53 and TCP53 | Exact generated core configuration and owned DNS sockets |
| `system_dns` | `dns.client_enabled`; omission inherits LAN DNS intent | Enabled in the shared core resolver | Core dnsmasq when shared; separate loopback resolver when LAN DNS is off | Exact selected shared/dedicated resolver and both DNS sockets |
| `dhcpv4` | `dhcpv4_enabled`; `dhcp` pools and `dhcp_reservations` remain saved | Enabled for the configured initial static/fallback LAN pool | Core dnsmasq; UDP67; IPv4 lease file | Exact core process/configuration and its owned DHCPv4 socket; DNS activity alone cannot satisfy it |
| `dhcpv6` | `advanced.dhcpv6_enabled`; stateful or stateless IPv6 rows remain saved | Explicitly disabled; no rows | Independent IPv6 dnsmasq; UDP547; IPv6 lease file | Exact IPv6 process/configuration and its owned DHCPv6 socket; a relay socket cannot label a disabled server running |
| `router_advertisements` | `advanced.router_advertisements_enabled`; IPv6 row modes, DNS and lifetimes remain saved | Explicitly disabled; no rows | IPv6 dnsmasq; raw ICMPv6 | Exact RA configuration and owned raw ICMPv6 socket; it does not claim a transmitted advertisement |
| `dhcpv4_relay` | Each `advanced.dhcp_relay` IPv4 row has its own retained `enabled` value | No rows; omitted new-row `enabled` is false | Core dnsmasq; UDP67 | Enabled eligible relay configuration and owned family socket; distinct from the local address-server row |
| `dhcpv6_relay` | Each IPv6 relay row has its own retained `enabled` value | No rows; omitted new-row `enabled` is false | IPv6 dnsmasq; UDP547 | Enabled eligible IPv6 relay configuration and owned family socket; distinct from the local address-server row |

The basic initial network profile remains usable: WAN IPv4 DHCP discovery, LAN DHCP fallback, management HTTPS, local console, DNS and the configured LAN DHCPv4 scope are core services. A received upstream LAN lease suppresses a competing local server. The reference policy uses LAN192.168.50.1; automatic hardware discovery uses its configured fallback, normally192.168.0.1. These are different supported setup contexts.

### Configured, enabled, eligible and observed are separate

| Field | Meaning |
|---|---|
| `enabled` | Effective desired master selection; relay rows derive it from enabled relay entries |
| `configured` | At least one saved row exists for this role, including retained disabled rows |
| `eligible` | At least one interface row is enabled and eligible for this role, independently of the master switch |
| `configured_interfaces` | All retained interface names for the role |
| `eligible_interfaces` | Enabled eligible interface names; `interfaces` remains an alias for compatibility |
| `running` | Enabled, configured, eligible, exact managed process/configuration and required owned socket |
| `listening` | Enabled/configured/eligible protocol socket observation; null for RA |
| `state` | `disabled`, `not_configured`, `no_enabled_interfaces`, `not_observed`, `stopped`, `unknown`, `not_listening` or `running` |
| `process_state`, `pid` | Separate exact engine identity observation |
| `process_listener_present` | Owned socket presence even when that logical role is disabled; null for RA |
| `unexpected_listener` | A socket exists for an inactive role without a legitimate enabled eligible shared server/relay role |

For example, a saved disabled IPv6 row is `configured:true`, `eligible:false`, `running:false`. With its master off the state is `disabled`; with its master on the state is `no_enabled_interfaces`. An empty row list is instead `not_configured`. This avoids treating retained settings as absent or treating a desired switch as a runtime result.

The observer checks the exact managed argv, including configuration path, PID path, user, group and family lease file; the canonical executable; effective UID65534; network namespace; stable process birth/argv/UID; and exact generated configuration bytes. Protocol socket inodes must remain in the owned process's descriptor inventory across the observations. Extra dnsmasq options, duplicate overrides or a wrong-family lease file cannot be labelled the expected process. Errors or unstable identities remain conservative. Lab status does not inspect the host's services or lease files.

Socket observation is bounded evidence of the managed listener, not proof that every configured interface completed a protocol exchange. Lease records likewise do not establish current service availability. Actual DHCP/RA positives and negatives belong to the matching guest tests.

## Process separation and effective IPv6 modes

| Engine | Fixed runtime configuration | PID record | Persistent leases | Shared logical roles |
|---|---|---|---|---|
| Core dnsmasq | `/run/aegis/dnsmasq.conf` | `/run/aegis/dnsmasq.pid` | `/var/lib/aegis/dhcp/leases` | LAN DNS, optionally router-local DNS, DHCPv4, IPv4 relay |
| IPv6 dnsmasq | `/run/aegis/dhcpv6.conf` | `/run/aegis/dhcpv6.pid` | `/var/lib/aegis/dhcp/leases6` | DHCPv6 address/settings server, RA, IPv6 relay |
| Dedicated system DNS | `/run/aegis/system-dns.conf` | `/run/aegis/system-dns.pid` | None | Router-local DNS when enabled while LAN DNS is disabled |

The IPv6 configuration explicitly disables DNS with `port=0` and excludes IPv4 DHCP on its selected interfaces. The core configuration contains no IPv6 DHCP/RA directives. All instances use the shipped dnsmasq binary and fixed `--user=nobody --group=nogroup` options. DHCPv4 and DHCPv6 consequently have independent instances; RA intentionally shares the IPv6 instance while retaining separate logical control.

| Retained row mode | DHCPv6 master | RA master | Effective behavior |
|---|---|---|---|
| Any disabled row | Either | Either | No service on that row |
| Stateful | On | On | Stateful IA_NA plus stateful RA |
| Stateful | On | Off | IA_NA service without RA |
| Stateless | On | On | Stateless DHCPv6 settings plus SLAAC/RA |
| Stateless | On | Off | INFORMATION-REQUEST/REPLY settings service without RA |
| Stateful or stateless | Off | On | RA-only/SLAAC fallback; saved allocation mode is retained |
| SLAAC | Either | On | RA-only/SLAAC; no DHCPv6 address/settings server |
| Any row | Off | Off | No server or RA; an independently enabled relay is still a separate role |

Both `dhcpv6.effective_modes` and `router_advertisements.effective_modes` expose configured mode, row enablement, actual DHCPv6 mode, actual RA mode and `ra_slaac_fallback`. Thus disabling DHCPv6 while leaving RA enabled does not silently imply unchanged stateful flags. RA-only does not reserve or admit UDP547 for an address server. A separately enabled IPv6 relay may legitimately need that port, while its server row remains disabled.

## Defaults and migration

Factory/new configurations explicitly store DHCPv4 on for the core configured LAN scope and DHCPv6/RA off. Optional collections start empty. The six row types `DhcpRelay`, `Ipv6Lan`, `PrefixDelegation`, `WireGuard`, `Tunnel` and `Vrf` deserialize an omitted new-row `enabled` as false. The GUI also creates disabled examples.

Supported saved snapshots serialize each row's boolean explicitly. Existing saved `enabled:true` therefore remains true. Omitted legacy **global** DHCP flags keep their previous inference: IPv4 from nonempty pools; IPv6 from an explicitly enabled stateful/stateless row; RA from an explicitly enabled IPv6 row. This is distinct from omission in a protected mutation: an older `/api/services` or `/api/advanced` request retains the current effective master intent rather than silently re-enabling a disabled service.

The UI preserves that intent before both adding and replacing a legacy row. Its regression uses the supported lab whole-policy route to create genuinely omitted globals and inspects the outgoing UI fields before backend retention can hide an error. NTS-required and OSPF-passive defaults remain true because they are security/adjacency preferences inside otherwise disabled optional services, not daemon activation switches.

## Other implemented service roles and dependencies

This table records the implemented control boundaries. It is not a claim that AEGIS duplicates every feature of the supplied RouterOS7.24 package or options documented for later RouterOS releases. The separate supplied-package audit inventories those differences.

| Role | Activation/default | Native ownership and observations | Remaining boundary or limit |
|---|---|---|---|
| Management HTTPS and actuator | Core on, scoped management addresses/networks | AEGIS supervisor, separate unprivileged frontend and privileged actuator | Authentication/management policy still required; source and actual HTTPS gates are separate |
| Local console and network monitor | Core on; root account locked | S41 credential preparation, VGA getty, independent AEGIS network monitor | No serial login service; console/admin credential lifecycle is distinct from optional SSH |
| IPv4 uplink/fallback client | Per-interface mode; WAN DHCP and LAN fallback discovery initially selected | Owned BusyBox udhcpc instances, per-interface PID/lease/hook | Client role is not a DHCP server |
| DHCPv6 prefix client | Per-row off by default; uplink/IAID/downstream retained | Advanced-owned dhcpcd, UDP546, persistent lease state | Requests IA_NA and IA_PD together and assigns delegated /64s to local LANs; no independent general address-only client mode |
| DHCPv6 prefix server | Not implemented | No product IA_PD server model or daemon configuration | External Kea test peers must not be counted as a shipped downstream-router PD server |
| Time client / scoped NTP server | `advanced.time.enabled=false`; selected sources and serve networks retained | Owned chronyd; NTS upstream trust and tracking; UDP123 serving where selected | NTP serving uses the same master and network list; no separate retained server master; upstream NTS client does not imply an NTS server |
| BGP / OSPFv2 / OSPFv3 | `advanced.routing.enabled=false`; protocol arrays retained | Owned zebra and selected FRR daemons; BGP179, OSPF protocol89; VTY TCP off | Shared routing master, not independent retained per-protocol master switches; process state alone is not route exchange |
| WireGuard | Per-interface off by default; secret references and peers retained | Owned kernel link, kind/alias/ifindex and native peer configuration | Link existence is not a handshake; HA sync accepts only enabled assigned managed WG with remote peer coverage |
| GRE/GRETAP/IPIP/SIT/VXLAN | Per-interface off by default | Exact owned kernel links | Installed modules or default fallback links are not configured tunnels |
| VRF | Per-instance off by default | Owned VRF links and memberships | Kernel role; no daemon |
| VRRP / state synchronization | `advanced.ha.enabled=false`; sync separately dependent on HA | Owned keepalived and conntrackd; synchronization readiness before election | No split-brain fencing or uninterrupted-flow claim; sync still depends on enabled HA |
| Remote audit export | `advanced.logging.enabled=false` | Owned syslog-ng, private source position and persistent delivery queue, authenticated TLS | Process status is not actual delivery; delivery/drain requires its native peer test |
| Geo policy | Off by default; imported databases alone do not activate enforcement | Owned nftables sets/rules and exact database identity | Both address families and direction/interface scope are explicit |
| QoS | Off by default | Owned HTB/FQCoDel classes, classifiers and VLAN-priority operations | Readback and actual packet counters are separate from desired class definitions |
| IDS / IPS | `ips.enabled=false` | Owned Suricata supervisor, NFQUEUE and rule acknowledgement | Routed IPv4/IPv6 packet behavior requires the matching inspection gate |
| Explicit proxy / TLS inspection | Outer UTM off; TLS preference off | Owned Squid, optional cert helper, owned listener and durable reload acknowledgement | New reload correction awaits matching-image supervisor proof; old failures are retained |
| ClamAV / ICAP | Outer UTM off; nested AV preference true | Clamd and broker run only when both UTM and AV are enabled | Nested AV preference is not default process activation; metadata/cache cannot substitute for fresh scan evidence |
| Signature updater | Explicit `automatic_updates=false`; frequency12/day when enabled | Freshclam only when UTM, AV and updater are all selected | Manual update is a separate operation; disabled updater is not a degraded expected process |
| Redis / proxy caching | Both off; dependent on UTM | Separate owned Redis and typed Squid cache settings | Cache hits are not malware scan attestations |
| SSH management | `management.ssh_enabled=false` | Exact-owned sshd plus cgroup-scoped descendant lifecycle; management addresses TCP22 | Key/password/host-identity policy retained; authenticated login and installed persistence require native gates |
| Provider credentials / external inference | No automatic provisioning or external call from adding a provider | Protected write-only persistent credentials, metadata-only status and common resolver | Provisioning/rotation/tombstones survive supported backup lifecycle; actual remote model quality is not implied |
| Adaptive evidence memory | Core enabled in Observe | Bounded in-process evidence/pattern memory; active actions require explicit autonomy policy | Passive memory does not mean autonomous blocking or model-weight training |

Engineering image construction excludes distribution service units. The Buildroot profile replaces the complete init table without an `rcS` entry and starts AEGIS's explicit init path. A stale Redis cleanup filename leaves an inert vendor script in that unbuilt profile; it is not an observed boot activation. The expanded Buildroot configuration/source checks remain distinct from a completed expanded source-userland image build.

## Recovery, rollback and retention

Every family change uses the existing confirmed network transaction. Compilation and listener-conflict validation happen before replacing the managed set. Startup acknowledgement and update/restore health now require the expected core, IPv6 and dedicated-system resolver states and protocol sockets; inactive unexpected family sockets also prevent healthy status.

**Reconfiguration still restarts the shared S40-managed service set.** Independent desired settings, configurations and processes do not promise an uninterrupted other-family PID or uninterrupted traffic during that transaction. Disabled settings are retained and can be restored by rollback or explicit re-enable.

Core recovery requests the independent network owner rather than synchronously restarting the requesting actuator. A private durable ledger reserves at most three recovery requests per300seconds before publishing a request. Its boot identity and monotonic boot clock survive actuator replacement; a boot change resets a valid prior-boot ledger. Corrupt, malformed, oversized, unsafe or uncertain ledger state refuses recovery instead of resetting the budget. In-process check throttling and the extension recovery window use monotonic `Instant`, avoiding wall-clock adjustment stalls. The scoped host gate passed the actual separate-process budget regression and unsafe-ledger controls.

## Validation and remaining gates

- [Scope2 exact results](run2-passed/RESULTS.json):142 passed,0 failed,2 ignored exporters;11 commands including native compile-only;342 source inputs unchanged.
- [Post-scope approved changes](../m06-service-status-retention/applied-final/APPLIED.json): six optional defaults, configured/eligible semantics, protected omitted-master retention and six new ordinary tests; formatting only, no separate repeat Cargo run.
- [Stateless wire fixture application](../m06-native-stateless-information/APPLIED.json): exact INFORMATION-REQUEST/REPLY with DNS option23 and client identity, server-ID presence, no address/prefix allocation, owned547, no RA, bounded retries and restoration.
- [Final Python gate](../m06-python-candidate10-run2/RESULTS.json):138 registered methods across17 modules,219 separate namespace cases and4 SquashFS metadata checks;343 frozen inputs unchanged.
- Complete Rust and DOM qualification, new controller/image construction, independent-family guest exchanges, actual S40 observation/recovery, immutable-root refusal, both firmware installations, SSH/Geo/QoS persistence and signed A/B/encrypted restore remain separate required gates.

The source protocol test runs generated dnsmasq configurations in fixture-owned processes. It alone does not prove final S40 privilege drop/argv, actual service status, cold boot, or live cross-family continuity. DHCPv6 dynamic lease-name import into the separate core DNS process and downstream IA_PD serving are explicit unsupported capabilities; their absence is not hidden behind a generic DHCPv6 “running” label.
