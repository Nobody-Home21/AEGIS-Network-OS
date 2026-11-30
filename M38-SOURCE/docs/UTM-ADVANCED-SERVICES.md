# Advanced routing and operational services

`src/advanced.rs` implements typed configuration, validation, native configuration
generation, appliance preflight, supervised application, rollback, recovery,
withdrawal and observed status for the services below. Native execution requires
the dedicated appliance marker and root. Lab preflight materializes reviewable
configuration without starting a daemon or changing networking.

## Supported configuration

| Service | Managed behavior | Explicit controls |
| --- | --- | --- |
| Time | chrony NTS client and scoped NTP server | Up to eight sources, mandatory NTS by default, per-source trust selection, bounded public CA bundles, served networks and initial step threshold |
| DHCP relay | Family-specific directives in the supervised core/v4 or independent v6 engine | Per-row enable, client interface and local address, upstream interface, up to four explicit servers, IPv4 or IPv6 |
| IPv6 LAN | Independent IPv6 engine with separate DHCPv6 and RA master switches | Retained enabled rows; SLAAC, stateless information service or stateful IA_NA leases; lease time, RA interval/lifetime and DNS servers |
| Prefix delegation | Foreground dhcpcd manager with persistent identity/lease files | Explicit uplink and IAID, downstream interface/subnet IDs and /64 allocations |
| WireGuard | Owned interfaces, keys, peers, addresses and optional peer routes | Key references, listen port, MTU, peer public/PSK references, endpoint, allowed prefixes and keepalive |
| Tunnels | GRE, GRETAP, IPIP, SIT and VXLAN | Outer endpoints and parent, MTU, compatible key/VNI/UDP port, inner addresses and firewall zone |
| VRF | Owned Linux VRF devices and controlled interface membership | Name, routing table and member list; management-interface moves are rejected |
| Dynamic routing | FRR zebra, BGP, OSPFv2 and OSPFv3 | Router ID, local/remote AS, peer addresses, exact import/export prefix policies, maximum prefixes, multihop, originating networks, interface areas/cost/passive state |
| HA | Unicast VRRP and optional conntrackd FTFW state replication | Peer/local addresses, interface, VRID, priority, VIPs and separate synchronization endpoint/interface |
| Audit export | syslog-ng TLS forwarding with a reliable disk queue | Verified destination name/port, system or additive public CA trust, stable source-position and queue state |
| SSH management | Owned OpenSSH server with persistent host identity | Public keys, optional rotated administrator password, explicit management listeners, authentication/session limits and owned descendant withdrawal |

All native programs and argument shapes are selected by the implementation.
Configuration fields cannot inject shell fragments, executable paths, raw daemon
directives or arbitrary notification commands. WireGuard and tunnel interfaces
are exported through `virtual_interfaces()` so firewall zones, Geo policy, QoS,
inspection and AI interface validation see the managed topology.

See [Service controls in 0.6](SERVICE-CONTROLS-0.6.md) for factory defaults,
configured-versus-eligible status, independent DHCP family ownership, effective
RA/SLAAC behavior and legacy/API omission semantics. New optional rows default
off. Disabling retains configuration; network-service edits still use the shared
guarded restart/confirmation path. Group switches do not imply every subservice
has an independent master: time client/serving and BGP/OSPF retain their documented
shared group controls.

SSH uses `management.ssh_enabled` and `management.ssh` in the shared policy,
with a dedicated authenticated API and guided form. Its listener, key and
cgroup lifecycle is described in [Managed SSH administration](UTM-SSH.md).

## Time and trust

`TimeConfig.require_nts` defaults to true. A source with `nts: false` is rejected
while this setting is active. The existing field name `max_step_seconds`
controls the threshold in the generated `makestep N 3` directive: during the
first three clock updates, an offset larger than N seconds may be corrected by
stepping. It does not cap the size of that correction. Values 1–60 select the
threshold; zero omits `makestep`. Served networks generate explicit NTP input
permits.

`trusted_ca_certificates_pem` accepts public certificate PEMs only: at most 16
certificates, 64 KiB per entry and 256 KiB in total. Duplicate DER, trailing PEM,
private keys and malformed certificates are rejected. Live preflight also checks
CA constraints, key usage when present, and validity through the native OpenSSL
checker shared with the UTM module.

Sources with `use_custom_trust: true` select chrony certificate set 1. Sources
without that flag keep system certificate set 0. The implementation does not
disable hostname or certificate verification. A usable system clock remains
necessary for TLS certificate validity; a running chronyd process does not prove
that it has selected an authenticated time source. Status exposes chronyc
tracking output separately from process ownership.

Chrony's [configuration reference](https://chrony-project.org/doc/4.6.1/chrony.conf.html)
defines `nts`, `certset`, `ntstrustedcerts`, `allow` and `makestep` behavior.

## IPv6 delegation and ownership

Delegation explicitly names every interface the dhcpcd manager may touch. IPv4
configuration and resolver/hostname/time hooks are disabled for that manager.
The uplink enables dhcpcd's user-space router-solicitation/advertisement handling;
downstream interfaces disable solicitation and receive the requested delegated
/64. The client does not use a caller-provided script.

dhcpcd owns RA processing on its selected uplinks. Its Linux backend disables the
competing kernel `accept_ra` and `autoconf` mechanisms. Periodic topology
reconciliation must preserve that ownership and retain delegated addresses and
routes, rather than force a second RA implementation through `accept_ra=2`.
The [dhcpcd configuration manual](https://manpages.debian.org/trixie/dhcpcd-base/dhcpcd.conf.5.en.html)
and [upstream Linux backend](https://github.com/NetworkConfiguration/dhcpcd/blob/master/src/if-linux.c)
describe these controls.

The immutable image provides `/var/lib/dhcpcd` as a link to
`/var/lib/aegis/advanced/dhcpcd-state`. Application verifies that exact link
before allowing delegation. Client identity and leases use that durable state
path. The native selector recorded below exercises saved leases and service
restart; disk-only reboot persistence remains a separate gate. The state path
alone does not establish either result. The Debian client uses the `dhcpcd` account,
UID/GID 65526, for its manager and an empty root-owned
`/var/empty/dhcpcd` chroot. A privileged helper performs restricted networking
and state operations. Preflight rejects an absent or unsafe chroot.

An allocated prefix and downstream RA are operational outcomes. Merely seeing
the client process run is not reported as proof of successful delegation.

## VPN keys, tunnels and routing

`store_secret(root, id, value)` accepts a canonical nonzero 32-byte WireGuard key
encoded in base64 and stores `<root>/secrets/<id>.key` privately. IDs are immutable:
reimporting the same value is idempotent; rotation requires a new ID. The returned
receipt contains the ID and digest, not key bytes. The controller keeps its
authoritative secret copies in configuration banks and hydrates runtime copies
before native preflight/application.

Key placeholders in reviewable plans are resolved only into private immutable
runtime generations. Public peer keys, endpoint syntax, duplicate listeners,
overlapping allowed prefixes and duplicate managed routes are validated.
Routes created for WireGuard peers use AEGIS protocol 243. Interface aliases,
ifindices and native device kinds provide ownership evidence.

Tunnel input permits bind the configured outer endpoint pair to the parent
interface and expected tunnel protocol or UDP port. The base physical topology
publisher continues to own physical interfaces; advanced application owns the
virtual devices it creates.

BGP import/export prefix lists have an explicit terminal deny, including when
an allowed-prefix list is empty. There is no implicit redistribution of every
connected or static route. Each FRR daemon receives only its own generated
syntax, a private VTY socket directory, and a disabled TCP VTY listener. The
fixed routing account is UID/GID 65525. Native configuration checks run before
existing routing processes are withdrawn.

FRR's [OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html) and
[OSPFv3](https://docs.frrouting.org/en/latest/ospf6d.html) references describe the
interface and daemon controls used by these plans. The typed model exposes the
listed controls; it does not represent every vendor-specific BGP attribute or
every FRR CLI command.

## HA and synchronized connection state

conntrackd starts before keepalived. Both nodes begin in VRRP BACKUP state with
`nopreempt`. The fixed Aegis transition helper verifies the active or in-flight
generation manifest and the owned conntrackd process before applying the native
promotion/backup/fault operations. Promotion commits replicated external state
into the kernel, flushes/reloads synchronization caches and broadcasts current
state using the documented conntrack-tools primary/backup sequence.

Before live activation with state synchronization, preflight verifies that the
fixed `/usr/bin/aegis` notification executable and every effective parent are
root-owned and not writable by a group or other users. Symlink targets are
checked explicitly. Unsafe-permission or disabled-notification diagnostics from
keepalived's parser are activation failures. This preserves keepalived's script
security and catches an unusable promotion hook before a VIP changes ownership.

Sync input permits bind the configured peer IPv4 address and UDP port 3780 to
the chosen synchronization interface. FTFW is a replication protocol, not peer
encryption. Use a trusted dedicated synchronization network or a WireGuard
interface when cryptographic transport protection is required.

VRRP election and cache commit do not establish quorum or fencing. Split-brain
behavior, partition recovery, peer loss during sustained traffic and continuity
of real established application flows remain distinct qualification scenarios.
The implementation reports this distinction in status. See the
[conntrack-tools manual](https://conntrack-tools.netfilter.org/manual.html).

## Durable TLS audit forwarding

Audit forwarding requires TLS and a destination host equal to the verified
server name. System CA trust remains enabled. Optional
`RemoteLogging.trusted_ca_certificates_pem` entries use the same bounded public
certificate validation as NTS. The generated configuration requires trusted peer
verification and enables SNI.

The reliable queue is 64 MiB with flow control. Runtime queue files and source
positions live under the stable `advanced/audit-export` directory, independently
of service configuration generations. A fixed destination persistence name
preserves them across service restarts and unrelated advanced configuration
changes. Changing the destination moves the same forwarding pipeline and its
queued records to the newly configured collector. Disabling export preserves
queued records for reenablement. Legacy generation-local queues are preserved by
garbage collection rather than discarded.

The native syslog control socket and PID file are private to the service
generation. Ordinary internal daemon errors are directed to the bounded private
stderr log with `-e`; debug and verbose payload logging are not enabled. Without
that option syslog-ng would send errors to an unconfigured internal source.
Configuration/CA backup and persistent local runtime queues are
separate concerns; queue state is not presented as part of a portable policy
snapshot. TLS transport and a durable local queue do not provide an application
level exactly-once acknowledgment protocol. The syslog-ng
[network destination](https://syslog-ng.github.io/admin-guide/070_Destinations/150_Network/000_Network_destination_options.html)
and [TLS options](https://syslog-ng.github.io/admin-guide/100_TLS-encrypted_message_transfer/004_TLS_options.html)
references document these mechanisms.

## Native transaction lifecycle

`preflight(config, policy, root, false)` generates and integrity-checks a lab
generation. `native_preflight()` additionally requires the appliance boundary,
the expected native engines/accounts, controlled storage paths and available
native parser checks. dhcpcd is validated through its documented PID-path query,
bounded configuration generation and observed startup; it has no claimed offline
configuration-check mode.

`apply()` uses a private journal under `/run/aegis/advanced/net-<namespace>`.
Receipts bind the boot, network namespace, runtime root, complete typed policy,
generation digest, process start times/executables/UIDs/sessions and link
identities. PIDFD-based termination avoids signaling a reused PID. Each native
service starts in a private session. A failed startup refreshes a changed UID
only after immutable process identity agrees, then withdraws both the leader and
its proven worker processes. Logs are bounded to 4 MiB per stream.

SSH additionally uses a private cgroup-v2 scope because an authenticated shell
can create a new POSIX session. The controller records a unique scope token and
the cgroup's device/inode identity before launching sshd; the child enters that
scope before writing its birth record or executing the daemon. Withdrawal uses
the verified scope's `cgroup.kill`, so session changes do not let an owned SSH
descendant escape cleanup. An interrupted launch with a recorded scope identity
can withdraw that exact scope even when the birth record is incomplete. Without
the inode-bearing receipt, recovery may remove only an empty exact-token scope;
it refuses to adopt or kill an occupied one. Missing cgroup-v2 support is a
preflight failure, not a fallback to session-only SSH cleanup.

Every new topology transaction has a unique ownership token recorded before
native mutation. Interface creation includes that token in the alias of the
same `ip link add` operation. If the controller exits before its readback
snapshot, recovery accepts only the exact expected name, device kind, token and
typed creation command. VRF binding intents record both the member identity and
the owned master identity before attachment. A reused name or different master
is a conflict.

This create-time ownership guarantee requires the catalogued Aegis-local
RTNETLINK patch in the `6.12.117-aegis06.1` kernel. The unmodified 6.12.117
kernel accepts an alias in a creation request without installing it. The patch
sets the alias after successful registration, before configuration and the
completed request acknowledgement, and uses the existing registered-device
unwind on failure. It does not promise that an earlier registration notification
already contains the alias. The source archive, patch, and modified source file
are bound by `appliance/buildroot/board/x86_64/kernel-patches.json`; this is not
represented as an upstream backport. Controller recovery continues to require
the exact ownership evidence and refuses a link without that evidence.

Service launch records the boot, namespace, generation, exact native arguments,
executable and expected UID before spawning. The child writes and synchronizes
its PID, process start time and private session into a private birth record
before executing the native engine. A failed birth write prevents execution.
This closes the interval before the parent can capture the child or observe
readiness. Recovery verifies the immutable generation and birth identity before
PIDFD-based withdrawal; it does not adopt a process merely because its name or
listening port matches. Candidate and previous receipts are validated before
recovery, and committed receipts must account for every configured resource.

Existing foreign interfaces, foreign VRF membership and changed process/link
identities are conflicts. A failed candidate attempts to remove only its proven
resources and reconstruct the prior typed generation. Incomplete recovery is an
error with retained evidence. `recover()` handles a recorded interrupted
transaction; `stop_owned()` recovers first and then withdraws owned services and
virtual topology without creating a new empty generation.

Physical rename/delete transactions must withdraw QoS before advanced virtual
topology and stop advanced services before mutating their referenced physical
interfaces. The coordinator then applies rewritten topology, service, firewall
and queue configuration and restores the prior policy on a failed change.
These native subsystems have separate commit boundaries; an nftables transaction
alone does not make the entire operation atomic.

Immutable generations reject tampering rather than overwriting it. Automatic
retention keeps the eight newest generations plus every current/pending
generation and every legacy durable audit buffer. `prune_generations()` exposes
the same conservative cleanup and its reasons for preserving files. A bounded
ceiling stops unlimited accumulation of protected or unrecognized state.

## Qualification

`tests/advanced.rs` covers configuration validation, key immutability and
permissions, virtual topology visibility, native argument/syntax construction,
first-use nested directory creation, generation integrity, CA selection, stable
audit state and generation retention. Internal lifecycle tests create only their
own local processes and prove worker cleanup after a failed leader and refusal
of a mismatched process identity. They also exercise a child-written birth
receipt without a parent-side PID capture, rejection of a changed birth time,
failure to execute when the receipt cannot be written, exact generation-argument
binding, and conservative interface/VRF recovery from pre-recorded intents.

`tests/native_geo_qos_advanced.rs` is an explicit appliance-guest test for actual
Geo/QoS packet effects, WireGuard/GRE payloads, VRF routing and ownership refusal.
`tests/native_advanced_services.rs` is a separate explicit guest peer suite for
NTS authentication, BGP/OSPF route exchange, DHCP relay, DHCPv6/RA modes, Kea
prefix delegation and restart, VRRP/conntrackd promotion, and durable TLS audit
delivery. It applies generated product firewall rules and isolates both network
namespaces and service state mounts. Kea is diagnostic media only and is not
added to the release runtime.

For diagnosis, `AEGIS_NATIVE_SERVICES_CASE` selects one of `nts`, `routing`,
`dhcp`, `pd`, `ha` or `audit` in a fresh isolated fixture. A selected case emits a
separate partial-result marker. Omitting the selector runs the complete sequence
and emits the full-suite marker only after every service gate succeeds.
Each selected case creates its own dependencies: audit creates the diagnostic
TLS material and HA creates its application endpoint. Diagnostic commands use a
20-second deadline and 64 KiB per-stream output bounds; failure reports retain
up to 8 KiB of each stream so native engine, packaging and fixture errors remain
distinguishable.

These tests do not run through a normal `cargo test` invocation. Executed guest
receipts and image/disk-only persistence gates determine qualification. A compiled
test executable or a successful parser check is not reported as a traffic or
persistence pass.

### Component receipts and final-image qualification

The [kernel4 component receipt](validation/m06-components-kernel4/geo-qos-advanced-run2.json)
records a complete pass of the preserved `native-geo-qos-advanced-v8` executable
on **engineering candidate6 with kernel4**, using kernel
`6.12.117-aegis06.1`. This includes WireGuard handshake and payload, GRE payload,
VRF routing, idempotence, foreign-resource preservation, withdrawal and recovery
after interrupted interface creation. The native executable's manifest binds
the module sources used by that test.

That receipt is not a full operational-services pass. NTS, BGP/OSPF convergence,
BGP control-socket readback, DHCP/RA, delegated prefixes, VRRP/conntrack
synchronization and audit delivery are evaluated by the separate peer suite.
A partial success before a
later assertion fails does not make the full peer gate successful.

Three individually selected peer cases subsequently passed on engineering
**candidate7-native2**, the corrected-root image with SHA-256
`e79de4f64313186b6767865758e9db707f46901ff393799778e749f1cc932702`:

| Selected case | Source-bound fixture | Observed outcome |
| --- | --- | --- |
| [HA](validation/m06-advanced-selectors-native2/advanced-ha-run1.json) | `native-advanced-services-v13` | Unicast VRRP backup/promotion, FTFW peer cache replication and automatic promotion-hook commit into the kernel; 10.37 seconds |
| [Audit export](validation/m06-advanced-selectors-native2/advanced-audit-run1.json) | `native-advanced-services-v14` | Independent strict TLS/data control, actual authenticated audit delivery, one queued event retained across a service generation change, eventual delivery and source-position preservation; 71.71 seconds |
| [Prefix delegation](validation/m06-advanced-selectors-native2/advanced-pd-run2.json) | `native-advanced-services-v15` | Actual IA_PD allocation, downstream `/64` router advertisement, saved lease state and reacquisition after service restart; 10.43 seconds |

The [selector scope record](validation/m06-advanced-selectors-native2/SCOPE.json)
binds these receipts and their logs to the image and fixtures. The HA run keeps
script security enabled; its previously rejected hook was traced to an incorrect
SquashFS root owner and passed after the image metadata was corrected. The audit
queue assertion observes a live queued-message count, rather than residual
bytes in a disk-buffer file. The PD diagnostic explicitly binds Kea's allocation
subnet to its receiving interface, as required for this direct link-local client;
its earlier no-subnet replies and the fixture correction are
[preserved](validation/m06-pd-subnet-selection/DIAGNOSIS.json).
These runs use disposable BIOS guests without a
writable guest disk. They therefore establish those service outcomes, not a
complete peer-suite pass, installed-disk persistence or qualification of a later
controller. The newer SSH-bearing private service receipt also requires a
matching controller notification helper when rerunning HA.

The Geo, QoS and advanced module digests in the preserved v8 component manifest
match the candidate7 source freeze. Other controller source and runtime package
contents changed between those images. Accordingly, the candidate6 component
receipt does **not** claim that candidate7 itself passed its native suite,
BIOS/UEFI installation, disk-only persistence or legacy-media preservation gates.
Final-image receipts must identify the tested image and frozen inputs explicitly.

The separate `tests/native-advanced-alias.sh` preflight requires a dedicated
appliance and a disposable child network namespace. It checks immediate
create-time alias readback, preservation of an existing identity on a duplicate
creation attempt, iproute2 rejection of a 256-byte alias without a residual
interface, and exact-identity withdrawal. The length rejection happens before
netlink and is not presented as kernel oversized-attribute or allocation-failure
coverage. It can run before the unchanged Geo/QoS/advanced
native executable, whose interruption fixture then exercises the real
controller recovery path. The preflight itself is not a substitute for that
controller recovery or the packet tests.
