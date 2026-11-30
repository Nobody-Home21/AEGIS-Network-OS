# Implemented architecture

AEGIS 0.6 combines a deterministic Linux firewall with a bounded decision service.
The packet path does not wait for an LLM. The original code is Rust, with an
embedded HTML/CSS/JavaScript console; appliance construction uses existing Linux
networking components.

This document describes implemented source behavior. Qualification belongs to
the exact controller and image identified in [VALIDATION-0.6.md](VALIDATION-0.6.md) and
the release records. Earlier boot, packet and browser results remain evidence
for their original artifacts; adding a control or passing a configuration test
does not establish its performance or reliability on a new image.

[Service controls in 0.6](SERVICE-CONTROLS-0.6.md) defines the current optional
service defaults, independent DHCP family processes, retained enable switches
and observed status. The [full feature audit](AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md)
separates implemented endpoint roles, firewall matches and remaining gaps.

```mermaid
flowchart TD
    Traffic["Routed traffic"] --> Filter["nftables policy"]
    Filter --> Sensor["Optional inline Suricata"]
    Sensor --> Forward["Authorized forwarding"]
    Sensor --> Evidence["Bounded EVE evidence"]
    Evidence --> Local["Fixed local response"]
    Evidence --> Worker["Unprivileged inference worker"]
    Worker --> Model["Configured model endpoint"]
    Model --> Proposal["Typed proposal"]
    Local --> Broker["Policy authorization broker"]
    Proposal --> Broker
    Manual["Authenticated operator"] --> Broker
    Broker --> State["Durable state and audit"]
    Broker --> Filter
```

The diagram is a relationship overview. Kernel hook priority, state handling,
NAT and queue placement are defined by `src/policy.rs`, rather than by a second
independent UI rule implementation. IDS-only mirror/SPAN capture is a separate
sensor deployment and is not automatically started by this profile.

## Code boundaries

| Module | Responsibility |
| --- | --- |
| `policy.rs` | Strict configuration types, action authorization, nftables and dnsmasq generation. |
| `granular_firewall.rs` | Typed extended packet/connection predicates, address sets, scoped logging, rate/connection admission and masked packet/connection marks. |
| `geo.rs` | Authenticated-upload storage, internal IPv4/IPv6 CSV validation, named country inventory, exact interval compilation and bounded compiled-policy recovery. |
| `qos.rs` | HTB/FQ-CoDel and IFB plans, reserved class marks, DSCP/ECN, VLAN priorities, transmit-queue bounds and exact-owned native readback/recovery. |
| `utm.rs` / `content_scan.rs` / `archive_inspect.rs` | Squid/ClamAV/Redis configuration and lifecycle, authenticated full-object ICAP inspection, bounded independent archive expansion and current containment checks before release. |
| `utm_reload.rs` | Private UTM child module binding pending/applied ACL receipts to the exact owned process, typed configuration and replacement listening socket; acknowledged no-op avoidance and interrupted reload recovery. |
| `adaptive.rs` | Persistent native-signature observations, disjoint feedback receipts, bounded verified response preferences and corroborated packet/content proposals. |
| `advanced.rs` | Typed DHCP relay, IPv6 RA/DHCPv6/PD, NTS, WireGuard/tunnels, VRFs, FRR, HA and TLS audit service configuration and exact-owned lifecycle. |
| `extensions.rs` | Coordinated Geo, queues, UTM and operational-service preparation, application, health, reconciliation and recovery. |
| `runtime.rs` | Serialized state changes, revision/feedback checks, firewall and service commit-confirm paths, expiry, local playbook, inference reservations and connection reporting. |
| `network.rs` | Physical/VLAN/bridge identity and topology, bounded shell-free link plans, guarded network transactions, DHCP/static observations, retained custom pools and effective policy reconciliation. |
| `dashboard.rs` | Bounded CPU, memory, uptime and per-interface counters/rates; counter resets and missing observations remain distinguishable from zero. |
| `services.rs`, `services/native.rs`, `services/recovery.rs` | Separate DNS/DHCPv4/DHCPv6/RA/relay observations; exact owned engine/configuration/socket checks; native syntax validation; boot-bound durable core-restart allowance. |
| `appliance_status.rs` | Read-only boot, mount and disk observations, persistence checks, and the pre-controller optical-media state compatibility decision. |
| `auth.rs` | Shared administrator credential verification, bounded login work, rate limits and expiring memory-only web sessions. |
| `storage.rs` | Bounded regular-file reads, private permissions, synchronized atomic file replacement and bounded hash-linked audit. |
| `telemetry.rs` | Source-timestamped EVE normalization, partial-line handling, rotation detection and bounded priority intake. |
| `ai.rs` | Four provider protocol adapters, endpoint/trust validation, request and response limits, strict proposal parsing. |
| `provider_credentials.rs` | Private versioned write-only key custody, shared-reference status, persistent removal markers, atomic updates and exact-state journal recovery; shared resolution and encrypted-backup semantics. |
| `worker.rs` | A separate inference process with a cleared environment, selected credential, bounded IPC and Linux privilege/resource limits. |
| `server.rs` | Common independently authenticated typed handlers, lab server and actuator-owned maintenance/telemetry/local-response/model scheduling. |
| `frontend.rs` / `control.rs` | Unprivileged HTTPS frontend and root-owned bounded Unix IPC, peer checks and independent request authentication. |
| `detection.rs` | Registered source policy, bounded rule versions, isolated native validation, activation/recovery and sensor acknowledgement. |
| `updates.rs` / `backup.rs` | Signed A/B image state machine, trust/sequence checks, encrypted allowlisted export and atomic recoverable directory restore. |
| `maintenance.rs` | Independent local health, exact-certificate HTTPS probe and fixed queued reboot/restore lifecycle operations. |
| `main.rs` | Configuration, export, recovery, compilation and server CLI entry points. |
| `appliance/buildroot` | Pinned source-image profile and shared overlay for automatic networking, console credentials, service startup and supervision. |
| `appliance/validation` | Separately identified bootable Linux engineering image, shared unattended BIOS/UEFI GPT installer and real-kernel/QEMU checks. |

The live frontend runs as UID 65531, inference as UID 65532, and rule validation
as UID 65533. The actuator alone owns root state and policy actuation. Unix peer
credentials, private socket permissions and the actual administrator credential
are checked independently. The HTTP frontend cannot select commands or paths.
Suricata uses UID 65530 but retains NFQUEUE network capabilities; its authority
is documented explicitly in the threat model. Monolithic `serve --apply` is
refused; `serve` remains an isolated development lab.

## State and configuration

The controller directory is `/var/lib/aegis/controller` on the appliance. The
following files have distinct owners and purposes:

| File | Purpose |
| --- | --- |
| `state.json` | Authoritative controller policy, active restrictions, retained evidence, proposals, feedback, bounded device observations, providers, inference budget and persistent adaptive pattern memory. |
| `network.json` | Interface/management intent, last applied configuration, retained custom DHCP scopes, and a pending transaction with previous policy/configuration/cache for rollback. |
| `console-password.hash` | Private SHA512-crypt administrator credential shared by web authentication and console login. |
| `admin-default-password` | Private marker used to display the voluntary initial-password notice. |
| `token` | Separate private compatibility credential for existing API/CLI clients. |
| `tls/` | Management certificate, private key and ownership marker for automatically issued certificates. |
| `audit.jsonl` | Bounded hash-linked operational audit; external anchoring is needed against an attacker who controls state storage. |
| `detection/`, `sensor/local.rules` | Reviewed rule source/index/history and the selected effective file. |
| `provider-secrets.json`, `provider-ca/` | Private provider credential authority and bounded CA material. The versioned key store retains a revision and stored/removed entries; legacy flat stores remain readable. Only the selected resolved credential is passed to a worker. |
| `provider-credentials-pending.json` | Private before/after state-bound intent for provider-reference changes. Startup resolves only an exact old or new committed state and refuses unrelated state. This transient recovery journal is not restored as another appliance's authority. |
| Country database catalog and selected CSV files | Immutable digest-identified country input, validated metadata and separately selected address families. The source CSV is parsed inside Aegis. |
| Inspection authority and operational secret stores | Private authoritative CA/VPN material included by validated encrypted backup; native service copies are rehydrated from this authority. |
| `core-service-recovery.json` and its lock | Private boot-bound, monotonic core restart allowance, durably reserved before requesting recovery; restarting the actuator does not reset the budget. |

Sibling `updates/` state holds publisher trust, sequence floor, uploads and image
transactions. A private sibling restore journal retains the original and
candidate controller directory identities; neither location is controlled by
HTTP-supplied paths. They deliberately survive an atomic controller restore.

`policy.json` is an initialization template; editing it after `state.json`
exists does not update the running policy. Generated firewall, dnsmasq and
policy exports are derived output. The network manager reconciles hardware and
lease observations with `network.json` and installs the resulting policy into
`state.json` while the controller is stopped. Export the current policy through
the API or CLI rather than treating an old generated file as authoritative.

Active DHCP pools live in the effective policy. Customized pools temporarily
suppressed by an upstream lease also have a bounded `saved_dhcp` entry in
`network.json`, keyed by stable interface identity. Only non-default pools need
this additional state. A corresponding pending snapshot supports rollback.
Explicit pool removal or an incompatible configured subnet removes the retained
scope. Disabling the family master or a compatible per-interface server
preference, and temporary suppression by an upstream lease, retain settings.
The cache uses the same typed pool validation on load and backup restore.
DHCPv4 lease observations use `/var/lib/aegis/dhcp/leases`. The independent
IPv6 engine uses `/var/lib/aegis/dhcp/leases6`, its own compiled configuration
and `/run/aegis/dhcpv6.pid`. Neither lease file replaces configured intent.
The supervised launcher and family lease API agree on the selected paths.
Generated DNS/DHCP policy does not emit a lease-file setting: dnsmasq gives
singleton configuration-file settings precedence over command-line options, so
an embedded path would override the deployment's storage location. The server
continues to run as `nobody:nogroup` with a private writable lease directory.

Release 0.6 declares state compatibility generation 4 in release/update and
encrypted-backup metadata. This boundary applies to complete stored
configuration, independently of typed objects that use `schema_version: 1`.
Generation-4 signed updates require a compatible generation-4 source; an older
installation needs a separately supported fresh installation and validated
configuration restore. [UPDATES.md](UPDATES.md) defines the precise migration
rules. Historical 0.4 used generation 2; its earlier compatibility claims do not
authorize a new cross-generation A/B update. Unknown fields, invalid caches and
unsupported future generations are rejected.

Controller mutations are serialized, with revision or generation checks as
appropriate. A separate OS writer lock prevents a second cooperating controller
from opening the same state directory; network and credential operations also
have their own cross-process locks. Firewall policy is compiled, checked by
nftables and applied as an owned-table batch. State persistence and audit
failures are surfaced; failed controller recovery blocks further mutations.
Storage exhaustion, interrupted multi-file transactions and power loss remain
explicit fault-testing gates.

Manual firewall policy changes receive a 90-second confirmation window. Timeout
or controller restart rolls back the candidate and advances the revision. The
latest 16 prior policy revisions are retained. Network and service changes use
a separate 120-second transaction described below. The API prevents editing
firewall policy while a network transaction is pending. Temporary restrictions
also have kernel set timeouts, so controller termination does not make a
temporary rule permanent.

Network stage and confirmation operations require an audit record before
mutation. If a trailing audit append fails after a durable network change, the
API retains the successful result, marks audit failure explicitly and blocks
further ordinary mutations. Rollback remains requestable during that condition,
although restoring state still requires usable storage. The web console shows
the warning alongside the committed result.

## Automatic boot and installation

The default appliance ISO boots without a serial console or a setup wizard.
Its installer runs before networking and authentication. It can initialize one
eligible, entirely zero-filled disk after checking the complete disk and image
payload. Eligibility includes a writable, non-removable device with 512-byte
logical sectors and, for the 0.6 profile, a size of 4 GiB through 2 TiB. It preserves nonblank disks
and all candidate disks when blank-target selection is ambiguous. With no
installation target selected, the default live-media profile continues into
temporary management without prompting.

An existing `AEGIS_STATE` volume takes precedence over blank-disk discovery.
The installer requires one matching `AEGIS_BOOT` volume on the same parent disk.
Installed-slot boot continues through the existing A/B trial workflow. Optical
boot first mounts the boot volume read-only with journal replay disabled, reads
the last-good selector, and compares the running release identity with that
confirmed slot. Only an exact match permits loading the existing state. The
comparison is an identity guard; it does not replace signed-update verification
or establish firmware authenticity.

Different or unverified optical-media identities leave the installed volumes
unmodified and start a fresh RAM-backed session with an explicit compatibility
notice. Saved credentials and settings remain on the installed disk and are not
loaded into that temporary session. Missing, ambiguous or unreadable existing
boot/state storage instead keeps remote management closed. Booting newer media
does not upgrade installed slots; use the signed update path or a separately
prepared migration. These distinctions prevent new state fields from making a
still-installed older controller unable to read its configuration.

The shared installation path writes GPT EFI, BIOS boot, image-slot and ext4
state partitions. GRUB boots a confirmed slot or consumes one candidate trial.
The 0.6 bootstrap verifies the pinned SquashFS payload before mounting the
runtime root read-only, then mounts explicit writable runtime/persistent state
before preparing accounts and network services. A completed installation record
distinguishes installed, reused and live operation. Source-built and pinned
Debian engineering images use the same layout while retaining separate build
and test provenance. This does not establish Secure Boot or hardware coverage.

`GET /api/system/installation` reports observations rather than accepting disk
commands. Persistent status requires the expected writable ext4 state mount,
matching block-device identity, and the controller directory on that mount;
an installer success message alone is insufficient. The response distinguishes
installed-disk boot, matching-media reuse, preserved incompatible installation,
temporary state and unknown/error conditions. Disk discovery and readback do
not provide a web API for formatting a selected device.

`S40aegis` owns physical/logical interface configuration, DHCP clients, DNS/DHCP service and
controller/sensor startup. `S41aegis-console` prepares the shared administrator
credential and the local VGA/keyboard login prompt. `S42aegis-network-monitor`
starts an independent monitor for network reconciliation and transaction
timeouts. That monitor also runs a separate bounded health process and serializes
queued stopped-writer restores and update restarts. Firmware confirmation is
never accepted as an HTTP-supplied boolean. Failure to initialize credentials leaves login locked rather
than opening an unauthenticated shell. See [APPLIANCE.md](APPLIANCE.md) for the
deployment profiles and [VALIDATION.md](VALIDATION.md) for exercised image gates.

## Interface and management control

Ethernet inventory uses kernel metadata and hardware MAC identity, with device
path and interface index ordering for the first configuration. The first NIC
becomes WAN and the second LAN. A single NIC becomes LAN. Additional NICs are
retained in inventory with disabled DMZ defaults. Saved MAC identity takes
precedence on later boots, so editing a Linux interface name does not change
which adapter owns the configuration.

The same persistent interface list supports up to 32 physical and logical
interfaces in total. Physical entries default to `kind: "ethernet"`; unchanged
defaults omit the new fields when serialized. Logical entries use a typed
stable ID and a deterministic locally administered MAC. Changing a Linux name
does not change either identity.

| Kind | Persistent relationships | Constraints |
| --- | --- | --- |
| Ethernet | Hardware ID equals MAC | Physical identities cannot be added, removed or rebound through an edit; discovered extra hardware is enrolled disabled. |
| VLAN | `parent` stable ID and `vlan_id` | 802.1Q tag 1–4094, unique per parent; parent is Ethernet or a bridge, with sufficient MTU. Direct VLAN parents and enslaved Ethernet parents are rejected. |
| Bridge | `members` stable IDs and `stp` | 1–31 unique Ethernet/VLAN members, each in the same zone and owned by only one bridge; no bridge nesting. STP defaults on. |

The topology is a dependency graph. Unknown references and cycles are rejected
before staging. An enabled child requires enabled dependencies; bridge and VLAN
MTUs cannot exceed their member/parent limits. Bridge members have no independent
configured layer 3 address or DHCP server: those settings belong on the bridge.
Management on a logical interface must have a realizable physical path. A bridge
with one missing member may remain realizable through another present member;
carrier is not required for preparing an offline configuration.

LAN first requests an IPv4 DHCP lease. If acquisition fails, it uses
`192.168.0.1/24`. WAN uses DHCP. dnsmasq serves a local DHCP pool only on eligible
static/fallback LAN or DMZ networks; an upstream LAN lease suppresses that
local server. Learned addresses feed firewall source networks, NAT, local DNS,
protected appliance addresses and the management URL. Overlapping learned
subnets are held down conservatively to preserve management, and forwarding
remains disabled on a detected conflict.

`GET /api/network` exposes configuration, inventory, observed runtime status and
any pending transaction. `PUT /api/network` requires the expected revision and
can change names, labels, roles, enabled state, MTU, addressing mode, static and
fallback addresses, DHCP-server intent and management access. Device IDs and
physical MAC identities cannot be rewritten by this API. Logical interfaces can
be created, edited and removed when their dependencies permit it. Selected
management interfaces must remain enabled and capable of obtaining an address
through present hardware. The current appliance web listener
requires IPv4; the firewall compiler's IPv6 capability does not imply a complete
IPv6 router deployment.

Management starts enabled on LAN at HTTPS port 8443. The independent early
access guard and compiled policy restrict the management port to selected
interfaces and source CIDRs. WAN management requires an explicit setting.
Automatically owned self-signed certificates are renewed for observed
management addresses; custom certificates without the ownership marker are
retained. Administrators should validate or replace the initial certificate
through their deployment trust process.

A live interface change is persisted as a staged transaction. The independent
monitor stops services and holds routed forwarding and unsolicited input behind
the boot guard. `network-prepare` validates intent and emits a bounded plan.
`network-links --phase detach` releases members and removes only owned logical
links, including partial candidates no longer present in a rolled-back config.
Physical adapters then pass through temporary names, and `network-links --phase
apply` recreates logical links in dependency order. Enabled bridge members and
VLAN parents remain up even when their configured addressing mode is disabled.

Link creation uses fixed iproute2 argument vectors, cleared subprocess
environments, bounded output and timeouts. Each logical link is created down
with a reserved temporary name derived from its generated MAC and a numeric
kernel group marker. The core network manager retains a separate operation for
assigning the `aegis-managed:<id>` alias, including compatibility with earlier
kernels. The patched 0.6 kernel also supports creation-time alias assignment;
the retained two-step core ownership scheme does not imply that support is
absent. The complete temporary graph is read back and verified before any
rename; the complete final graph is verified again before attaching bridge
members or raising logical links. Parent, VLAN tag, MTU, ownership and absence
of an unexpected master are checked in both stages.

Cleanup accepts a full alias only when its logical ID, generated MAC and
kernel type agree. Before an alias has been assigned, it accepts only the exact
reserved temporary name, matching MAC, numeric group marker and supported
kernel type with an empty alias. User configurations cannot use the reserved
temporary name prefix. Cleanup refuses mismatched ownership and unmanaged
children rather than deleting by name alone. A failed partial creation attempts
owned-link cleanup before the existing configuration rollback.

Before DHCP acquisition, startup polls carrier-up bridge-port states until
they leave transitional STP states, with a 65-second monotonic bound. An external
root may advertise a longer delay than the local bridge's configured timers;
DHCP fallback must not be selected while a port is still learning. Failure to
converge aborts startup and requests pending rollback. Address acquisition then
feeds effective policy compilation, native service checks and controller
restart.

After address setup, each existing interface worker observes its actual global
IPv4 addresses and sends one bounded unsolicited ARP request per address, with
an explicit identical sender and target address. Only the layer 3 owner may
announce; enslaved ports are rejected. The existing eight-worker batches and
eight-address limit remain in force. The pinned BusyBox applet is required,
and the Buildroot configuration explicitly selects it.

Carrier-down deferrals create only empty, root-owned per-interface markers in
the mode0700 volatile `announcement-pending` directory. The independent monitor
checks the bounded configured-owner list for a connected pending interface,
even when the carrier change happened during startup and its refreshed
fingerprint already contains the new state. Disconnected markers do not cause
restart loops. Successful announcements remove their markers, and each guarded
restart clears obsolete topology names. Hard applet/send failures remain on
the normal guarded failure path; there is no persistent retry queue. The
per-address one-second deadline is a work bound, not a total startup-latency
guarantee.

Policy references follow renames. A precise same-zone transfer of static or
DHCP-fallback addressing from a member to its bridge, or back to a former
member, also transfers firewall, service and inspection selectors. Generated
route/NAT IDs are remapped so operator enable/log controls and relative rule
ordering survive the changed MAC identity. Ambiguous moves with remaining
references are rejected. Pure DHCP-only addressing does not provide an exact
configured address transfer to infer. Moving VLAN children to the new parent
is an explicit part of the candidate configuration; it is not silently inferred.
Effective topology changes withdraw temporary AI restrictions so fresh evidence
is required for reactivation.

The operator reconnects, signs in and confirms the transaction before its
120-second deadline. Expiry, a changed boot ID or an explicit rollback request
restores the prior configuration. Failed application also requests rollback.
The independent monitor survives ordinary controller restarts; the rollback
mechanism still depends on usable storage and a functioning appliance OS.
Pure DHCP clients stay alive and retry when no initial lease is available;
the effective firewall keeps the narrow DHCP client ingress rule. A lease
arriving later requests reconciliation without needing a link toggle. A
separate lease lock serializes address changes with policy capture through
forwarding activation. Exact unchanged renewals avoid address flushing and
service restarts; fallback LAN clients still stop before a local DHCP server
starts.

DHCP address/gateway changes and link changes also trigger controlled
reconciliation. These operations can interrupt traffic and management sessions;
they are not seamless interface hot reconfiguration.

Bridge forwarding between members is a separate layer 2 path. The current
`inet` firewall/NFQUEUE policy does not provide comprehensive filtering or
inspection of that transparent traffic. Managed access/trunk/hybrid VLAN
membership, PVID and router-port admission are implemented, with an owned
bridge-family table for the selected admission controls. They do not constitute
an arbitrary bridge-firewall editor or transparent bridge IPS. Bonding and
RSTP/MSTP remain absent. Managed VRRP and tunnel endpoints are separate Advanced
services, not consequences of bridge construction.

Lab mode uses synthetic stable inventory and previews static/fallback addressing
without changing host interfaces, routes, DHCP clients or services. Network
staging updates the effective lab policy, including logical interfaces and
references; confirmation and rollback use the same stored intent. A new lab
starts with the historical example policy at `192.168.50.1/24`, while unapplied
appliance network defaults use DHCP with fallback `192.168.0.1/24`. Stage and
confirm the desired network before using the lab to evaluate service persistence.
The console reports a detected mismatch and offers an explicit **Apply network
configuration** action; reading a status page does not silently change policy.
The first view is not a live lease observation, and a new DHCP lease is never
invented for a logical lab interface.

New VLAN/bridge configuration and non-default 0.4 policy/cache fields must not
be assumed readable by older controllers. Omitted defaults preserve unchanged
physical serialization where possible, while the installation compatibility
guard prevents cross-release optical boot from rewriting an older installed
controller's state.

The current updater confines A/B operation to its compatible state generation.
The historical 0.3 updater likewise rejected generation 2; that older boundary
does not provide a migration to generation 4. Moving from an older generation requires a fresh supported
installation and a validated configuration restore, with matching management
hardware identities. This keeps rollback within a compatible storage generation
instead of allowing an older slot to interpret newly written state.

## Services and operational console

The console organizes Network, Services, Firewall, Defense and System into
dedicated pages, with a dashboard for system and interface observations. Desktop
navigation has its own scroll region; the narrow layout uses a keyboard-accessible
drawer. This UI submits typed configuration and does not implement a separate
firewall rule language.

| Mutation | Revision and validation | Activation and recovery |
| --- | --- | --- |
| `PUT /api/policy` | Policy revision; typed firewall validation and native nftables checks | Existing 90-second firewall confirmation. Live edits cannot change topology, DNS/DHCP, management or inspection through this route. |
| `PUT /api/network` | Network revision; identity, topology, addressing, management and reference checks | 120-second network transaction, supervised stopped-service reconciliation, explicit connectivity confirmation or rollback. |
| `PUT /api/services` | Policy revision; DNS/DHCP/reservation validation, compiled firewall checks, installed `dnsmasq --test` for live candidates | Synchronizes explicit DHCP scope preferences, records retained pools, and uses the network transaction to restart services and restore previous policy/configuration/cache when needed. |
| `PUT /api/inspection` | Policy revision; queue/interface/fail-open bounds; enabling requires an intact activated managed rule set | Uses the same network transaction and supervised sensor restart. Configuration acceptance alone does not establish runtime sensor health. |

Only one conflicting configuration transaction may be outstanding. Service and
inspection changes use the network confirmation endpoints and retain the prior
policy for rollback. Audit errors block ordinary mutations while recovery can
still report a successful saved-state rollback with an explicit audit warning.

DNS settings include independent router-client and LAN-server switches,
automatic/manual listener selection, DHCP-learned/manual upstreams, cache and
TTL settings, A/AAAA/CNAME/PTR/SRV/TXT records and conditional forwarding.
The 0.6 engineering profile supplies a DNSSEC-capable engine and packaged trust
anchors; the switch remains explicitly opt-in and live preflight validates the
installed prerequisites. Older 0.4/0.5 profile limitations remain historical
facts. A lab configuration alone does not establish DNSSEC runtime behavior.

Manual selections survive reconciliation and exact interface transfers. DNS
listeners cannot be WAN interfaces. The default shared DNS/v4 engine preserves
IPv4 lease-derived names. A dedicated loopback resolver serves the appliance
when router-client DNS is enabled but LAN DNS serving is off; it does not share
dynamic lease names with the DHCP-only sibling. DHCPv4 provides one validated
scope per configured server interface, MAC/IP/hostname reservations and its own
master switch. Disabled or suppressed scopes retain compatible settings.
DHCPv6 uses a separate engine, PID, configuration and lease file, with independent
DHCPv6/RA masters and explicitly reported effective modes. A local server is not
reported running merely because a relay or sibling DNS socket exists.

The unified service view separates configured, eligible, enabled and observed
state. Exact owned process/socket observation is distinct from a successful
protocol exchange. Network confirmation, update/restore health and bounded
recovery use the same family-health predicate. Optional services start only
when their effective masters and eligible rows enable them; disabling retains
configuration. [Service controls in 0.6](SERVICE-CONTROLS-0.6.md) gives the full
family ownership, mode matrix, legacy-migration semantics and remaining
granularity limits.

Firewall pages expose ordered filter, NAT, raw, mangle, address-list and scoped
connection-helper configuration, plus connection tracking and packet inspection.
The compiler supports validated IP protocol selectors, connection-state matches,
TCP/UDP/SCTP port ranges and scoped IPv4 DNS/service redirect. Selecting GRE,
OSPF, VRRP or another IP protocol matches packets; it does not implement that
protocol's routing, redundancy or tunnel service. Application protocol detection
belongs to validated Suricata rules and the installed parser set.

`GET /api/dashboard`, `GET /api/services` and installation readback remain bounded,
authenticated operations in both the HTTP and privileged IPC layers. CPU and
interface rates require successive observations; missing or reset counters
remain unknown. Bridge and member counters are not summed. Browser traffic
history is bounded and local to its session. Lab system statistics describe the
controller host, and lab service/installation readback does not invent appliance
processes, DHCP leases or persistent disk state.

## Administrator authentication

The initial username and password are `admin` and `aegis` for both local console
and web access. The console `admin` account has UID 0 and full appliance
authority; direct `root` login remains locked. Setup is unattended, and the
default-password notice offers a voluntary change action instead of blocking
first use.

`POST /api/auth/login` verifies the shared private SHA512-crypt hash with a
fixed OpenSSL invocation. Passwords travel to that process on stdin, never in
command arguments. Password inputs, subprocess duration, parallel hashing,
per-address/global login attempts and session count are bounded. Browser
sessions use random bearer credentials held only in JavaScript memory, with a
one-hour absolute limit and a 15-minute idle limit. They are not written to
browser storage or cookies. Matching-origin checks protect API requests; live
management requires HTTPS.

Hashing uses a 15-second helper budget, and the console credential transaction
has a separate eight-second budget. The helper budget begins before spawning
the process and writing its input. Deadline, input and owned-child wait failures
terminate and reap the direct child; descendant-process cancellation is not
promised. Unavailable-authentication diagnostics contain only fixed allowlisted
stage and reason codes. They contain no dynamic error text, helper arguments,
input/output, passwords, salts, hashes or session credentials. No authentication
request is retried automatically. These bounds and diagnostics improve failure
handling; they do not establish the cause of every historical unavailable
response. See [the authentication evidence](VALIDATION-0.4.md#retained-unsuccessful-attempts).

The authenticated password endpoint requires the current password and a new
12–128-byte password without control characters. It synchronizes the private
hash and console shadow through a fixed credential helper and a shared lock.
Successful rotation invalidates web sessions. Console `passwd` updates the
same credential; web sessions also detect a changed credential hash. Logout and
controller restart invalidate sessions, so a network apply may require a new
login before connectivity confirmation.

Password-change intent and success are audited without submitted secrets. An
unavailable audit path blocks the change before mutation. If the password has
changed but the final audit append fails, the response reports that change
truthfully, requires sign-in with the new password and includes a recovery
warning. The existing private API token remains a separate compatibility
credential; changing the administrator password does not rotate that token.

Authentication provides a single full administrator account. RBAC, MFA,
per-user accountability and external identity remain future work. A compromised
frontend can still steal credentials that pass through it; valid administrator
authority remains broad. See [SECURITY.md](../SECURITY.md) and
[THREAT-MODEL.md](THREAT-MODEL.md) for operational limits.

## Response timing and retained context

Maintenance checks run on a one-second timer. EVE intake polls every two
seconds, bounded to 128 KiB and 64 selected events. Native antivirus findings
are consumed by a separate one-second loop. Fixed and adaptive local responses
run independently every second. Autonomous model scheduling considers
work every five seconds but enforces a 60-second reservation cadence, one
request at a time, changed fresh context and a shared 60-request/hour budget.

These are scheduling settings, not maximum latency guarantees. Disk stalls,
CPU saturation, evidence backlog and sensor behavior can affect response time.
The UI exposes intake backlog, dropped/limited records and source-event time.

The retained evidence cap is 512, including a reserved selection of up to 256
recent severe records. Device summaries, proposals and feedback are also
bounded. This is deliberately compact operational context; it is not a
long-term event store, packet recorder or trained behavioral model. Separate
bounded native-signature memory retains receipt-backed outcomes and supplies
verified context to local responses and configured providers. New actions
still require fresh qualifying evidence; restored transient evidence is cleared.

## Model authority

A worker receives the configured policy, selected evidence and bounded pattern
context, then returns
one proposal or abstains. It receives no management token or arbitrary tool
interface. The broker permits only exact-IP `block_host` and
`block_destination` restrictions within current authority. Provider removal or
configuration change invalidates an in-flight result; policy and evidence are
rechecked at action acceptance.

Live automatic selection and final activation independently enforce supported
native provenance. API evidence and offline imports remain operator records.
Host containment also covers the configured explicit proxy's client-side
input/output; destination restrictions preserve source-zone scope. The ICAP
broker checks current authenticated origin identity and containment before
releasing a held inspected response. These controls do not retroactively
withdraw released bytes or inspect a spliced tunnel.

## Integrated UTM and immutable appliance

[IMPLEMENTATION-0.6.md](IMPLEMENTATION-0.6.md) describes how geographic rules,
packet classification, routed Suricata, explicit TLS proxy inspection,
antivirus findings and adaptive responses share policy authority. Native
nftables, traffic control and process startup remain separate transaction
domains. Guarded restart, exact ownership, revision checks and rollback
coordinate them; the architecture does not claim a single kernel-atomic commit
across all services.

The OS now uses a read-only SquashFS root with a digest-pinned bootstrap and
explicit writable runtime/state mounts. Signed generation-4 bundles bind all
three image payloads and the bootstrap's root digest. Native birth/ownership
journals remain appliance-local and are never imported from configuration
backups. Encrypted restore has a bounded startup phase followed by an
independent health window. [IMMUTABLE-ROOT.md](IMMUTABLE-ROOT.md) and
[UPDATES.md](UPDATES.md) define these contracts and the separate platform-boot
and deployment qualifications.

Automatic code patching, signature generation, policy-authority expansion and
model retraining are absent. See [AI-OPERATIONS.md](AI-OPERATIONS.md) for provider
configuration and [THREAT-MODEL.md](THREAT-MODEL.md) for the security boundary.
