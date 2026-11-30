# Engineering qualification after the AEGIS 0.6 implementation

The 0.6 implementation adds uploaded country databases, granular firewall
controls, queues/tagging, Squid TLS inspection, complete-object antivirus,
adaptive native-signature memory, DHCP relay, IPv6 RA/DHCPv6/prefix delegation,
NTS, DNSSEC support, WireGuard/tunnels, FRR/VRFs, HA connection synchronization,
TLS audit forwarding and immutable SquashFS. The current source, component and
whole-image qualification record is [VALIDATION-0.6.md](VALIDATION-0.6.md).
The three originally outstanding frozen 0.5 gates are complete for their exact
inputs; [VALIDATION-0.5.md](VALIDATION-0.5.md) retains that evidence.

Implementation does not establish every deployment property. The retained
workstreams below describe broader security, scale and operational qualification.
Historical baseline sections remain labeled with their original versions;
0.6 implementation and evidence supersede old missing-feature statements.
These are engineering gates, not calendar commitments.

## Implemented baseline and historical qualification

The current source includes a shared unattended BIOS/UEFI GPT installer for the
appliance profiles, persistent controller state, an authenticated local
VGA/keyboard shell,
default `admin` / `aegis` console and web login, shared password rotation, and
bounded expiring web sessions. First boot does not require serial access,
interface enrollment or a password-change wizard.

Automatic networking assigns NIC0 to WAN and NIC1 to LAN, or a lone NIC to LAN.
LAN tries DHCP before using `192.168.0.1/24`. Web management starts on LAN over
HTTPS. The interface editor manages physical devices, VLANs and bridges, their
names, roles, addressing and management access through staged changes with
confirmation and automatic rollback. An independent monitor reconciles
lease/link changes and
checks network transaction deadlines. The packet path, bounded AI proposals,
manual firewall controls and supervised sensor integration are described in
[ARCHITECTURE.md](ARCHITECTURE.md).

Version 0.2 introduced separate live web/actuator processes, independent request
authentication, signed one-trial A/B updates, encrypted recoverable configuration
restore, managed detection rules and independent local health. Actual-server
model trials retain unsuccessful outputs as qualification evidence. The exact
completed source-build, firmware, model and fault gates are in the validation
record; implementation and qualification are distinct.

Version 0.3 introduced labeled replay, actual-provider qualification jobs,
cancellation and explicit miss/error accounting, sensor statistics
freshness/loss observation, independently verified sensor restrictions, a
fourteen-case packet corpus, and controlled appliance fault campaigns. Those
results remain tied to their recorded artifacts. The source-base image strategy
uses an enumerated controller/overlay update on the verified Buildroot 0.2
kernel/userland, followed by exact artifact requalification; it is not a fresh
full Buildroot rebuild.

Version 0.4 implements a dashboard with bounded system/interface observations,
scrollable hierarchical navigation, and a mobile drawer. DNS, DHCP pools and
reservations, packet-inspection settings and detailed firewall sections have
typed editors. DNS/DHCP and inspection changes use the supervised network
transaction rather than an arbitrary service-command interface. Protocol
selectors, connection states, port ranges and scoped IPv4 redirect extend the
firewall compiler.

The 0.4 topology path creates and removes owned 802.1Q VLANs and same-zone
bridges, retains stable identity across renames, validates dependencies, and
supports precise address/service transfers between a bridge and its members.
Partial-candidate cleanup, generated-rule control/order preservation, retained
custom DHCP scopes during upstream leases, and cache rollback are implemented.
Layer 2 traffic switched between bridge members is not comprehensively filtered
or inspected by the routed firewall profile.

Installation readback now requires actual writable persistent state instead of
inferring durability from an installer message. A pre-controller optical-media
guard compares the running release with the installed last-good slot before
loading state. A mismatch preserves the old installation and uses a clearly
identified fresh RAM session; corrupt or ambiguous existing storage remains a
separate closed-management recovery condition. The guard is not a signed
upgrade mechanism.

Release 0.5 declares state compatibility generation 3. Generation-1/2 backups
remain eligible for fully typed import into a fresh 0.5 installation; older
updaters cannot install a generation-3 candidate in place. New exports and
update candidates carry the generation-3 boundary explicitly. A trusted
cross-generation update/migration mechanism remains future work.

This baseline does not establish production certification, hardware coverage,
power-loss safety, seamless failover or a finished model-training pipeline.

## Retained historical 0.4 release qualification status

The final controller passed 348 Rust tests, 159 console DOM checks and 57
verified-TLS HTTP/1.1 and HTTP/2 checks. Four AF_UNIX tests remain explicitly
ignored because this executor cannot run them. The host record binds the tested
binary and source hashes; console transactions run against a real controller in
lab mode and do not configure the host network.

The final candidate5 images have passed their construction audits and repeated
builds produced byte-identical artifacts. The engineering BIOS installation and
old-media preservation gate passed all 88 checks, including disk-only credential
and topology persistence; the source-base BIOS and UEFI gates each passed all
74 checks. The three planned firmware gates are complete. The final source
native-service gate passed 36 workflow checks and all 70 native assertions; the
engineering gate passed 35 workflow checks and all 70 native assertions. Both
final native runs exited successfully after cleanup with unchanged inputs.
Their exact reports and execution receipts are linked in the validation record.
Unsuccessful source fixture attempts are retained separately. Successful candidate4 runs remain historical after the
controller's authentication hardening; an earlier artifact's result does not
qualify changed bytes. Each final report identifies the exact ISO, controller,
harness, firmware and diagnostic fixtures.

Rendered desktop and narrow-window browser testing remains unavailable. Chromium
failed before opening a page, automatic approval review rejected escalation, and
the provided browser rejected the local preview URL. DOM and source-level layout
checks do not establish pixel geometry, native-dialog behavior or browser-CSP
execution. The rendered harness remains available for an environment that permits
it. Do not relabel this missing gate as passed when other release checks finish.

The current release report records completed checks, retained failures, exact
artifact hashes and limits. Physical hardware, SMP, external STP-root changes,
late-carrier behavior, interrupted installation and sustained packet load remain
separate qualification work in the milestones below. Native DNS/DHCP/firewall
packet checks do not establish Suricata detection quality or model fitness.

## 1. Installed appliance and recovery

Beyond the release-specific virtual-machine checks, qualify the pinned source
image on the intended hypervisors and hardware.
Broaden the exercised BIOS/UEFI GPT deployment path. Retain the installer's
nonblank-disk preservation and ambiguous-target behavior across every supported
storage controller, disk format and interrupted-install state.

Extend the optical-media compatibility guard's fault matrix to missing or
duplicated selectors, mismatched boot/state parents, truncated manifests,
read-only filesystems and interrupted mount/unmount operations. Keep the
distinction between a deliberate fresh live session and an unreadable existing
installation visible through console and web status.

Before adding an in-place cross-generation update, design and qualify an atomic
state migration with a compatible rollback copy. Do not relax generation checks
merely to make an older updater accept a new image. Continue to validate complete
legacy backup contents and management hardware dependencies during the supported
fresh-install restore path.

Qualify disk-only boot, persistent credentials/configuration, certificate
replacement and recovery after service, storage and upgrade failures. Add
operational update-key custody/revocation and verified boot around the implemented
signed A/B update path. Acceptance requires repeated upgrade/rollback, reboot,
disk-full and power-loss exercises with preserved management access and known
firewall state. Passing a boot or password-persistence test is evidence for that
scenario, not a substitute for the full fault matrix.

## 2. Network transaction qualification

Broaden real-appliance tests across additional NIC counts and drivers,
renaming/role swaps, hot removal/replacement, delayed or conflicting DHCP,
lease expiry/renewal, source restrictions, HTTPS port changes and explicit WAN
management opt-in. Exercise confirmation timeout, reboot during each apply
phase, failed service restart, full/read-only state storage and interrupted
rollback. Measure traffic disruption and management recovery time.

Acceptance requires the intended interface identity and policy after every
confirmed change, recovery to the prior configuration after unconfirmed
changes, and truthful status when storage or hardware prevents recovery.
Network transactions must preserve manual rule ordering, service configuration
and stable identity as coverage grows. Extend the implemented VLAN/bridge and
service transaction tests to multiple bridges, tagged members, parent/child
renames, missing members, partial link creation and ownership conflicts.
Exercise upstream-DHCP suppression followed by fallback without losing custom
pools/reservations, and prove explicit server disable remains disabled through
reboot and rollback. Qualify manual DNS selections and inspection bindings
alongside interface transfers. Measure external STP-root changes and late
carrier before permitting a local fallback DHCP server.

Make lab initialization coherent with an existing example policy before its
first service edit, without introducing mutation on read-only API routes or
inventing DHCP observations. At present the historical lab policy starts at
`192.168.50.1/24` while unapplied appliance network defaults use fallback
`192.168.0.1/24`. The console now shows a mismatch notice and an explicit **Apply
network configuration** action. Use it to stage and confirm the desired network
before lab service persistence qualification. Live startup performs effective
reconciliation before exposing management.

## 3. Production security boundary

Externally review and fuzz the implemented web/actuator IPC and closed command
surface. Add syscall/filesystem/network confinement for inference, isolate the
sensor's retained NFQUEUE capabilities, and add RBAC, MFA, managed secrets and
independent audit collection.
Extend the single shared administrator credential to individually accountable
accounts and deliberate API-token lifecycle controls. Qualify browser security,
session-expiry/concurrency behavior and credential recovery under storage faults.
Acceptance requires an external review, parser/protocol fuzzing and tests showing
that the unprivileged services cannot directly acquire root capabilities or
arbitrary root execution. Account for the frontend's unavoidable exposure to
submitted passwords and valid sessions, rather than claiming web compromise
cannot affect the administrator's permitted operations.

## 4. Qualified detection and response

Qualify the implemented reviewed signature lifecycle and add evidence provenance,
representative attack-replay corpora and deployment-specific false-positive
and false-negative measurements beyond the new synthetic qualification corpus. Qualify actual Ollama/llama.cpp and hosted model
versions using supported accounts, representative environments and explicit
privacy/budget policy. Add provider fallback only with known semantics for
timeouts, abstention, context and stale results.

The first additional autonomous actions should be bounded and reversible:
per-host rate limits, approved quarantine destinations and service-specific
temporary restrictions. Each needs a precise authority model, replay tests,
rollback and connectivity checks before automatic activation.

## 5. Router capability and scale

Version 0.5 implements explicit static routes and bridge VLAN/PVID admission.
Version 0.6 implements typed daemon/lifecycle paths for DHCP relay,
DHCPv6/RA/prefix delegation, WireGuard/tunnels, QoS, FRR dynamic routing,
VRFs and VRRP/connection-state synchronization. Their exact native and
whole-appliance evidence remains in the 0.6 validation record; configuration
support alone is not peer, failover or persistence qualification. Extend the
qualified protocol scope as deployment needs justify it. A general bridge
firewall/inspection design, additional VPN protocols, HA fencing and complete
application-state replication remain distinct engineering work.

The current topology profile caps the combined physical/logical interface list
at 32 and uses restart-based reconciliation. Expand those bounds only with
measured state/IPC size, startup and confirmation-time budgets, dependency
validation, rollback and packet-path tests. Transparent bridge traffic needs
its own enforcement qualification; do not infer it from routed NFQUEUE results.
Measure forwarding throughput, packet loss, latency, conntrack pressure, IPS
load and controller responsiveness at the intended packet sizes and rulesets.
Image size and idle memory are only two inputs to capacity planning.

## 6. Controlled improvement

Extend verified outcome memory into a separately evaluated learning pipeline.
Keep training data provenance, test/holdout separation, drift checks, signed
model/rule versions and rollback. Candidate software patches or new detection
rules should be developed in an isolated build/replay environment and pass
the same release gates as human changes. The running router must never grant
a generated patch authority solely because a model proposed it.

The desired end state is greater proven autonomy. There is no defensible
engineering acceptance criterion of "flawless forever"; measurable reliability,
detectable failure and reversible decisions are the release criteria.
