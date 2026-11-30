# AEGIS 0.6 threat model

AEGIS protects routed traffic through a deterministic Linux firewall policy and bounded temporary defensive actions. Its model integration is treated as an untrusted proposal source. This document describes the implementation's trust assumptions and residual risks; it is not a certification or a claim that the system is flawless.

## Scope and assets

The assets are packet-filtering policy, router availability, management access, provider credentials, inspection signing keys, VPN secrets, network/content telemetry, persistent configuration, and operational audit history. The current security model trusts the Linux kernel, the installed AEGIS binary and dependencies, the privileged controller process, the local appliance administrator, and the integrity of the boot environment. An attacker with root, physical console control, or control of the hypervisor can alter those assumptions.

The main adversaries considered are an unauthenticated network client, a hostile host generating misleading traffic, malicious instructions embedded in telemetry, an unreliable or compromised model endpoint, a network observer between the controller and that endpoint, and concurrency or crash failures that could otherwise apply a stale decision. A stolen administrator token or exploited privileged controller is a compromise of the trusted management boundary.

Implementation references: [policy validation and compilation](../src/policy.rs), [runtime authorization and commits](../src/runtime.rs), [HTTP management](../src/server.rs), [inference transport](../src/ai.rs), [worker isolation](../src/worker.rs), [state/audit storage](../src/storage.rs), and [EVE ingestion](../src/telemetry.rs).

## Process and authority boundaries

| Component | Current authority | Boundary and limitation |
| --- | --- | --- |
| Linux nftables | Enforces manually configured policy and timed containment sets. | Packet enforcement continues independently of model latency. Kernel and rule correctness remain trusted. |
| Web frontend | Terminates management HTTPS and forwards typed requests with the supplied administrator credential. | UID/GID 65531, cleared groups, zero effective/permitted/ambient capabilities, no-new-privileges inherited by all threads, no private controller-state access. It holds the TLS key and sees credentials/session tokens in transit. |
| Local actuator | Independently authenticates requests; owns policy/state, credentials, provider scheduling and kernel actuation. | Root-owned Unix socket with filesystem permissions and peer credentials; closed operation enum and bounded frames. The actuator remains a privileged trusted component and reuses the common typed API handlers. It has no network listener. |
| Inference child | Receives one policy/evidence snapshot, selected provider configuration and credential; performs outbound inference; returns a typed proposal. | Separate process. A privileged parent drops it to dedicated UID/GID 65532 before execution. It has no authorized actuator interface or administrator token. |
| Model endpoint | Receives the complete policy and selected evidence and returns text. | Its output has no direct execution authority. It is entrusted with the submitted data and any credential used for that connection. |
| Rule validator | Tests a bounded candidate with the fixed Suricata configuration. | UID/GID 65533, no-new-privileges, cleared environment and CPU/memory/file/wall-time bounds. Candidate and captured output directory entries remain root-owned. |
| Live sensor/EVE input | Inspects NFQUEUE traffic and supplies normalized observations. | UID/GID 65530; the Debian engineering image's Suricata 7.0.10 retains CAP_NET_ADMIN and CAP_SYS_NICE in NFQUEUE mode. The source image uses 8.0.7 and has separately identified runtime evidence. This is not isolation from network authority. Logs are untrusted and provenance is not cryptographically authenticated. |
| Explicit proxy and content inspection | Squid terminates configured client TLS and verifies origin TLS; the Aegis ICAP broker withholds complete objects for native antivirus inspection. | Separate native service identities, bounded private spools, authenticated loopback adaptation and strict representation/archive limits. The inspection authority is sensitive signing material. This does not expose decrypted HTTP to the routed Suricata sensor or prevent every unknown malware family. |
| Operational services | Fixed compilers configure routing, time, VPN/tunnels, address services, HA and audit forwarding. | Separate service identities where supported; exact process/link ownership and bounded restart/rollback. Native daemons and the privileged lifecycle controller remain trusted. HA does not replicate all application state or establish fencing. |
| Administrator | Configures providers, policies, evidence, feedback and activation through one bearer-token role. | The administrator can intentionally weaken policy or send sensitive data to an endpoint. Full RBAC and separate approval roles are pending. |

### Inference isolation

The parent starts the same installed executable through a hidden worker entry point, with a cleared environment, a minimal `PATH`, and only the selected provider credential. IPC has a 1 MiB input limit and a 64 KiB output limit. It does not pass a state-directory handle, management token, shell command, tool interface, or privileged API connection.

On Linux, the child setup applies `no_new_privs`, disables core dumps, limits open descriptors to 64, limits virtual address space to 512 MiB, and applies a CPU-time limit related to the configured request timeout. If the parent is root, supplementary groups are cleared and real/effective/saved UID and GID become 65532. The worker itself refuses root or nonzero effective, permitted, or ambient capabilities, and disables dumpability. Its parent enforces the provider timeout plus a short process/IPC allowance and kills an overrun worker. Non-Linux isolated inference is currently refused.

UID 65532 is dedicated to inference rather than shared with dnsmasq. The executable must remain readable after the privilege drop. The root controller reads bounded public CA certificate blocks and supplies them through the selected worker's private input; the worker does not need access to the original CA path or private controller directory. The private controller state is protected by directory/file permissions. In a development session launched as a normal user, the worker keeps that normal identity, so it is **not** isolated from other files readable by that same user.

This is a process and privilege boundary, not a complete application sandbox. There is no seccomp syscall allowlist, per-worker mount namespace, network namespace, chroot, or provider-only egress firewall. A compromised worker could use the network and access files its UID can read; it could disclose its selected provider key and request context. Kernel exploitation remains outside this boundary. The worker cannot connect to the web account's privileged Unix control socket.

### Web and actuator separation

The live CLI drops the web identity before creating runtime threads. The frontend cannot read the stored administrator hash, automation token, policy state or root TLS source directory, and cannot invoke nftables successfully. It receives a read-only copy of the management TLS key. Root validates peer UID and repeats authentication and typed policy checks for each local operation; it does not accept a frontend assertion that a request was authorized. Model workers and rule validators are different users from the web service.

This prevents unauthenticated frontend requests from turning into arbitrary root commands or file operations. A compromised frontend can still capture submitted passwords, bearer sessions and the management TLS key. With a stolen valid administrator credential it can request the operations that credential permits, including changes that weaken firewall policy. The single administrator role remains powerful. The boundary reduces direct root process exposure; it is not a guarantee that a web compromise is harmless.

## Threats and implemented controls

### Prompt injection and malicious model output

Evidence strings are explicitly presented as untrusted data. The model receives a fixed defensive instruction and an exact JSON schema, with no callable tools. Every adapter rejects incomplete/truncated responses, unexpected tool output, ambiguous multiple results, invalid envelopes, and unsupported content. Proposal parsing rejects unknown or duplicate fields and does not extract executable commands from prose. No model text is interpolated into shell commands or nftables syntax.

The permitted action set is `block_host` and `block_destination`, with `abstain` as a no-action response. Actions have one exact IP target, an allowed zone, a bounded lifetime, and references to supplied evidence. They cannot patch software, write signatures, change management access, alter provider settings, install packages, modify the system prompt, or expand their own permissions.

Schema validity does not establish that an action is correct. A malicious or mistaken model can still propose a harmful block within its authorized scope. Severity thresholds, distinct matching observations, protected networks, action budgets, short lifetimes, operator review, and correction narrow the impact; they do not eliminate false positives. Hosted-model moderation or reasoning quality is not a security boundary on which the broker relies.

### Stale decisions and concurrent administration

State mutations pass through one serialized broker. A cooperating process also holds an OS writer lock for the state directory. Policy edits use expected revision numbers; provider edits use expected state generations. Model requests run outside the broker lock so management remains available while inference waits.

When an in-flight model result returns, the broker rechecks that its provider still exists and has the same configuration hash. It mints the final action ID, then validates the current policy revision, mode, freeze flag, absence of a pending manual policy, matching fresh evidence, severity, protected targets, allowed zone, duration, active-action capacity, duplicate action prevention, and retained false-positive suppression. Changing a provider or freezing during inference cannot authorize a stale returning action. Tests cover those races against the actual HTTP service and child worker.

Explicit activation of a queued proposal repeats current policy/evidence checks. Provider removal does not erase an already queued proposal or automatically withdraw an action; explicit activation is a new administrator decision. Operators should withdraw affected active actions and review queued proposals when revoking a provider after suspected compromise.

### Telemetry poisoning and mistaken attribution

EVE parsing bounds line length and input volume, validates IP fields, preserves original timestamps, and rejects malformed events. Its two-second poll reads at most 128 KiB and retains at most 64 events, preferring higher-severity/recent observations when a batch fills. The API also bounds evidence batches. Action validation rejects missing, stale, future, insufficiently severe, mismatched, or duplicate qualifying observations. The fixed local playbook requires at least two distinct observations even if the general policy's required count is lower. An observed source must belong to a configured subnet in the authorized source zone. Router addresses, configured protected networks, and unsuitable target addresses are rejected.

Live activation accepts only the supported native Suricata event kinds and native ClamAV malware findings. API submissions and offline imports receive operator provenance and cannot authorize a live action. Automatic live inference filters those records before selecting evidence, and final activation checks provenance again. Restore clears transient evidence and expires historical active/pending proposals. These guards prevent ordinary import and restore paths from manufacturing live authority.

These checks do not prove sensor truth. A compromised sensor, spoofed attribution, or an attacker deliberately triggering signatures can still provide several distinct-looking events. A privileged administrator can replace sensor inputs outside the supported import APIs. The `source: "suricata"` label is not a cryptographic attestation. Distinct observations are not necessarily independent sources. Sensor hardening, trustworthy network attribution, rule quality, and the scope of the authorized zone remain operator responsibilities.

Containment affects forwarded traffic and the configured explicit-proxy paths. Host blocks precede established proxy input/output acceptance and can interrupt an existing client connection, including one carrying a spliced tunnel. Destination proxy restrictions preserve the requesting source zone, and the authenticated ICAP path rereads current containment before releasing a held object. A destination ACL alone does not guarantee teardown of an already-open spliced CONNECT tunnel, which bypasses that object-release check. None of these paths can retract bytes already released or stop endpoint-local activity, direct same-LAN switching, or traffic that bypasses the router. A `block_destination` affects forwarded traffic between that destination and the selected source zone and the corresponding proxy paths, so the blast radius can include legitimate peers using a shared service. TLS decryption requires explicitly configured inspection trust; downloaded plaintext is inspected by the content engines rather than automatically sent to the model.

### Provider transport and confidentiality

HTTPS validates certificates and hostnames, with optional operator-supplied private CA certificates. Redirects and ambient proxies are disabled. URL credentials, fragments, and query strings are rejected. API keys use headers and environment-variable references; provider response bodies and transport details are not returned through errors.

Explicitly enabled HTTP is limited to private/loopback addresses. For HTTP hostnames, all resolved addresses must satisfy the restriction and the checked addresses are pinned for that request. This reduces accidental public cleartext submission and DNS rebinding in that path; it does not encrypt a private connection or authenticate an HTTP endpoint. Cleartext model keys and telemetry remain exposed to an on-path party.

The entire serialized policy and selected normalized evidence are sent to the chosen endpoint. They can contain internal addresses, topology, manual rules, DNS names, TLS server names, and alert summaries. There is no anonymization, privacy-preserving inference, provider-retention control, or data-loss-prevention engine. Choosing a cloud endpoint authorizes that data transfer from the application's perspective. A local model endpoint keeps inference local only if that endpoint and its own configuration do so.

HTTPS endpoints are chosen by an authenticated administrator and are not confined to an egress allowlist. The inference worker also lacks OS-level destination confinement. Configuration must therefore be treated as a privileged data-routing decision, not as an untrusted arbitrary URL input.

### Management access and credential exposure

Management API routes require a valid administrator session or the separately provisioned private automation token, apart from the bounded login entry point. Fresh console and web credentials are the explicitly requested `admin` / `aegis`. The password is stored as SHA512-crypt with 100,000 rounds; hashing uses fixed OpenSSL arguments and private stdin. A password change is optional and persists on the installed state volume. There is no forced first-use wizard.

Interactive sessions are random, memory-only bearer credentials with a one-hour absolute and 15-minute idle expiry. Logout, password rotation, a changed credential hash, and controller restart invalidate them. Login attempts, hashing concurrency, request sizes and session count are bounded. The browser clears protected content on logout and ignores late responses from an old session. The legacy 32-byte random API token remains available for automation; changing the interactive password does not automatically rotate that independent credential.

Same-origin checks reject mismatched Origin/Host combinations. A restrictive content security policy, anti-framing headers and cache controls are supplied. Static UI assets and the minimal health/version response remain public. Management TLS is mandatory for non-loopback listeners; a loopback HTTP lab listener relies on the local machine. Bootstrap certificates are self-signed and require a trusted-console fingerprint check. Generated certificates follow an observed management IP change; custom certificates are not replaced. TLS does not make a publicly known default password secret.

The appliance automatically assigns NIC0 to WAN and NIC1 to LAN, or the sole NIC to LAN. It identifies saved ports by MAC address and orders new ports by hardware path. Its web listener starts automatically; independent kernel ingress rules plus the policy compiler's early guard restrict it to selected LAN ports unless an administrator explicitly permits and selects WAN management. Ordinary manual INPUT allows cannot bypass that ingress choice. Source CIDRs add restrictions within the selected ports.

LAN requests DHCP before using 192.168.0.1/24. Lease inputs are validated and effective addresses are checked against kernel inventory, but this does not authenticate the DHCP server. A hostile attached network can offer a valid but undesirable lease, DNS server or gateway. DHCP snooping, authenticated address provisioning and hardware-port attestation are not provided. An overlapping learned WAN/LAN subnet preserves the management LAN and disables the conflicting routed port. Factory interface order still needs verification when placing a VM or appliance into a real topology.

The local VGA login opens an administrative shell for `admin`; root login is locked. The administrator has UID0 authority inside the appliance. This is one administrative role, not a least-privilege console boundary. There is no serial autologin. Physical access, the hypervisor and boot media remain trusted, and the published default password must be changed when required by the deployment's trust model. Console and interactive web login use the same stored password.

Managed SSH is initially disabled and shares that administrator authority. It
requires explicit public keys or the rotated, synchronized administrator
password, binds concrete management addresses and preserves management source
restrictions. The root username, forwarding, tunnels, agent forwarding and user
startup directives are denied. A persistent Ed25519 host identity is kept
privately and included in encrypted backups. Startup and recovery bind the SSH
listener and descendants to a recorded private cgroup inode; this includes
shells that create a different POSIX session. This lifecycle mechanism is not a
sandbox against a malicious UID 0 administrator who already controls the
appliance. [The SSH guide](UTM-SSH.md) specifies authentication, custody, migration
and ownership boundaries, and the qualification record distinguishes source
checks from actual login and persistence tests.

MFA, OIDC, certificate-based administrator authentication, delegated sensor credentials and separate approval principals remain absent. Login protections do not constitute comprehensive API flood protection. A valid administrator credential grants broad configuration power.

Model secrets resolve from the private persistent credential store first. A removal marker suppresses the trusted startup-environment fallback; only an absent reference can use that fallback. Authenticated write-only API, console and stdin-only CLI operations support manual storage, rotation and removal, with configuration and credential revision guards. In-flight inference and qualification responses are rejected when their credential revision changes. Only the selected provider credential is passed to its worker; restoration does not mutate the multithreaded daemon environment. The controller's admin token and live state are protected by filesystem permissions, not an encrypted vault. Exported backups are passphrase encrypted. Root can inspect or replace the live secrets. There is no automatic secret rotation, hardware-backed key storage, or enclave boundary.

### Availability and resource exhaustion

Inference is off the packet path. The controller permits one model analysis at a time and persists a shared budget of 60 reserved requests in a rolling hour, including failed attempts. Evidence selection, request bytes, response bytes, token requests, worker memory, descriptors, CPU time, and wall-clock time are bounded. Automatic scheduling requires a changed evidence selection and at least 60 seconds since the last reserved analysis. There is no automatic provider failover or response merging.

A model outage causes no accepted model action. Existing manual firewall policy remains installed, and the local Suricata/adaptive playbooks can continue in Defend or Autonomous mode. Kernel timeout sets bound nftables containment even if the controller dies, and ICAP checks constraint expiry before object release. Squid HTTP ACLs have no native TTL: an unavailable actuator can leave a stale restrictive ACL until reconciliation resumes. This conservative proxy behavior must not be described as independent kernel expiry for every containment path. Freeze pauses new actions and scheduled inference; existing actions remain subject to these expiry mechanisms or explicit withdrawal.

Local response has its own one-second timer and does not await completion of model inference. Native antivirus findings have a separate one-second intake; EVE retains its two-second intake. EVE status reports configuration/presence, latest poll and source-event times, unread byte backlog, rejected/limited records, and the last error. These health values are transient, reset on process restart, and do not authenticate the sensor. Bounded ingestion can fall behind or discard lower-priority records under load; backlog and evidence age need operational monitoring.

These controls do not prove line-rate performance or immunity to a flood. Packet processing, conntrack, TLS handshakes, the management server, log ingestion, disk writes, and IDS/IPS consume separate resources. No traffic shaping or CPU reservation guarantees that management remains responsive under all load. Inline IPS availability also depends on the configured NFQUEUE fail-open/fail-closed policy and a working, qualified Suricata process.

### Persistence, rollback, and audit

The controller bounds state size and uses temporary files, file synchronization, rename, and directory synchronization for atomic state writes. Its live path compiles only AEGIS-owned tables, syntax-checks the nftables batch, and applies a table replacement. It does not issue a global `flush ruleset`. New containment appears before broad established-flow accepts so an existing connection does not bypass the temporary block.

Policy changes require confirmation within 90 seconds; timeout or restart restores the prior policy with a new revision. Interface/management changes have a separate 120-second confirmation and an independent network monitor, because service restart can close the management connection. A reboot while a network candidate is pending restores the prior settings. Renames preserve MAC identity and policy evaluation order; large prior policies remain within the same bounded state-file contract.

Stage/confirmation operations audit before changing state. If a trailing audit write fails after a durable network or password change, the API reports the actual committed result with a recovery warning and pauses further policy mutations. Recovery operations remain available when their audit append fails. If live policy persistence fails after kernel enforcement, the broker attempts to restore the prior rules. These are bounded recovery mechanisms, not proof against every power-loss, disk-full or filesystem failure.

The unattended installer selects only one fully zero-filled eligible whole disk, checks target identity and mount ownership around writes, preserves data-bearing disks and leaves ambiguous targets untouched. It creates GPT EFI/BIOS boot support, two GRUB image slots and persistent ext4 state. Whole-disk zero scanning can take substantial time on large storage. In the 0.6 immutable profile, an initramfs bootstrap verifies the selected SquashFS digest and mounts that OS payload read-only before switching root. This does not establish platform Secure Boot or a hardware-anchored verified-boot chain.

Signed updates accept only trusted Ed25519 publishers and fixed payload names, strict sizes/hashes, compatible state schemas and increasing sequences. The inactive slot is prepared before its single trial boot. Root-owned health checks inspect process identities, the exact management TLS certificate and handshake, independently authenticated actuator state, kernel tables, actual interface addresses/forwarding, configured services and durable state. These local checks do not prove remote client reachability, application correctness under load or detection quality. A hung kernel requires a reset/watchdog; a later boot falls back because GRUB already consumed the attempt. Trust-key compromise authorizes malicious image code and remains outside the signature verifier's protection.

Encrypted backup restoration uses AES-256-GCM with a passphrase-derived key, strict file/content validation and a stopped-writer atomic directory exchange. It retains the old directory and reconciles interrupted forward/reverse exchanges by inode identity. Temporary actions are cleared, and an unconfirmed reboot or health deadline reverts the configuration. Update trust is outside the restored directory. See [UPDATES.md](UPDATES.md) for formats, bounds and key ownership. Live state is not encrypted; the backup passphrase is required for recovery.

Audit records contain a sequence, prior-record hash, and record hash. Opening the current log verifies that chain. Rotation occurs after the current file exceeds approximately 8 MiB, keeps one previous file, and starts a new chain. This is a bounded operational log; it is **not independently tamper-proof**. An attacker controlling the state directory can rewrite an entire chain, replace both files, alter state, or remove old history. Rotation provides no external continuity anchor, and only the current log is checked on open. Optional TLS remote audit forwarding supports an independently operated receiver. Long-term immutable retention, signed checkpoints, receiver availability and independent monitoring still require deployment controls.

Absolute timestamps, evidence ages, rolling budgets, and persisted expiry values depend on a trustworthy system clock. A substantial clock error can reject evidence, change apparent freshness, affect budget replenishment, or affect restored action lifetime. Kernel element timeouts provide their own runtime expiration once installed, but do not replace trusted time for persisted decisions. Time configuration and clock-change recovery need deployment qualification.

## What adaptation means in this version

The system maintains bounded device observations, action feedback and persistent native-signature memory. A retained false-positive record suppresses the same action/target/zone tuple for 24 hours and withdraws the marked action. Only the latest 128 action feedback records are retained; suppression is not an indefinite denylist or a learned proof of safety. Pattern feedback also removes a preferred response and temporarily suppresses the pattern. Two disjoint confirmed incidents and no retained rejected incident are required for a verified preferred response. Each retained pattern stores at most 64 incident receipts and 128 unique observation hashes, rejects overlapping credit, and refuses new credit at capacity without rotating its consumed observations. Whole patterns can still expire or be evicted under the separate retention/capacity limits; the ledger is not an unbounded permanent history. Positive feedback on a rejected proposal cannot promote a response; legacy unreceipted labels cannot supply verified authority.

Bounded pattern metadata is available to model requests; its preferred action is exposed only after receipt verification. Local verified-pattern responses use that same verification. Every new live action still needs fresh matching native observations and passes current policy checks. Feedback proves an operator's recorded assessment, not independent ground truth. These records are not used to train model weights or recursively rewrite code.

There is no self-modifying agent, automatic software patch deployment, automatic rule-signature generation, or guarantee that an error will never recur. Human feedback can itself be mistaken or malicious when submitted with a valid administrator token. The model's confidence is never a substitute for broker authorization.

## Core networking and service boundaries

Static routes, bridge VLAN policies, and DNS/DHCP settings remain administrator configuration. They pass typed validation, revision checks, and the network/service confirmation transaction. These controls do not expand the model action set or give a model shell, route, DNS, package, or patch authority. Browser revision checks improve feedback; the serialized controller's expected-revision checks are the authority against stale edits. Privileged maintenance and network entry points require root plus the exact dedicated-appliance marker contents; an empty marker file is insufficient.

Static route ownership uses main-table protocol 242 together with exact recorded selectors. The private journal under `/run/aegis/routing/net-<namespace-inode>/` is bound to the current boot and stays outside exchanged controller-state banks. Restore does not import route ownership. This allows rollback to reconcile routes created during a failed trial while unknown routes and same-protocol collisions remain protected. The implementation does not flush routing tables or infer ownership from protocol alone. Concurrent privileged networking tools remain trusted: the journal is recovery bookkeeping, not cryptographic proof against root or CAP_NET_ADMIN. An installed-route observation proves matching kernel state, not gateway health, preferred-path selection, or end-to-end forwarding. Known subnet-broadcast next hops are rejected or deferred even with explicit `onlink`; `/31` and `/32` prefixes retain their host-address semantics.

Filtered bridges start with default PVID 0 and explicit external-port and router/CPU membership. Affected links stay down until membership and the owned bridge-family admission guard pass kernel readback. Access ports additionally reject tagged 802.1Q and 802.1ad frames; membership alone would permit a tagged frame carrying the native VID. Missing native support or conflicting unowned objects stops guarded application. This is software VLAN isolation, not a claim of ASIC offload or transparent layer 2 IDS/IPS. Traffic switched within one VLAN remains distinct from the routed firewall and Suricata path.

The router DNS client and LAN DNS service are independent configuration switches. LAN-only mode excludes loopback; client-only mode uses a dedicated loopback resolver. Disabling the router's default resolver is not a per-process ban on sending DNS traffic to another reachable endpoint. Conditional forwarding and private-answer exceptions are administrator trust decisions; exceptions include descendant domains, so conflicting child protection is rejected. DNSSEC capability and anchor-file observations do not prove authenticated answers or correct system time. DHCP options advertise settings to clients and do not authenticate client compliance or install the advertised routes on AEGIS.

Persistence generation 4 requires compatible installation or update tooling. Typed legacy-backup validation does not make an old image's updater compatible with a new state generation. Native process, interface, queue and route journals are appliance-local operational state; configured policy, databases, secrets and service settings belong to persistent controller configuration. Packet, restore, and cold-boot claims must identify the actual image and test artifacts in the release validation record. None of these controls establish flawless defense, hardware coverage, line-rate performance, or protection after compromise of the trusted kernel, controller, or sensor authority. See [IMPLEMENTATION-0.6.md](IMPLEMENTATION-0.6.md), the retained [CORE-NETWORK-0.5.md](CORE-NETWORK-0.5.md) contracts and [UPDATES.md](UPDATES.md).

The immutable profile checks the selected SquashFS digest before switching into a read-only OS root. Runtime/state mounts are explicit, and native executable files are not hidden under a writable overlay. Signed update validation binds the kernel, bootstrap, root payload and bootstrap's embedded root digest. This is boot-time integrity within the trusted boot chain; platform Secure Boot, hardware key custody and continuous dm-verity block verification are separate controls. Exact-owned service birth journals close interrupted-launch recovery windows, but cannot defend against a hostile root process modifying the kernel or journal storage.

## Validation evidence and remaining release gates

The provider regression suite uses synthetic local protocol fixtures for all four adapters and real TLS connections to a localhost server with a test certificate authority. It exercises wrong trust, wrong hostname, malformed output, truncation, redirects, oversize bodies, deadlines, sanitized errors, and current-policy/provider races. A delayed-model regression requires the local playbook to act while inference remains pending. Those fixture tests do not qualify a real model. Separate actual Ollama/llama.cpp trials, with exact server/model versions, rejected proposals and measured timings, are retained in the validation record. No hosted vendor account was available for paid-provider qualification.

Worker unit tests additionally cover the closed error envelope. Appliance kernel, root privilege-drop, boot, packet-flow, and persistence evidence must be assessed in the separate appliance validation record; nonroot host tests alone do not establish those properties.

Production qualification is still pending. In particular:

- Independent security review, dependency assessment, fuzzing, adversarial telemetry/model tests, and realistic false-positive/false-negative measurement.
- Actual provider credentials and supported model/version qualification, including billing, latency, output limits, and rate-limit behavior.
- Independent review of the implemented web/actuator protocol; stronger inference syscall/filesystem/network confinement and sensor network-capability isolation.
- Fine-grained RBAC, MFA or identity federation, encrypted secret provisioning, rotation, and independent audit retention.
- Wider A/B interruption, full-disk and power-failure qualification; operational publisher-key custody/revocation and verified boot/Secure Boot integration.
- Hardware/hypervisor coverage, load and throughput tests, long-duration soak, power-loss and full-disk testing, trusted time, HA, and recovery exercises.
- Production qualification of Suricata supervision and reviewed rules, authenticated evidence provenance, encrypted-traffic visibility expectations and deployment-specific fail-open/fail-closed behavior.

Dependency/checksum pins and signed update payloads provide specific construction and update-authentication controls. They do not establish a verified boot chain, independently audited publisher infrastructure, supply-chain attestation or a production support guarantee. Consult [APPLIANCE.md](APPLIANCE.md) and the delivered validation record for the exact exercised scope.

## Qualification and sensor health in 0.3

The qualification runner copies the captured policy into a counterfactual bounds-only evaluator, uses one synthetic case per model request, and never inserts those cases into live evidence or calls the actuator. Model requests share the existing durable hourly budget and single inference gate. Expected labels and answer keys are not sent to the model. Cancellation terminates the active worker; remaining cases stay explicitly unrun. Retained records validate their envelope, corpus identity, report hash and consistency, but local hashes cannot authenticate data against a root attacker. Mutable model aliases and CA-file contents are not pinned by the provider configuration hash. See [QUALIFICATION.md](QUALIFICATION.md).

Sensor health separates process observation from EVE statistics and detection coverage. An unknown or omitted counter cannot become a zero-loss claim. An independent root observer validates actual NFQUEUE ownership and thread restrictions; the sensor still retains CAP_NET_ADMIN and CAP_SYS_NICE in the appliance network namespace. No new syscall, filesystem or network-namespace sandbox is claimed. See [SENSOR-HEALTH.md](SENSOR-HEALTH.md) and [SENSOR-HARDENING.md](SENSOR-HARDENING.md).

Management bootstrap certificates now explicitly separate TLS server use from
CA authority. The 0.3 sanity checks found that the former OpenSSL command
inherited the system `v3_ca` request profile. Strict Rust/webpki rejected that
profile as `CaUsedAsEndEntity`. The fixed generator issues an explicit
`CA:FALSE` server certificate and renews older automatically owned CA-profile
certificates. Self-signed trust still requires verification of the local
console fingerprint; the correction does not create a public trust chain.
