# AI, management, operating system and recovery audit

This chapter describes the implemented AEGIS 0.6 source. Qualification results are bound separately to exact binaries and images in the final evidence chapter. Historical candidate10 packet results do not qualify the changed controller.

## AI coordination and adaptive response

The implemented design has two response paths. The local playbook evaluates fresh native observations on a one-second schedule. External model analysis runs asynchronously through isolated provider workers. Both paths submit typed proposals to the same deterministic authorization broker; accepted containment is enforced by nftables. A slow or unavailable model does not suspend the existing firewall or the local playbook. This is implemented asynchronous response, not a hard real-time inference guarantee or an AI model inspecting every packet.

| Capability | Implemented controls and options | Operational boundary |
| --- | --- | --- |
| Operating modes | Observe, Assist, Defend, Autonomous; persistent freeze control; proposal review, activation and withdrawal | Fresh state uses Observe. Assist requires explicit activation. Defend enables local response; Autonomous also schedules the first configured provider. |
| Containment authority | Exact host or destination IP; authorized source zones; protected networks; maximum lifetime and active-action count; minimum severity, evidence count and freshness | Only block_host and block_destination are executable actions. Abstain creates no enforcement. No model-generated commands, arbitrary firewall syntax, software patches or privilege changes. |
| Local playbook | Distinct high-severity native Suricata alerts, grouped by source, destination and eligible zone; at least two observations; at most eight Suricata groups plus up to eight adaptive proposals per pass, all subject to the active-action cap; maximum 300-second local action or shorter configured ceiling | Sensor attribution remains a trust assumption. The loop is scheduled, and its end-to-end latency depends on telemetry arrival, broker work and kernel application. |
| Adaptive pattern memory | Enabled passive memory; bounded pattern count, retention, corroboration window, distinct malware-object threshold; cross-sensor and verified-pattern containment switches | Memory records observations and operator outcomes. It does not train model weights or create new executable exploit mitigations. Observe mode still prevents automatic containment. |
| Verified feedback | True-positive/false-positive outcomes; exact constituent-observation receipts; two disjoint confirmed incidents before learned promotion; rejection/suppression history | Reusing overlapping evidence cannot manufacture independent confirmation. Operator labels are not independently proven ground truth. |
| Model adapters | Ollama /api/chat; OpenAI-compatible /chat/completions; Anthropic /messages; Gemini /models/{model}:generateContent | Presets for compatible services are not separate vendor certifications. Native Bedrock signing/Converse, automatic provider fallback and consensus are absent. |
| Request configuration | Provider ID, API prefix, model, credential reference, explicit private-HTTP opt-in, custom public CA path, structured output, selected OpenAI token-limit field | HTTPS chain and hostname verification remain mandatory. Private HTTP is restricted and address-pinned. Redirects and ambient proxy settings are not used. |
| Worker isolation | Separate process; dedicated UID/GID in live privileged operation; cleared environment; only selected credential; no-new-privileges, resource/IPC/output/deadline bounds | No seccomp allowlist, private mount/network namespace, complete filesystem sandbox or provider-only egress policy. A normal-user lab worker shares that user's readable files. |
| Scheduling and concurrency | One in-flight model analysis; at least 60 seconds between reserved scheduled analyses; changed fresh evidence selection; shared request budget; policy/provider/credential rechecks | Scheduled operation uses the first provider only. A provider change, credential rotation, policy change or freeze can invalidate a returning result. |
| Telemetry | Bounded Suricata EVE ingestion; timestamps and provenance; rotation/truncation handling; capture/drop/reassembly health; native ClamAV findings | API imports are operator evidence and cannot authorize live containment. Logs are untrusted observations, not cryptographically attested sensor truth. |
| Model qualification | Built-in or bounded imported labeled corpora; reference replay and actual provider requests; cancellation/deadlines; retained report bindings and integrity checks | Reports never activate defense. Synthetic labels and small corpora do not establish field detection rates, zero-day coverage or model certification. |

Source: [policy](../../../src/policy.rs), [runtime](../../../src/runtime.rs), [adaptive memory](../../../src/adaptive.rs), [provider adapters](../../../src/ai.rs), [worker](../../../src/worker.rs), [telemetry](../../../src/telemetry.rs), [qualification](../../../src/qualification.rs), [assessment service](../../../src/assessment.rs), and [AI operating guide](../../AI-OPERATIONS.md).

### Selected AI bounds

| Option | Default | Accepted bound |
| --- | --- | --- |
| Containment duration | 900 seconds | 1-86,400 seconds; local playbook additionally caps at 300 |
| Active actions | 128 | 1-1,024 |
| Evidence age | 300 seconds | 1-3,600 |
| Minimum severity | 7 | 1-10 |
| Required evidence | 2 | 1-16; local playbook requires at least 2 |
| Pattern limit | 256 | 1-512 |
| Pattern retention | 604,800 seconds | 3,600-2,592,000 |
| Corroboration window | 120 seconds | 10-3,600 |
| Distinct content objects | 3 | 2-16 |
| Provider timeout | 30 seconds | 1-120 |
| Provider response size | 131,072 bytes | 1,024-1,048,576 |
| Selected evidence per request | 64 | 1-128 |
| Output token limit | 2,048 | 128-8,192 |
| Retained runtime evidence / proposals | 512 / 128 | Fixed runtime bounds |
| Provider requests | 60 per hour | Shared fixed budget |
| Qualification corpus | Up to 32 cases | 16 evidence items per case; one retained report |

These are configuration and memory bounds, not throughput ratings.

## Persistent provider credentials

The console, authenticated API and stdin-only local CLI support write-only store, rotation and removal. Configuration contains a reference, not the credential value. Status reports whether the reference is stored, inherited, missing or explicitly removed, and which providers share it.

Stored values take precedence over inherited environment values. A persistent removal marker blocks inherited fallback after removal or restart. Removing the last provider referencing a value prunes it into a removal marker. Configuration generation and credential revision reject stale writes, and a changed credential revision invalidates an in-flight authenticated model result. Configuration changes have a private recovery journal; ambiguous durability blocks further mutations rather than reviving a revoked value.

The registry supports eight configured references, 128 retained references including historical removal markers, and 1-4,096 printable ASCII bytes per value. The private registry is permission-protected and atomically stored, but is not a separate encrypted secret vault. Root and the selected worker's memory remain trusted. Encrypted backup uses the same precedence and includes revocation markers. Explicitly restoring an older backup intentionally restores its captured credential authority.

Source: [credential store](../../../src/provider_credentials.rs), [control operations](../../../src/control.rs), [API](../../../src/server.rs), [backup](../../../src/backup.rs), and [credential implementation receipt](../m06-provider-credentials-implementation/IMPLEMENTATION.json).

## Management, operator control and observability

| Component | Implemented functionality | Current limit |
| --- | --- | --- |
| Web console/API | LAN-scoped HTTPS management; network/interface and policy editors; guarded changes; service pages; evidence/actions; detection rules; country upload; QoS; UTM; providers; qualification; audit; update/backup workflows | One administrator authority. Full role separation, MFA, directory login and dual approval are absent. |
| Authentication | Shared local administrator password for console/web; salted SHA-512-crypt with 100,000 rounds; bounded helper execution; per-peer/global attempt limits; memory-only sessions | Factory credentials remain until explicitly changed. This is an engineering onboarding design, not a hardened enterprise credential lifecycle. |
| Session policy | One-hour lifetime, 15-minute idle expiry, maximum 64 sessions; credential changes invalidate existing sessions | No federated identity, hardware authenticator or fine-grained API scopes. |
| HTTP protections | Bearer authentication; exact-origin checks; bounded bodies; no-store, nosniff, restrictive CSP and frame protections; escaped display of untrusted values | Actual browser CSP behavior/rendering is a separate browser gate; DOM execution alone does not prove it. |
| Privilege separation | Unprivileged HTTPS frontend, root local actuator, peer-credential checked private Unix socket, closed typed operations and bounded frames; separate inference and validator identities | The privileged controller and native daemons remain trusted. A compromised frontend can observe submitted credentials and its TLS key. |
| Policy transactions | Revision checks; candidate validation; atomic nftables application; connectivity confirmation; timed rollback; durable state/audit and recovery | A passing syntax check alone is not packet-path validation. Network/service changes use their explicit supervised restart transaction. |
| Service supervision | Exact owned process/link state, bounded recovery and restart budgets; deliberate off state; independent new DHCP-family observations and controls | A process-running result is not protocol convergence, successful peer authentication, time synchronization or lossless failover. |
| Audit | Hash-linked JSONL records, validation on open, bounded rotation and previous file retention; optional TLS remote forwarding with disk queue | The chain detects changes against its retained structure; root can replace it. It is not an external immutable ledger or a certified SIEM. |
| SSH | Explicit opt-in; retained authorized public keys; optional already-rotated shared password; LAN management listener scope; persistent Ed25519 host identity; exact process/cgroup lifecycle | One admin account with privileged appliance authority. Forwarding, tunnels, agent forwarding and X11 are disabled; this is not multi-user RBAC. |
| SSH advanced settings | Login grace, authentication attempts, sessions, unauthenticated connections, keepalive interval/count; Ed25519, RSA 3,072-8,192 and ECDSA P-256/P-384/P-521 public keys | Imported private keys and per-key authorized_keys options are rejected. Host identity is currently Ed25519. |
| Operational visibility | Interfaces and traffic counters, route/neighbor observations, connection view, service state, sensor health, scan outcomes, installation/persistence, update and restore state | BGP adjacency, WireGuard handshake/transfer, end-to-end HA replication, hardware utilization and continuous performance qualification are not comprehensive. |

Source: [authentication](../../../src/auth.rs), [frontend](../../../src/frontend.rs), [control boundary](../../../src/control.rs), [server](../../../src/server.rs), [storage/audit](../../../src/storage.rs), [SSH](../../../src/ssh.rs), [maintenance](../../../src/maintenance.rs), and [threat model](../../THREAT-MODEL.md).

## OS, installation, signed updates and recovery

AEGIS implements a real read-only SquashFS root, an early SHA-256 check before root mounting, and explicit writable runtime and persistent-state mounts. Runtime status independently inspects root filesystem/mount properties, the boot integrity receipt, state mount, backing device identity, writeability and controller-state placement. The status does not equate an installer message with proven persistence.

Optical-media state reuse compares the typed release identity, not controller or root-filesystem hashes. The review found that earlier engineering candidates reused the same `0.6.0`/600/4 identity despite implementation changes. The next engineering image therefore needs its own explicit release version before its media-preservation gate; full qualification and the final image's exact identity are recorded separately. A shared label must not be interpreted as byte-identical software or permission for an older controller to rewrite newer stored configuration.

| Area | Implemented behavior | Qualification/coverage boundary |
| --- | --- | --- |
| Architecture and boot | x86_64 appliance image; GRUB BIOS/UEFI paths; optical boot and installed slots; installation status and explicit legacy-media compatibility guard | This does not establish every board, NIC, disk controller or hypervisor. The current engineering image and the source Buildroot image are separate artifacts. |
| Immutable root | SquashFS; pinned root digest verified before mount; read-only root and explicit writable mounts; rejection controls for changed root payloads | No UEFI Secure Boot chain, TPM measured boot or continuous dm-verity block verification. Boot environment and root remain trusted. |
| Persistence | Dedicated state storage; disk-only reboot tests; compatibility checks before optical media may reuse an installed state directory | New controller/image persistence needs matching fresh tests. Historical 0.5 completion is not inherited by a new 0.6 image. |
| A/B update | Ed25519 trust keys; bounded manifest and kernel/initramfs/SquashFS payloads; hashes; architecture/compatibility/state-schema checks; sequence floor and anti-downgrade; inactive-slot staging | No arbitrary executable update hooks. Production trust provisioning and key custody remain deployment responsibilities. |
| Trial and rollback | Staged, armed, booted, confirming, confirmed/cancelled/rollback phases; boot-ID and uptime-bound health windows; management, firewall, network, state and service checks | New service dependencies must participate in the health gate. Physical power-loss and hardware failure qualification remain separate. |
| Encrypted export | AES-256-GCM with authenticated header; PBKDF2-HMAC-SHA256 at 600,000 iterations; fresh salt/nonce; bounded allowlist of files | Live persistent state is not encrypted at rest. Backup passphrase quality and off-appliance custody matter. |
| Restore | Inspection before staging; authenticated bounded content; atomic directory exchange, durable journal, restart and health confirmation; previous directory retained for rollback | Cross-schema migration is explicitly limited. Restored transient actions/evidence do not acquire live authority. |
| Protected backup material | Configuration, detection rules, country databases, management certificate, inspection CA, provider credentials/removal markers, VPN secrets and SSH host identity | The encrypted artifact contains sensitive authority; ordinary configuration JSON uses references. |
| Build/provenance | Source freezer, compiler/test receipts, preserved diagnostic ELFs, native-engine identity/notice inventories, immutable image comparisons and preserved failed runs | A complete new Buildroot 2026.08.2 userland build is blocked by the absent source-download closure and available workspace/network resources. An engineering engine image is not a substitute proof. |

Source: [update manager](../../../src/updates.rs), [backup/restore](../../../src/backup.rs), [appliance observations](../../../src/appliance_status.rs), [boot implementation](../../../appliance/buildroot/board/x86_64), [appliance guide](../../APPLIANCE.md), [qualification record](../../VALIDATION-0.6.md), and [Buildroot feasibility evidence](../m06-buildroot-feasibility/RESULTS.json).

## Explicit enterprise gaps

The implemented security boundaries are useful engineering controls, but comprehensive RouterOS equivalence and enterprise qualification are not established. Missing areas include full RBAC/MFA/AAA, production model-quality and poisoning evaluation, automatic learned signature/code deployment, complete protocol/peer-health dashboards, full application-state HA and fencing, hardware throughput/latency/scale testing, crash/power-loss qualification, and a new complete source-built userland image. The network and security chapters enumerate their additional protocol-specific gaps. These remain visible work items, not implied features.
