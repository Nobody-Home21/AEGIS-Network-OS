# AEGIS M32 — Native bonding, full-administrator AI operator and source remediation

**Release class:** source integration and offline qualification, **NOT** a production-approved multi-WAN UTM release.

## Inherited source and audit finding

M31 is reconstructed from M22–M31 pinned overlays. Its inherited M28 archive integrity manifest contains **6,534 entries**, all checked during reconstruction. M29/M30/M31 deliver (respectively) bonding/SD-WAN configuration prototypes, a guarded host routing controller, and an offline per-WAN steering/NAT plan. Their 12/18/16 tests validate their own prototypes; they do not execute live session-aware SD-WAN.

**M32 fixes a pre-existing native-module collision:** `src/network.rs` used `#[path = "routing.rs"]`, but `src/routing.rs` had been reassigned to AI inference task routing. The missing native network route type/functions (`StaticRoute`, `validate`, `apply`, `observe`) have been recovered from the source-owned, retained M06 engineering audit and imported as `src/network_routing.rs` through an explicit path. `src/routing.rs` remains the AI inference specialist router. This repair must still be compiled against the full native suite.

## 1. Network controller: native bonding (development integration)

* `src/bonding.rs`: typed serde configuration for `802.3ad` (LACP), `balance-rr` (round robin), `active-backup`, `balance-xor`, `balance-tlb`, `balance-alb`, and `broadcast`.
* `src/network.rs`: `kind=bond` with optional typed `bond` configuration, stable logical MAC and ID, 2–8 distinct physical member identities, link-monitor intervals/delays, hash/LACP parameters, zone/MTU consistency, no independent slave L3/DHCP, conflict rejection against existing bridge/bond owners, dependency ordering, and network-confirm/rollback lifecycle inheritance.
* Logical `ip link` commands are **typed argument arrays**, not shell strings. The bond is created in a reserved temporary identity, alias/group-verified, renamed, then member NICs are enslaved and the logical master activated. The bond MAC is restored after enslaving. Recovery can identify its owned link and detach members before deletion.
* Buildroot kernel fragment enables `CONFIG_BONDING=y`.
* Existing NIC offload safety checks inspect upper-device/master consumers. Do not override them for a bonded member.
* `web/app.js`: Network → Add bond/LACP, editable seven-mode topology and timers, member ownership checks, explicit movement of static/fallback IP address and management selection, route reference migration, optional VLAN reparenting; all changes use the existing guarded `/api/network` transaction. Bonds appear among network interfaces and can be removed via the guarded logical-link workflow.

**Switch prerequisites:** 802.3ad requires an LACP-capable configured partner and consistent member speed/duplex/MTU. `balance-rr`/XOR require compatible switching to avoid reordering or filtering. One TCP flow cannot normally exceed a single member's negotiated rate under ordinary hash-based LACP. Physical switch negotiation, link recovery, flapping/hysteresis, active/backup convergence, LACP offload and effective throughput have not been measured in this environment.

## 2. Full-authority AI management operator

* `scripts/aegis-m32-ai-engine.py` and Buildroot `/usr/sbin/aegis-ai-operator`: a **separate administrator-authority orchestration daemon**, not the old bounded threat-containment inference loop.
* All **76** native `src/control.rs` `Operation` enum kinds are available to the AI, **without per-operation human-approval gates or reduced RBAC category**: network, policy, firewall, QoS, UTM, IPS, provider credentials, installations, updates, backups/recovery, and appliance reboot/shutdown, subject only to the existing native operation preconditions.
* AEGIS's native Rust actuator remains the only network/kernel/policy execution authority. The AI authenticates through the root-owned AF_UNIX control socket using a root-private bearer token. It cannot issue arbitrary shell commands, file writes, or raw firewall instructions through the adapter; this is a typed protocol boundary, not a lower administrative permission level.
* Multi-provider adapters: local Ollama, OpenAI-compatible JSON chat, Anthropic Messages, Gemini. Cloud API keys can be supplied through root-owned credential files or explicitly configured environment variable names. No bearer token from the native controller is sent to the AI provider. HTTPS is required outside loopback. Every provider must actually be configured/reachable; this package does **not** install model weights or deploy a model runtime.
* Each cycle collects authenticated status, dashboard, network, policy, detection and update observations, redacts sensitive-key fields, asks the configured model for a bounded JSON decision, logs intent, then dispatches each typed operation through the native authenticated API. Stop-on-first-failed-action prevents continuing against stale revisions. Root-only hash-chained append-only audit JSONL records action identities and response hashes, with fsync and replay verification. The audit chain protects against accidental corruption and non-root tampering; it is **not** a root-adversary-resistant log or externally anchored attestation.
* Provider/API failures retry with bounded backoff in daemon mode; `--once` reports failure. Native request timeouts match the controller's longer maintenance operation deadlines. Boot init `S43aegis-ai-operator` starts the operator only for an explicitly enabled, strict root-private config; disabled/malformed config handling is distinct.

**Administrative scope and machine safety are distinct:** full administrator operation coverage does not remove the Rust controller's authenticated protocol, schema validation, policy revision checks, update signatures, rollback mechanisms, root file permissions, or network-operation safety logic. They remain enforced for every administrator, whether human or AI. The model may make destructive decisions (including shutdown); use a staged deployment process.

### Configuration

The appliance includes `/etc/aegis/ai-operator.example.json`, with `enabled:false`. On the *dedicated AEGIS appliance*:

```sh
install -m 0600 -o root -g root /etc/aegis/ai-operator.example.json /var/lib/aegis/controller/ai-operator.json
# Edit the provider kind, URL/model, credentials and enabled=true using a trusted root console.
/usr/bin/python3 /usr/sbin/aegis-ai-operator --config /var/lib/aegis/controller/ai-operator.json --probe
/etc/init.d/S43aegis-ai-operator start
```

For hosted models, create a separate root-owned mode-0600 API key file, set `provider.api_key_file` to its absolute path, and leave `provider.api_key_env=null`. The example URL is a local Ollama endpoint, which is **not** automatically provided by the image. `--probe` exits 0 for valid enabled configuration, 3 for valid disabled configuration, and 1 for invalid/insecure configuration. `--once` exercises one full live administrative cycle and should only be executed in a dedicated test appliance.

**Privacy:** external LLMs can receive operational observations and may propose fully privileged changes. The redactor filters known sensitive field names but is not a mathematical guarantee that all telemetry is non-sensitive. Treat cloud provider trust, prompt injection, data residency, and service credentials as production security decisions.

## 3. Test evidence available in this environment

| Gate | M32 evidence | Limitation |
| --- | --- | --- |
| Original M28 integrity | 6,534 of 6,534 manifest paths matched | Source bytes, not a functional hardware test |
| M29 Python | 12 passed | Prototype-only |
| M30 Python | 18 passed | Simulation, no kernel routes changed |
| M31 Python | 16 passed | Offline plan, no nft/conntrack activation |
| M32 Python | 18 passed | AI IPC mocks and static wiring checks |
| M32 Node UI | 7 passed | Actual bond UI handlers in a VM fixture, not a browser or kernel |
| M32 Rust | 5 tests authored in `tests/m32_bonding.rs` | **Not executed:** no Rust 1.88+ toolchain/cargo in this environment |
| JavaScript syntax | `node --check web/app.js` passed | Does not prove DOM/browser integration |
| Shell syntax | `sh -n` on `S43aegis-ai-operator` passed | Buildroot init not boot-tested |
| Package reconstruction | Rebuild and full M29–M32 focused tests | Byte-level/reproducibility check only |

## 4. Outstanding production blockers (must not be represented as completed)

1. **Native Rust compilation and entire legacy regression suite.** This environment has no `cargo`/`rustc`, so typed Rust changes and the static-route fix are not compile-qualified. Buildroot package option compatibility and ISO boot must be checked in a proper builder.
2. **Native SD-WAN forwarding path.** M30 host controller and M31 planner are *not* yet integrated into the native firewall/NAT compiler and privileged network actuator. Per-WAN stateful conntrack marks, NAT affinity, fwmark-to-table policy routing, IPv4/IPv6 consistency, health-based transaction rollback, leak-free failover, and verified return-path symmetry are still missing from live dataplane.
3. **Performance and HA.** No LACP switch negotiation, netns forwarding, real multi-uplink failover, IPv6 NAT/policy routing, WireGuard overlay continuity, HA synchronization, packet-loss/jitter/throughput benchmark, NIC offload qualification, interrupt/queue affinity benchmark, or real-failure drills were run. Existing WireGuard/FRR/keepalived components are not proof of an integrated production SD-WAN fabric.
4. **AI UTM management UI and recovery controls.** The operator is root-configured and auditable but lacks an authenticated Web console for AI provider configuration, live operator health, per-decision review, and controlled firmware/model rollout. External AI API-provider credentials are *not* the same as previously configured threat-analysis providers.
5. **Release hardening.** Attack-surface review, signed appliance image, secure boot/rollback validation, filesystem/flash write endurance, third-party SBOM/CVEs, full service integration, real-world hardware drivers and sustained load tests remain required.
6. **Optimization.** M29's simulated annealing / quantum-inspired tuning is experimental offline analysis, not a measured improvement nor a quantum processor acceleration feature. No production routing optimizer was switched on.

## Suggested verification on an isolated test appliance

```sh
# In a development builder with Rust >= 1.88 and cached dependencies:
cargo test --test m32_bonding
cargo test --all-targets
python3 -B -m unittest discover -s tests/m29 -q
python3 -B -m unittest discover -s tests/m30 -q
python3 -B -m unittest discover -s tests/m31 -q
python3 -B -m unittest discover -s tests/m32 -q
node --check web/app.js
node --test tests/m32-bond-ui.test.cjs
sh -n appliance/buildroot/board/x86_64/overlay/etc/init.d/S43aegis-ai-operator
```

**Acceptance condition:** Do not activate general multi-WAN SD-WAN on client traffic until native firewall/NAT/policy routing is integrated and packet-forwarding tests prove that firewall/IPS policy cannot be bypassed, established connections use the same WAN for their lifetime, and failure does not leak traffic onto a disallowed circuit. No solution can guarantee 100% SD-WAN availability for arbitrary ISP/switch/hardware failures.
