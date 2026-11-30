# AEGIS Network OS 0.6.0

**Engineering implementation with explicit qualification evidence.** The three resumed gates for the frozen 0.5 inputs are complete: source-native 61 checks, engineering BIOS 100 checks, and source UEFI 86 checks. These results qualify the recorded 0.5 artifacts; they are not reused as passes for the expanded 0.6 image. See [IMPLEMENTATION-0.6.md](docs/IMPLEMENTATION-0.6.md) for the new feature paths, [VALIDATION-0.6.md](docs/VALIDATION-0.6.md) for the current qualification record, and [VALIDATION-0.5.md](docs/VALIDATION-0.5.md) for the resumed frozen-image evidence.

AEGIS is an executable Linux firewall/router engineering foundation with a Rust management service, browser console, typed policy compiler, bounded autonomous response, automatic NIC discovery, and a compact appliance build profile. It implements a working path from observed evidence to a validated, temporary firewall action, with manual configuration, expiry, operator correction, and policy rollback.

**This is an engineering milestone, not a production-qualified RouterOS replacement.** It does not claim flawless detection, hard real-time model inference, line-rate performance, or complete feature parity. The current core networking guide is [CORE-NETWORK-0.5.md](docs/CORE-NETWORK-0.5.md), with the retained console and installation workflows in [CONSOLE-NETWORK-0.4.md](docs/CONSOLE-NETWORK-0.4.md). The 0.3.1 origin correction is retained; its evidence is in [HTTP-ORIGIN-HOTFIX.md](docs/HTTP-ORIGIN-HOTFIX.md). The broader 0.3 results remain in [VALIDATION.md](docs/VALIDATION.md) as historical evidence for their recorded artifact hashes.

The default local launch is a **lab**: configuration, persistence, provider requests, and decisions are real, while host firewall enforcement is disabled. Live enforcement belongs to the separately deployed dedicated appliance.

## 0.6 — coordinated firewall, UTM and operational services

The controller now imports uploaded IP2Location CSV data internally, derives named country choices, and compiles scoped geographic drops that coexist with the ordinary firewall and IPS. Granular filters add masked packet/connection marks, protocol and connection predicates, bounded rate/connection admission, logging, NFLOG and tracing. QoS adds HTB/FQ-CoDel, IFB ingress shaping, DSCP/ECN, connection class marks, VLAN priority mappings and validated transmit queue selection.

The UTM service manages Squid, TLS bump with managed client trust and verified origin certificates, an Aegis complete-object ICAP broker, ClamAV and its signed database updater, and bounded Redis verdict metadata. Mandatory scanning holds original response bytes until a clean verdict. HTTP object caching is a separate mode because the supported Squid adaptation point cannot rescan cache hits. Operational service configuration covers DHCP relay, IPv6 RA/DHCPv6/prefix delegation, chrony NTS, DNSSEC-capable DNS, WireGuard, GRE/IPIP/SIT/VXLAN tunnels, VRFs, FRR BGP/OSPF, keepalived/conntrackd HA, TLS remote audit forwarding, and managed SSH administration. [SSH configuration](docs/UTM-SSH.md) includes public-key import, optional rotated-password authentication, explicit management listeners, session limits, persistent server identity and owned descendant withdrawal.

Persistent adaptive memory correlates native Suricata/ClamAV signatures with operator outcomes. The local response loop can act without a remote provider; configured models receive bounded historical context and fresh evidence. All actions still pass typed authority, protected-target, freshness, budget and expiry checks. The model cannot turn network input into privileged code or automatically retrain its own weights.

The new OS profile uses an actual read-only SquashFS root, an early-boot digest pin, explicit writable runtime mounts, and persistent state. Signed generation-4 update bundles bind the root filesystem to the digest embedded in the bootstrap. Encryption-backed configuration recovery includes both selected IPv4 and IPv6 country databases, inspection authority, referenced VPN secrets, SSH host identity and learned pattern memory. Native process identity and ownership journals remain appliance-local.

The detailed guide distinguishes implementation, source tests, actual packet tests, installation/persistence, and areas still needing deployment qualification. This release does not certify universal malware prevention, arbitrary TLS interception, hardware offload, transparent bridge IPS, or a particular AI model's detection accuracy.

## Retained 0.5 — explicit routing, VLAN admission and independent DNS

This release adds persistent IPv4/IPv6 static routes, observed main-table routes and ARP/IPv6 neighbors, bridge access/trunk/hybrid membership, and independent router DNS and LAN DNS controls. Typed CNAME, PTR, SRV, TXT and conditional-forwarding records extend the existing A/AAAA service. DHCP pools now support client domains, NTP server addresses and classless static routes. The UI exposes these controls through the same staged network transactions, and shows native readback separately from configuration.

The source image rebuilds Linux 6.12.117 with bridge VLAN filtering and nftables bridge support, using a distinct `6.12.117-aegis05` module ABI. Its retained Buildroot userland is unchanged apart from the enumerated AEGIS overlay and explicit resolver file. The engineering image retains its pinned Debian kernel and adds its matching bridge utility and bridge metadata module. Neither profile is described as a fresh full distribution rebuild.

The supplied RouterOS package informed capability priorities through bounded static format/filesystem analysis. Vendor programs were not executed and no vendor implementation is included. [ROUTEROS-ASSESSMENT.md](docs/ROUTEROS-ASSESSMENT.md) records the evidence and the distinction between an observed package component and a working service. [VALIDATION-0.5.md](docs/VALIDATION-0.5.md) records current artifact checks and remaining limits.

## Retained 0.4 — operational console and network services

The console has a scrollable, expandable navigation tree and a mobile drawer. The dashboard reports measured CPU, memory, uptime, state storage, connection counts, interface status, packet/error counters, and receive/transmit traffic. Dedicated pages configure DNS, local A/AAAA records, DHCP pools and reservations, observed leases, VLANs, bridges, and packet inspection. Firewall filter, NAT, raw, mangle, address-list, and helper sections have individual controls, including protocol selectors, connection states, and port ranges.

Logical interface creation, service edits, renames, and precise LAN-to-bridge migrations use validated configuration transactions with connectivity confirmation and rollback. The installation page verifies the actual persistent mount and reports automatic installer progress, disk state, and live-media versus installed-disk boot. The appliance retains unattended eligible-blank-disk installation, VGA shell login, `admin` / `aegis`, LAN-only HTTPS, DHCP-first LAN addressing, and single-NIC access.

See [CONSOLE-NETWORK-0.4.md](docs/CONSOLE-NETWORK-0.4.md) for operating instructions and explicit feature boundaries. Transparent bridge inspection, full RouterOS feature parity, and a qualified autonomous model are not established by this milestone.

## Retained 0.3.1 hotfix — HTTPS browser access

Release **0.3.1**, sequence **301**, corrects the `Cross-origin requests are not permitted` error for valid same-origin HTTP/2 browser requests. The shipped 0.3 controller expected an ordinary `Host` header; HTTP/2 carries the browser's authority in `:authority`, which arrives in the request URI. Actual verified-TLS reproduction returned **403** for a matching-origin HTTP/2 login without `Host`, while the corresponding HTTP/1.1 login succeeded.

The lab server and appliance web frontend now use one origin guard that accepts the HTTP/2 authority, checks any accompanying `Host` for consistency, and binds the scheme to the actual listener transport. Cross-origin requests remain denied; authentication, LAN access policy and TLS verification still apply. No wildcard CORS policy is introduced.

The **0.3.1** source suite reported **281 passing tests, zero failures and four explicitly ignored tests**, including seven routing regressions. Its release binary passed **all 57 verified-TLS HTTP/1.1 and HTTP/2 protocol checks** and **105 DOM integration checks**; the [historical host validation summary](docs/validation/m031-host-validation.json) binds those results to that controller. Both 0.3.1 images passed their strict construction audits and, separately, **26 appliance checks plus all 57 protocol checks each**, with no failures. Those runs used the default BIOS entry, two NICs and diskless QEMU with serial disabled; they verified the actual unprivileged frontend/root-actuator path and continued WAN denial. The hotfix guide records exact hashes, results and limits, distinguishes a fresh installation from an existing installed disk, and provides temporary HTTP/1.1 recovery and operator-controlled upgrade options. Prior UEFI, installed-update, model, packet and resilience campaigns were not rerun for that hotfix. These are historical 0.3.1 counts; current results are in [VALIDATION-0.5.md](docs/VALIDATION-0.5.md).

## Retained 0.3 changes — measurable detection and recovery

Version 0.3 adds a **Qualification** workspace with independent labeled cases, reference-response checks, saved-response replay, and bounded evaluation of an actual configured model. Cases never enter live evidence or authorize firewall actions. Reports separate correct actions, false-positive attempts, missed actions, malformed outputs, abstentions, errors, timeouts, cancellations and cases not run. Exact evaluated corpora and report hashes can be exported. See [QUALIFICATION.md](docs/QUALIFICATION.md).

**The actual 0.3 Qwen2.5 3B / llama.cpp trial failed all nine labeled response cases.** Every response exceeded the permitted action duration and was rejected; no live action was applied. This is a failed model candidate, not evidence of autonomous readiness. The full historical results and their interpretation are in [M03-MODEL-FINDINGS.md](docs/M03-MODEL-FINDINGS.md). Fresh installations remain in Observe mode.

The detection workspace now reports aggregate EVE statistics, freshness, missing counters, resets and observed packet loss. The sensor launcher restricts resources and startup capabilities; an independent observer checks every thread, process identity, no-new-privileges, capability sets, process-creation limit and actual NFQUEUE socket ownership. A failed or stopped sensor is restarted. The sensor still needs network-administration authority; [SENSOR-HARDENING.md](docs/SENSOR-HARDENING.md) states the precise boundary.

Version 0.2's separate web/actuator processes, signed A/B updates, encrypted configuration recovery, managed rules and unattended BIOS/UEFI installation remain in place. Version 0.3 added controlled storage-failure and interrupted-network-change exercises alongside the retained boot/update gates. Exact historical results and their limitations are recorded in [VALIDATION.md](docs/VALIDATION.md).

The privileged actuator independently authenticates every typed request. The web process runs as UID 65531 with zero effective, permitted and ambient Linux capabilities; inference uses UID 65532, and native rule validation uses UID 65533. Suricata runs as UID 65530 but its NFQUEUE implementation retains network-administration capabilities, as explained in [THREAT-MODEL.md](docs/THREAT-MODEL.md). Actual model trials and final image gates are reported separately from protocol-fixture tests in [VALIDATION.md](docs/VALIDATION.md).

The appliance installs and starts without a setup wizard. It boots to a **local VGA login prompt**, with no serial console, and enables its HTTPS web console automatically. Fresh console and web credentials are **`admin` / `aegis`**. Saved passwords persist on an installed state disk; a password change is available in the web console or through `passwd`, and is not a prerequisite for first use.

With two or more NICs, **NIC0 is WAN and NIC1 is LAN**. With one NIC, that NIC is LAN. LAN requests an IPv4 DHCP lease first and uses the supplied address; without a valid lease it falls back to **`192.168.0.1/24`**. HTTPS management is allowed only on the selected LAN interface by default. Additional NICs remain visible and disabled until configured. The **Network → Interfaces** panel supports naming, labels, roles, enable/disable, MTU, addressing, DHCP-server selection and explicit WAN management settings, with automatic rollback for unconfirmed changes.

The engineering ISO can install automatically onto one unambiguously blank disk of at least 4 GiB for the 0.6 immutable profile (8 GiB RAM recommended for the native inspection engines). It preserves disks containing data and remains live if a target is ambiguous. See [APPLIANCE.md](docs/APPLIANCE.md) for the precise installation behavior, supported firmware, NIC order and recovery controls.

## Start the development web console

Use a Linux development machine. The packaged `bin/aegis` executable targets Linux x86-64 with glibc; build from source for a compatible alternative target. The controller and its UI do not require Node.js or a model runtime to start.

From the project directory:

```bash
./scripts/run-lab.sh
```

Open **http://127.0.0.1:8088** and sign in as **`admin` / `aegis`** on fresh state. If you previously changed the password, use that saved password. The browser holds its expiring session token only in tab memory. **Sign out** invalidates the session and clears protected UI content. A separate private 64-character token in `.state/token` remains available for trusted API automation; it is not needed for ordinary web sign-in.

The equivalent explicit commands are:

```bash
./bin/aegis init --state-dir "$PWD/.state"
./bin/aegis serve --state-dir "$PWD/.state" --listen 127.0.0.1:8088
```

If using the source checkout without a packaged binary:

```bash
cargo build --release --locked
./target/release/aegis init --state-dir "$PWD/.state"
./target/release/aegis serve --state-dir "$PWD/.state" --listen 127.0.0.1:8088
```

The project metadata declares Rust 1.88 as its minimum; this delivery is built and tested with Rust/Cargo 1.100.0. A source build also needs a native linker and access to the locked dependencies. The packaged image supplies its own system libraries. For the remaining examples, substitute `./target/release/aegis` for `./bin/aegis` when using your source build. Model weights are not included. Ollama, llama.cpp, or an external provider is a separate service.

The UI shows **LAB · NO ENFORCEMENT** for these launches. You can import explicitly labeled lab evidence, inspect compiled rules, edit policies, connect a real model endpoint, and exercise the decision workflow without applying nftables to the development machine. An action marked `active` in a lab is recorded state; `live_enforcement` remains `false`.

## Retained core inventory

The table below records the original 0.5 core and its historical limits. The 0.6 additions described above and in the implementation guide supersede the missing Geo/QoS/UTM/operational-service entries. Other limitations remain explicit.

The current behavior is defined by [the policy compiler](src/policy.rs), [the network manager](src/network.rs), [the runtime broker](src/runtime.rs), [the management API](src/server.rs), and [the appliance startup script](appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis).

| Area | Implemented in 0.5 | Scope and limits |
| --- | --- | --- |
| Packet filtering | Ordered IPv4/IPv6 input, forward, and output rules; accept/drop/reject; address lists; named IP protocol selectors; connection states; individual ports and port ranges; interface selectors | Linux nftables. Only AEGIS-owned tables are replaced; no global `flush ruleset`. Manual rules use the AEGIS JSON model, not RouterOS configuration syntax. |
| NAT | IPv4 masquerade, source NAT, destination NAT, and redirect, with dedicated browser controls | IPv6 NAT is not implemented. |
| Raw and mangle | Raw drop/notrack; packet marks, DSCP, and TCP MSS changes | Typed, validated operations. Unsupported combinations, including active NAT with notrack, are rejected. No traffic-shaping or QoS subsystem. |
| Service ports | Explicit, scoped FTP, TFTP, and SIP conntrack helpers | Helpers are opt-in and initially empty. No blanket automatic helper assignment. |
| Connections | Read-only connection tracking view on a live appliance | Requires the kernel's `/proc/net/nf_conntrack` export. Lab mode does not inspect the host's connections. |
| Routing and interfaces | MAC-bound physical interfaces, DHCP-first LAN/WAN, static addresses, persistent IPv4/IPv6 routes, observed routes and neighbors, rename, role and MTU controls | Static main-table unicast/blackhole/unreachable/prohibit routes; at most 64, stable interface IDs, exact boot/namespace-scoped ownership, no foreign route flushing. No dynamic routing or policy-routing editor. |
| VLANs and bridges | Persistent 802.1Q interfaces, bridge membership/STP, access/trunk/hybrid VLAN admission, explicit router-port membership, stable identities and precise LAN migration | Validated ordering, PVID/tagged membership and guarded activation. Access tag rejection uses an owned bridge-family nftables table. No stacked VLANs or comprehensive transparent bridge IDS/IPS; same-VLAN switching does not traverse routed firewall rules. |
| DNS | Independent router client/LAN server controls; dnsmasq cache/forwarding, A/AAAA/CNAME/PTR/SRV/TXT, domain forwarding, scoped private-answer exceptions, TTL and observed capabilities | Default shared resolver preserves DHCP-derived names. Dedicated loopback mode uses configured records/upstreams and does not share dynamic lease names with its DHCP-only sibling. Native validation precedes live staging. DNSSEC remains unavailable in the supplied profiles; UI reports actual support/anchors. No DoH/DoT client. |
| DHCP | IPv4 pools, leases, MAC reservations, domain option 15, NTP option 42, classless route option 121; WAN/LAN clients through udhcpc | Custom pools survive temporary upstream-lease suppression. Classless route configuration supplies the pool gateway default unless explicitly overridden. No DHCP relay, DHCPv6, router-advertisement service or prefix delegation. |
| IDS and Layer 7 | Suricata EVE alert, DNS, flow, TLS, and anomaly ingestion; Suricata application/signature inspection when a sensor is configured | No embedded MikroTik-style Layer 7 regex engine or automatic TLS decryption. Installing a sensor does not supply a qualified signature set. |
| Inline IPS | Packet inspection editor for interface-scoped NFQUEUE, queue selection and fail-open/fail-closed policy; optional Suricata appliance package and startup supervision | Routed and forwarded IPv4/IPv6 inspection. Enabling requires activated managed rules; working queue attachment and deployment-specific validation remain necessary. |
| AI providers | Native Ollama, OpenAI-compatible chat completions, Anthropic Messages, and Gemini GenerateContent adapters | External inference only. Compatible vendors must match the supported protocol and authentication; no universal vendor certification. |
| Autonomous response | Exact-host or exact-destination temporary forwarding restrictions, protected targets, evidence checks, budgets, freeze, withdrawal, and expiry | The model cannot execute commands, author arbitrary nftables syntax, expand its authority, or patch software. |
| Offline response | One fixed playbook for corroborated severe Suricata alerts | Available in Defend/Autonomous without a model. Bounded destination blocking only. |
| Adaptation | Bounded device observations and operator feedback; exact-action false-positive suppression | No model-weight training, recursive self-improvement, or guarantee that an error cannot recur. |
| Dashboard and navigation | Scrollable navigation groups, mobile drawer, system CPU/memory/uptime/storage, interface state and traffic, packet/error counters and connection count | Rates require successive observations; unavailable readings remain unknown. Bridge and member traffic are not summed. Lab observations are labeled separately from appliance enforcement. |
| Management and recovery | Embedded web UI, authenticated JSON API, CLI, separate web/actuator processes, revision checks, policy/network/service commit-confirm and prior-policy history | One administrator role. The local actuator retains root authority; independent audit retention, RBAC and MFA remain future work. |
| Qualification | Labeled corpus, actual-provider jobs, supplied-response replay, separate failure/miss metrics and retained hash-bound reports | Synthetic evaluation only; no live actions, automatic mode promotion or model-weight training. |
| Inspection health | Aggregate EVE statistics, loss counters, source/receipt age, reset detection and independent sensor/queue observation | Missing counters remain unknown. Freshness does not establish detection coverage. |
| Detection-rule lifecycle | Bounded manual rule entry and registered HTTPS sources, expected SHA-256, native isolated validation, revision checks, activation and previous-ruleset rollback | No signatures are silently downloaded or trusted. Validation establishes loadability, not detection quality. |
| Image and configuration recovery | Ed25519-signed A/B updates, anti-downgrade sequence checks, independent boot health, AES-256-GCM encrypted backups and stopped-writer atomic restore | Update trust must be provisioned by the operator. Secure Boot, encrypted live state and a general power-failure qualification are absent. |
| Disk installation and persistence | Unattended installation on one eligible blank disk; separate persistent state; installation page with mount, media, disk and installer status | Ambiguous or data-bearing disks are preserved. Mismatched installed/media releases use a temporary live session without reusing installed state. Migration from 0.3.x/0.4 requires a fresh 0.5 installation and validated encrypted backup import. |

## Configure manual policy

The **Firewall** group provides dedicated editors for **Filter rules**, **NAT**, **Raw**, **Mangle**, **Address lists**, and **Service ports**, plus **Connections** and **Packet inspection**. The **Compiled rules** control shows the generated nftables output. A full typed JSON policy editor remains available; unknown fields and invalid configurations are rejected.

Use **Network → Interfaces**, **VLANs**, or **Bridges** for physical and logical interface settings, and **System → Web access** for management interfaces, source networks and HTTPS port. **Services → DNS server & client** and **DHCP server** provide the live service editors; **DHCP leases** shows observed leases. DNS/DHCP and inspection changes use their dedicated restart transactions, rather than an ordinary live firewall-policy save.

Manual filter rules use ordered, first-match evaluation. The example policy includes a broad LAN-to-WAN allow rule; place a more specific deny before a matching broad allow. **Add filter rule** provides an **Evaluation position** field, defaulting to position 1, so a new rule can be inserted before the existing allow. The typed editor also exposes the rule array and its order. Automatically generated management safeguards and temporary containment are compiled separately; containment is checked before broad established-connection acceptance.

A browser/API policy change is staged with its expected current revision. Check the result and continued management access, then choose **Confirm connectivity** within **90 seconds**. A timeout or controller restart restores the previous policy with a new revision. New autonomous actions are paused while a policy confirmation is pending. The controller retains the latest 16 prior policy revisions in `policy-history/`, including a candidate rolled back at restart.

### Live configuration paths

Network, DNS/DHCP and inspection changes share a **120-second** connectivity-confirmation window. On the live appliance, this window starts only after the changed network and configured enforcement services are ready within their bounded startup budget. A service restart cannot renew an already offered confirmation window. Reconnect to the effective management address, sign in again if needed, and use the **Confirm connectivity** banner. The independent network monitor restores unconfirmed appliance changes. Lab mode validates and persists these settings without configuring host interfaces or services.

| Change | Supported path |
| --- | --- |
| Manual filtering, NAT, raw/mangle, helper, address-list, and autonomy policy | Browser/API stage and confirm. A live dedicated appliance compiles, checks, and applies its owned nftables tables. |
| Interface names, labels, roles, addresses, DHCP client/server choice and MTU | **Network → Interfaces**, **IP addresses**, or **DHCP clients** stages the validated network configuration. |
| Static routes | **Network → Routes** stages stable interface references and exact owned-route reconciliation. **ARP & IPv6 neighbors** shows bounded read-only kernel observations. |
| VLAN parents/tags, bridge members, port admission and LAN migration | **Network → VLANs** or **Bridges** stages topology and addressing together. Exact static/fallback address transfer moves associated policy and service references; moving VLAN children requires the explicit form option. |
| Management interfaces, source networks and HTTPS port | **System → Web access** uses the same network transaction and confirmation window. |
| DNS listeners, upstreams, cache, TTL and local records; DHCP pools, options and reservations | **Services → DNS server & client** or **DHCP server** validates the candidate and schedules the service restart. DNSSEC enablement requires the observed native build capability and installed trust anchors; the expanded 0.6 profile supplies both. Ordinary live firewall-policy edits to these fields are rejected. |
| IPS enable/disable, interfaces, queue and fail-open behavior | **Firewall → Packet inspection** stages inspection settings through the network transaction. Timeout restores the previous inspection setting too. |
| Provider configuration | **AI providers** saves through the browser/API, guarded by the current state generation. Secrets come from the service environment or a private restored credential file and are passed only to the selected worker. |
| Sensor signatures | **Defense → Detection rules** stages a bounded candidate, validates it in a separate process and activates it explicitly. Running-rule hash, sensor acknowledgement and rollback remain visible. |

## Signed updates and encrypted recovery

In **System → Updates & recovery**, upload an operator-signed `.aegisupd` bundle and stage it. AEGIS verifies its signature, compatibility, monotonic release sequence, payload sizes and hashes before writing the inactive slot. Activating the candidate schedules a restart. GRUB consumes a single trial attempt before starting that slot. The independent monitor confirms a candidate only after observing healthy management, firewall, networking, state and configured services; a failed trial returns to the confirmed slot on the next boot. Kernel hangs before the monitor runs require a reset or an external watchdog.

Configuration export creates a passphrase-encrypted `.aegisbak`. Import first shows a validated summary; staging retains the current configuration, and committing stops state writers before an atomic directory exchange. Credentials, interface settings, TLS material, configured provider secrets and managed detection rules are included. Temporary AI actions are cleared. A failed or unconfirmed restored startup is reverted. The running state volume itself is not encrypted.

The source includes offline signing tools and an explicitly labeled engineering trust key. Provision your own offline signing key and public trust before using an update channel outside the supplied test environment. Release 0.6 uses state compatibility generation 4 and sequence 600. Older updaters reject incompatible generations. No trusted cross-generation update bundle is supplied. Export an encrypted backup, preserve the existing disk, install 0.6 on a separate eligible blank disk, and import through the current validators. Generation-1/2/3 backups remain eligible for typed migration; generation-4 backups require a compatible controller. Operational route ownership lives outside restored configuration and is never imported from another appliance. Attaching a new ISO does not rewrite existing installed A/B slots. See [UPDATES.md](docs/UPDATES.md) for compatibility, formats and trust policy, [CONSOLE-NETWORK-0.4.md](docs/CONSOLE-NETWORK-0.4.md) for current operation, and [DETECTION.md](docs/DETECTION.md) for rule lifecycle limits.

For an offline policy edit, stop the process holding that state directory first. These commands validate and save configuration without changing the current host network:

```bash
./bin/aegis export --state-dir "$PWD/.state" --output policy.local.json
# Edit policy.local.json with your editor.
./bin/aegis check --config policy.local.json
./bin/aegis configure --state-dir "$PWD/.state" --config policy.local.json
./bin/aegis network-plan --state-dir "$PWD/.state"
```

`configure` saves and confirms a new revision for the next controlled startup. `network-plan` prints validated addressing/service records from the effective policy; it does not execute network commands. Automatic appliance startup uses `network-prepare`, managed logical-link application, and `network-effective`. Manage physical and logical interface intent through the **Network** pages and service options through **Services**. Directly editing `state.json` while the service runs is unsupported. An OS writer lock permits one cooperating controller/CLI writer per state directory.

To inspect a standalone example without initializing state:

```bash
./bin/aegis check --config config/example-policy.json
./bin/aegis compile --config config/example-policy.json --output firewall.nft
./bin/aegis compile-dnsmasq --config config/example-policy.json --output dnsmasq.conf
./bin/aegis compile-system-dns --config config/example-policy.json --output system-dns.conf
```

## Autonomy and evidence

The initial mode is **Observe**. See [AI-OPERATIONS.md](docs/AI-OPERATIONS.md) for exact API examples, provider setup, budgets, and recovery.

| Mode | Fixed local playbook | Scheduled model analysis | Operator-requested analysis |
| --- | --- | --- | --- |
| `observe` | Off | Off | May query a configured model; returned actions cannot execute. |
| `assist` | Off | Off | Creates eligible proposals for explicit review and activation. Automatic application is refused. |
| `defend` | On | Off | Operator can request analysis and choose whether an eligible result is applied. |
| `autonomous` | On | On, using the first provider | Same deterministic authorization checks apply. |

The local response loop runs once per second independently of model inference. Its fixed playbook groups fresh, sufficiently severe `suricata` alerts by source IP, destination IP, and authorized zone. At least `max(2, required_evidence_count)` distinct observations are required. It can create a temporary `block_destination` for at most 300 seconds, or the policy's shorter limit, and considers at most eight groups per pass. The same loop also evaluates bounded adaptive responses using corroborated native packet/content findings and receipt-backed operator outcomes. A pending model request does not hold up these responses. Timer intervals are scheduling settings, not worst-case latency guarantees.

The model runs in a separate Linux worker process and returns a constrained proposal. The broker rechecks current revision, mode, freeze state, provider configuration, pending manual changes, allowed zone, exact target, protected addresses, evidence freshness/severity, duration, capacity, and feedback suppression. The allowed actions are:

- **`block_host`:** restrict forwarded traffic to and from one observed host in the authorized zone, together with that host's explicit-proxy input/output paths when UTM is enabled.
- **`block_destination`:** restrict forwarded traffic between one destination IP and the authorized source zone, with corresponding source-scoped proxy restrictions and a fresh containment check before a held inspected object is released. This can affect other hosts in that zone using the same destination.
- **`abstain`:** take no action.

These actions cannot isolate traffic switched directly between peers without traversing the router. They do not modify management access. nftables handles packets independently of model latency; temporary set elements expire in the kernel even if the controller stops. The ICAP object-release check also observes action expiry, but Squid HTTP ACLs require controller reconciliation to remove expired entries and can remain restrictive during an actuator outage. A destination ACL alone does not guarantee teardown of an existing spliced CONNECT tunnel; a host block can interrupt the corresponding client connection through the earlier kernel proxy rules.

Live activation requires qualifying native sensor provenance. API evidence and offline EVE imports retain operator labels and cannot authorize a live action. Pattern learning requires two disjoint confirmed incidents and no retained rejected incident before a response is marked verified; overlapping observations, renamed proposals and positive feedback on rejected proposals cannot manufacture that authority. Each retained pattern has a nonrotating ledger bounded to 64 incidents and 128 observation hashes, while whole patterns remain subject to bounded retention and eviction. Encrypted restore retains learned memory but clears transient evidence and expires historical pending/active proposals.

Scheduled model analysis requires fresh evidence, a changed evidence selection, and at least 60 seconds since the last reserved request. There is one in-flight analysis and a shared rolling budget of 60 reserved model requests per hour. No provider fallback or automatic retry chain is implemented. The full policy and selected evidence are sent to the chosen endpoint; they are not automatically anonymized.

The controller retains up to 512 evidence records, reserving capacity for recent severe observations. Continuous EVE ingestion is enabled with:

```bash
./bin/aegis serve --state-dir "$PWD/.state" --listen 127.0.0.1:8088 \
  --eve-file /absolute/path/to/eve.json
```

That command reads an existing sensor log; it does not launch Suricata. `/api/status` reports EVE polling, file presence, source timestamps, backlog, rejected/limited records, and errors. The appliance supervisor supplies its configured Suricata log path. Sensor data and its source label remain untrusted input, not cryptographic proof of an attack. Version 0.3 adds `telemetry.sensor`; see [SENSOR-HEALTH.md](docs/SENSOR-HEALTH.md) for interval loss, stale samples and source resets.

**Freeze AI actions** blocks new actions and activation; existing restrictions follow the expiry and reconciliation behavior above or explicit withdrawal. A false-positive correction withdraws the selected action and suppresses the same action/target/zone for 24 hours while that feedback is retained. Only the latest 128 feedback records are retained. Corrections, bounded device summaries and native-pattern memory are the implemented learning mechanisms; they do not retrain a model or generate software patches.

## Connect a model provider

Use **AI providers → Add provider** and supply the actual model identifier served by your endpoint. [providers.example.json](config/providers.example.json) contains editable presets; placeholder values must be replaced.

| Protocol | Example base URL | Adapter behavior |
| --- | --- | --- |
| Ollama native | `http://127.0.0.1:11434` | Appends `/api/chat`. Private HTTP requires explicit opt-in. |
| OpenAI / llama.cpp / compatible | `https://api.openai.com/v1` or your server's `/v1` prefix | Appends `/chat/completions`; supports configured token-field and structured-output options. |
| Anthropic Messages | `https://api.anthropic.com/v1` | Appends `/messages`; reads the named API-key environment variable. |
| Gemini GenerateContent | `https://generativelanguage.googleapis.com/v1beta` | Appends the selected model's GenerateContent endpoint; reads the named API-key environment variable. |

HTTPS verifies hostnames and certificates; an operator-supplied private CA is supported. Certificate verification cannot be disabled. Explicit HTTP is limited to loopback/private destinations. Redirects, ambient proxies, URL credentials, and query-string credentials are not used. API-key configuration stores an environment-variable name, not the secret value; the variable must exist when the service starts.

OpenAI-compatible presets can cover additional vendors only when their protocol and authentication match. Native Amazon Bedrock authentication/Converse and automatic Microsoft Entra token refresh are absent. No real vendor account or model judgment is certified by the local protocol-fixture tests.

## Dedicated appliance

[APPLIANCE.md](docs/APPLIANCE.md) documents the build, automatic installation, startup, state layout, certificates and VM workflow.

The source includes a pinned Buildroot external tree:

```bash
./scripts/build-appliance.sh configure
./scripts/build-appliance.sh core
# Optional alternative profile including Suricata:
AEGIS_BUILD_DIR="$PWD/output/buildroot-defense" ./scripts/build-appliance.sh defense
```

`configure` resolves a build configuration; it does not produce a bootable image. A completed `core`/`defense` build produces a BIOS/UEFI installation ISO. The 0.6 immutable profile uses an initramfs bootstrap that checks the selected SquashFS payload digest and mounts the actual OS root read-only. This is distinct from platform Secure Boot. The defense profile still requires reviewed signatures and explicit IPS policy. Consult the validation report for the actual build completion status and exact source/runtime inputs of this delivery.

The optional defense command uses a separate output tree because Buildroot retains files from deselected packages. The wrapper rejects switching profiles in a populated output tree and prevents concurrent builds in the same directory. `make appliance-defense` also uses `output/buildroot-defense` unless `AEGIS_BUILD_DIR` is set explicitly.

### Historical 0.5 installation and launcher examples

The following version-specific examples describe the frozen 0.5 baseline and its completed gates. They do not describe the enlarged 0.6 SquashFS payload or its current disk/RAM requirements; use [IMPLEMENTATION-0.6.md](docs/IMPLEMENTATION-0.6.md) and the delivered image record for those.

The 0.5 engineering ISO used a pinned Debian kernel and an initramfs appliance root. Optical BIOS boot used ISOLINUX; optical UEFI boot used GRUB's `BOOTX64.EFI`. Its unattended installer wrote a GPT disk with an EFI system partition, BIOS boot area, two kernel/initramfs slots and a separate persistent state partition on an eligible blank disk; the installed disk used GRUB for both firmware paths. The Buildroot-base image used the same installer and recovery contract. The 0.5 images extended the exact recorded 0.4 bases. The engineering profile retained its pinned kernel and added a matching bridge metadata module and bridge utility. The source profile rebuilt Linux 6.12.117 and its complete selected module set as `6.12.117-aegis05`, enabling bridge VLAN filtering and nftables bridge support. That rebuild used recorded Debian GCC 14.2/binutils 2.44 tools because the original Buildroot compiler was unavailable; its retained Buildroot userland and bootloaders were not freshly rebuilt. Exact image identities, change audits, and guest results are in [VALIDATION-0.5.md](docs/VALIDATION-0.5.md).

Keep the ISO beside the extracted project folder and run:

```bash
./scripts/run-validation-vm.sh ../aegis-0.5.0-validation-x86_64.iso
```

The launcher creates a disposable 1 GiB raw VM disk at `output/aegis-0.5.0-validation-disk.raw` if that file does not exist, attaches two isolated user-mode NICs, and opens the VGA display. This version-specific default leaves an earlier launcher's disk in place. The appliance installs without keypresses. It uses the LAN DHCP address supplied by QEMU and forwards the web console to **https://127.0.0.1:18443**. Sign in as `admin` / `aegis`; `aegis-console-info` reports the effective address and bootstrap certificate fingerprint. The self-signed certificate requires a trust check. The launcher changes no host interfaces, routes or firewall rules. The software-emulation profile defaults to one virtual CPU with single-thread TCG and 768 MiB RAM. `AEGIS_VCPUS=2`, `4` or `8` selects an explicit alternative; those counts are outside the final single-vCPU guest qualification recorded for this release.

For a diskless disposable boot, set `AEGIS_LIVE=1`. On a physical or other virtual LAN, use **https://192.168.0.1:8443** when no DHCP lease is available, or **https://<assigned-LAN-IP>:8443** when DHCP succeeds. The address is shown at the local console. If fallback mode starts the LAN DHCP server, the default pool is 192.168.0.100–192.168.0.199. When LAN receives a DHCP lease, its own DHCP server remains off.

After installation, the virtual disk boots with the ISO removed. If you explicitly supply an existing installed disk, the launcher tries that disk before the ISO and can boot its older controller. Matching-version optical media can reuse installed state. Different or unverifiable installed release identities trigger a fresh temporary live session without mounting or rewriting the installed state; the UI reports this condition. Release 0.5 uses state compatibility generation 3. No trusted cross-generation in-place update bundle is supplied. Preserve the existing disk, install 0.5 on a separate eligible blank disk, and import an encrypted backup through the current validators. Current QEMU evidence is recorded separately from historical release results. VMware and physical-hardware operation still require qualification. [VMWARE-PILOT.md](docs/VMWARE-PILOT.md) records the deployment profile and the evidence needed from an actual ESXi environment.

## Test and inspect

Run the automated source checks with Rust and Python 3 installed:

```bash
./scripts/test.sh
# Direct Rust suite:
cargo test --locked
```

The Rust suites cover policy/compiler boundaries, network topology validation and rollback, DHCP setting retention, service configuration, broker authorization and recovery, retained evidence, provider protocol/TLS handling, and in-flight inference races. Tests use temporary lab state and synthetic protocol fixtures rather than production traffic or vendor accounts. Real-kernel appliance checks are separate from host unit/integration tests.

The same runner executes the IPv4 announcement and deferred-carrier shell regressions with isolated command/sysfs stubs, plus the bounded passive ARP capture parser tests. These host tests send no packets and change no host interfaces. The native guest suite separately observes the product's actual rollback announcement and successful management recovery.

For the optional DOM suite, run `npm ci --ignore-scripts` and `npm run test:ui` after a debug build. Node.js is a development-only dependency. This runs `tests/browser-smoke-dom.cjs`, `tests/console-m04-dom.cjs`, `tests/core-m05-dom.cjs`, and `tests/security-m06-dom.cjs` against the actual lab service. The last suite covers the country database, QoS, UTM and operational-service console paths. Set `AEGIS_BINARY` to an explicit executable to test a packaged release. The separate browser suites are `tests/browser-smoke.cjs` and `tests/console-m04.cjs`. A DOM pass does not establish mobile geometry, rendered appearance, focus behavior, browser CSP enforcement or HTTP/2 origin handling. The 57-case `tests/http-origin-regression.cjs` harness uses actual verified TLS with HTTP/1.1 and negotiated HTTP/2; [HTTP-ORIGIN-HOTFIX.md](docs/HTTP-ORIGIN-HOTFIX.md) retains its 0.3.1 invocation and recorded results. Consult [IMPLEMENTATION-0.6.md](docs/IMPLEMENTATION-0.6.md) for current implementation boundaries and [VALIDATION-0.5.md](docs/VALIDATION-0.5.md) for the completed frozen-input gates; [VALIDATION-0.4.md](docs/VALIDATION-0.4.md) and [VALIDATION.md](docs/VALIDATION.md) preserve earlier results.

## Remaining release gaps

The 0.6 operational paths include DHCPv6, prefix delegation, dynamic routing, VRRP/conntrack synchronization, authenticated time and TLS audit forwarding. Their implementation and native qualification scopes are recorded separately in [IMPLEMENTATION-0.6.md](docs/IMPLEMENTATION-0.6.md); configuration support alone does not establish reliable failover or compatibility with every upstream network. An external audit receiver must provide its own durable retention.

This release still lacks **fine-grained RBAC, MFA, platform Secure Boot, automatic model-weight training and software-patch generation**. It also lacks a qualified threat-signature subscription, encryption of live credential state at rest, native Bedrock authentication, and automatic provider failover. Signed update payloads and the early SquashFS digest check do not establish a platform verified-boot chain. VRRP and connection-state synchronization do not provide split-brain fencing or replicate all application state.

Management and privileged actuation are separate processes. A compromised web process can still steal credentials or sessions that pass through it and exercise the administrator's permitted operations; separation does not remove that exposure. The inference worker has resource limits but no complete filesystem/syscall/network sandbox. The NFQUEUE sensor retains capabilities. Local hash-linked audit can be rewritten by an attacker controlling the state directory. A trusted clock, qualified sensor/rules/hardware and console recovery remain operational dependencies.

The remaining production gates include independent security review, fuzzing, representative adversarial and real-model qualification, throughput/latency measurement, long-duration load tests, wider storage/power-loss fault coverage, and hardware/hypervisor qualification. The current evidence and exact limits are documented in:

- [APPLIANCE.md](docs/APPLIANCE.md) — image construction and deployment.
- [AI-OPERATIONS.md](docs/AI-OPERATIONS.md) — providers, autonomy, evidence, correction, and API examples.
- [THREAT-MODEL.md](docs/THREAT-MODEL.md) — current trust boundaries and remaining security work.
- [CORE-NETWORK-0.5.md](docs/CORE-NETWORK-0.5.md) — routes, VLAN admission, DNS/DHCP contracts and limits.
- [VALIDATION-0.5.md](docs/VALIDATION-0.5.md) — current artifact identities and qualification.
- [ROUTEROS-ASSESSMENT.md](docs/ROUTEROS-ASSESSMENT.md) — bounded package analysis and design priorities.
- [CONSOLE-NETWORK-0.4.md](docs/CONSOLE-NETWORK-0.4.md) — current console, network, services and persistence operation.
- [VALIDATION-0.4.md](docs/VALIDATION-0.4.md) — 0.4 artifact identities, checks and qualification limits.
- [HTTP-ORIGIN-HOTFIX.md](docs/HTTP-ORIGIN-HOTFIX.md) — focused 0.3.1 evidence and recovery/upgrade guidance.
- [VALIDATION.md](docs/VALIDATION.md) — historical 0.3 results and remaining qualification gaps.

## Source, architecture and licensing

[ARCHITECTURE.md](docs/ARCHITECTURE.md) maps the implemented modules and execution paths. [NEXT-MILESTONES.md](docs/NEXT-MILESTONES.md) defines the pending engineering gates. Original project code uses the Apache-2.0 license; bundled upstream components retain their own licenses. See [LICENSE](LICENSE), [NOTICE](NOTICE), and the image component/source record.
