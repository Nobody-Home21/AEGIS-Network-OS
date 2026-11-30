# AEGIS M35 - Full-tree source integrity and surgical security audit

**Audit date:** 2026-11-27  
**Parent release:** the user-provided `AEGIS-M34-Complete-Source.zip`, SHA-256 `1c7e87b2c8272d4ea007d8f64581ddd16bf8c93c28cb716d2c41cc16dfaf1759`.  
**Release category:** repaired and non-destructively source-tested; **not production hardware-qualified**.

## Scope and verification standard

1. Checked the uploaded source ZIP with ZIP CRC integrity testing; reconstructed the M22-M34 tree using its own reconstruction script, verified the original M28 6,534-path SHA-256 manifest, and compared the fresh reconstruction with the inherited M34 source tree.
2. Read and SHA-256-hashed every readable regular file in the reconstructed tree. The baseline scanner processed **6,579 files** (6,478 UTF-8 files and 101 binary files) covering approximately **2,195,052 UTF-8 lines**. Of those, approximately **94,695 text lines** were classified as active source, **34,933 as tests**, and **2,038,746 as historical/external test/validation artifacts**. These are mechanical inventory counts, not human-reviewed proof of correctness.
3. Performed AST parsing of active/test Python and JSON, shell syntax of 62 shell files, and Node JavaScript syntax of 21 files. The scan checks for merge conflicts, private key markers, shell evaluation, TLS-verification bypass, and destructive nft flush indicators. Suspected matches were manually classified against their context.
4. Reviewed the principal M34 anchor rendering, egress health, AI operator, deployment copy, network announcement, and affected tests in depth. Used GCC syntax and warning checks, Clang static analysis on C components, AddressSanitizer/UndefinedBehaviorSanitizer for two C test modules, and source/UI regressions. **This is not a claim that an individual manually understood or proved every one of the 2.2 million lines.**

## Confirmed defects and repairs

| Priority | Finding | Surgical repair | Verification |
|---|---|---|---|
| Critical | External WireGuard anchor's firewall and SNAT rules matched the **anchor's local tunnel address** instead of AEGIS's distinct **peer tunnel source address**, potentially dropping all actual client forwarding. | Require explicit `peer_ipv4` and `peer_ipv6`, reject equality with local addresses and invalid ranges, match the peer addresses on FORWARD, SNAT, and health-port gates; update deployment instructions. | M35 rendered-rule/validation tests; M34 contract regressions. **Kernel nft -c remains unrun.** |
| High | AI cloud request used the default urllib redirect handler, potentially forwarding authorization headers or API keys to a redirected origin. | Explicitly reject provider redirects through a custom redirect handler and HTTPS opener; preserve certificate verification. Apply identical change to the deployed operator copy. | Unit rejection of 301/302/303/307/308 and local HTTP redirect trap verifies no second request. |
| High | Anchor health Python file generated as root-owned mode 0600 was unreadable to the systemd `DynamicUser=yes` service. | Generate source as mode 0644, document directory/search permissions and service-file installation. | CLI generation actually checks mode 0644; runtime service startup remains untested. |
| Medium | AI audit assumed a single `os.write` completed the entire hash-chain record; a short write could leave a truncated chain. | Loop until the record is fully written, fsync, and only then commit the chain sequence and hash. On write/fsync failure, poison the audit instance and refuse further writes. | Inject short writes and fsync failure; verify chain reload and fail-closed behavior. |
| Medium | Anchor output generation could attempt unsafe reuse of an existing output path. | Refuse existing directories, files, and symlinks; create a fresh mode-0700 output directory. | CLI overwrite and symlink tests. |
| Test reliability | A simulated multi-interface ARP fixture's five-second harness deadline could expire under a loaded shared runner despite successful bounded guest behavior. | Raise **test harness subprocess** deadline to 15 seconds; no appliance failover or management timeout was relaxed. | 15 network announcement tests pass after adjustment. |

### Source changes

See `docs/M35-CHANGE-MANIFEST.json` for changed and added paths with original and replacement SHA-256 hashes. This file is generated after the final code/test edits; it deliberately excludes its own self-referential hash.

## Test evidence

| Check | Outcome | Notes |
|---|---|---|
| Parent M29-M34 suite | **129 passing** | Source Python and web/Node tests, includes reconstructed source verification. |
| M35 surgical regressions | **9 passing** | Peer source/NAT, service output, redirect/exfiltration, output path, audit short write and fsync poisoning. |
| Combined focused suite | **138 passing** | `sh scripts/m35-sanity.sh`. |
| Expanded Node tests | **23 passing** | `node --test tests/*.test.cjs`; overlaps focused UI suite; not additive. |
| Network announcement suite | **15 passing** | After changing test-only process timeout. |
| Additional Python source/test gates | **20 passing** | M23 and M24 source tests plus qualify-source. |
| Appliance validation scripts | **8 scripts passed** | ARP observation, resolver, service readiness, squid support, installer SSH, namespace, IPv6 probe, core image. |
| Bash/sh and JS syntax | **62 shell and 21 JavaScript files** | All checked successfully by available interpreters. |
| C syntax and Clang analyzer | **Passed on examined C modules** | `autonomy.c`, `behavior_model.c`, `nic_features.c` and associated modules; not a full cross-compiled appliance. |
| C sanitizer tests | **2 exercised modules passed** | AddressSanitizer + UndefinedBehaviorSanitizer on `nic_features_m28.c` and `behavior_model_test.c`. |
| Original ZIP, reconstruction, manifest | **Passed** | Reconstructed directly from user-provided archive. |
| Full native Rust build/tests | **Not performed** | `rustc` and `cargo` unavailable; no proof of successful full-platform compilation. |
| nftables `nft -c` + live packet dataplane | **Not performed** | `nft` not installed and no qualifying kernel/network environment. |
| Physical multi-WAN, switch/LACP, IPv6 PD, tunnel/HA and session continuity | **Not performed** | No redundant physical ISPs, managed switch, anchor and multi-appliance lab. |
| Sustained throughput, latency, NIC hardware offloading qualification | **Not performed** | No hardware DUT or traffic generators. |
| Entire unattended QEMU/Buildroot ISO pipeline | **Not completed** | Some offline checks passed; one broader script exceeded the runner budget before completion. |

## Scanner signal triage

- TLS validation disabled within **disposable QEMU test bootstrap only**, where the code temporarily learns a self-signed guest certificate and then validates using the explicit pinned test trust anchor and IP SAN. No production TLS-bypass change is accepted.
- Private-key BEGIN/END strings in `src/ssh.rs` are programmatic OpenSSH serialization strings, not embedded private-key secrets. Archived fixtures contain artificial/private test keys; audit their distribution policy separately.
- A `flush ruleset` literal in native Rust occurs in a test assertion ensuring global nft flush is absent, not a general appliance firewall-wipe action.
- Machine-readable scan results contain security signals, not automatic exploitability findings; absence of a pattern is not proof of security.

## Remaining release blocks

**Do not apply the generated anchor rules to production without review and `nft -c`, live forwarding, upstream health and host-firewall coexistence tests.** The anchor is designed for a dedicated gateway, and the source requires a separately authenticated WireGuard tunnel and static public IPs. The new `peer_ipv4` and `peer_ipv6` schema fields are a deliberate compatibility change: old M34 JSON configs must be updated. SSH/HTTP/AI token material should remain outside the repository and root-only at runtime.

**Do not declare 100% session continuity:** stable external IPv4/IPv6 at an egress anchor can preserve established flows across a WAN underlay switch if the tunnel, conntrack and remote endpoints retain state and the outage fits the application's recovery budget. No implementation can guarantee survival of every TCP/QUIC session through arbitrary outages, endpoint resets or anchor failures.

Run `sh scripts/m35-sanity.sh` for non-destructive checks. Once the appliance has a Rust toolchain, nft, WireGuard, `iperf3` and dual WAN interfaces, run `sh scripts/m35-sanity.sh --strict`, the M34 lab qualification runbook, packet captures, WAN yank/failback tests and multi-day load tests. The strict check exits as blocked when dependencies are missing; no test is silently marked passed.

**Audit conclusion:** The repaired tree closes substantiated M34/M32 security and correctness gaps and improves source-level confidence. The tree is an **audited development release**, not an independently validated production appliance or an assurance that every possible bug has been eliminated.
