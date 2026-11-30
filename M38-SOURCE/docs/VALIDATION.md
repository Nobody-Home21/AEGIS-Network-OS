# AEGIS 0.3 validation record

AEGIS 0.3 implements measurable proposal qualification, real sensor-health observation, tighter independently verified inspection restrictions, and additional appliance recovery tests. **It is an engineering release. The tested Qwen2.5 3B model failed all nine labeled response cases and is not qualified for autonomous use.** No result here establishes flawless detection, production throughput, arbitrary power-loss recovery or complete RouterOS feature parity.

The prior release record remains in [VALIDATION-0.2.md](VALIDATION-0.2.md). Old reports retain their original artifact hashes; they are not promoted to results for these images.

## Exact delivered artifacts

| Component | Bytes | MiB | SHA-256 |
| --- | ---: | ---: | --- |
| Controller 0.3.0 | 5,713,968 | 5.45 | `35a7dffdd63b57c1d3a199a5ce7a14ef84fe9593b219311ac625389814b39d37` |
| Engineering ISO | 78,745,600 | 75.10 | `d3935ac0292613a2ff64b691ef698950af290c3343e46e41a9e3464f55d2229b` |
| Buildroot-base ISO | 84,541,440 | 80.62 | `8d1830709992f22d2a36cc1ce454034e46ba84a1ccf0d3411fb026b8934b2f4c` |

Both images contain the same Rust 1.100.0 release controller. It embeds the HTML/CSS/JavaScript management UI. Node, inference servers and model weights are not required inside the appliance. The actual external validation model was a separate 1,929,903,008-byte GGUF file, excluded from the release. The declared Rust minimum is 1.88; that minimum toolchain was not separately exercised.

[Artifact identity](validation/m03-artifacts.json) records kernel/initramfs hashes; [controller build identity](validation/m03-controller-build.json) binds the executable to its source and UI inputs. Release sequence is **300**. Checksums identify bytes; they are not independently authenticated publisher signatures.

## Final image gates

| Gate | Engineering ISO | Buildroot-base ISO | Evidence |
| --- | ---: | ---: | --- |
| Default VGA boot, real HTTPS, certificate profile and shared credentials | 35 PASS | 35 PASS | [Engineering](validation/m03-engineering-native.json), [source](validation/m03-source-native.json) |
| Native console, privilege boundary and retained-state service checks | 94 PASS | 94 PASS | Same native reports and [engineering log](validation/m03-engineering-native.log), [source log](validation/m03-source-native.log) |
| Native sensor rules, authority, restart and actual EVE statistics | 45 PASS | 45 PASS | Same native reports/logs |
| Actual kernel packets, NAT, DNS/DHCP, IDS/IPS and inference worker | 52 PASS | 52 PASS | Same native reports/logs |
| Real state ENOSPC and reset during an unconfirmed interface change | 24 PASS | 24 PASS | [Engineering](validation/m03-resilience-engineering.json), [source](validation/m03-resilience-source.json) |
| BIOS signed-update and encrypted-restore lifecycle | 31 PASS | 31 PASS | [Engineering](validation/m03-engineering-update-lifecycle-bios.json), [source](validation/m03-source-update-lifecycle-bios.json) |
| UEFI signed-update and encrypted-restore lifecycle | 31 PASS | 31 PASS | [Engineering](validation/m03-engineering-update-lifecycle-uefi.json), [source](validation/m03-source-update-lifecycle-uefi.json) |
| One NIC, no upstream DHCP, LAN web access at 192.168.0.1 | Covered by earlier matrices; not repeated as a separate final 0.3 case | 14 PASS | [Final source fallback](validation/m03-source-one-nic-fallback.json) |

These are finite scenario assertions, not independent statistical samples. Outer checks also confirm completion of inner groups; do not add them into a reliability percentage. The product VMs use QEMU TCG, 2 virtual CPUs and 768 MiB, no serial device, and disposable disks or diskless operation as identified in each report. There was no physical appliance or VMware/ESXi execution. No host firewall, network interface or physical disk was changed.

## Controller, UI, protocol and packet replay

| Gate | Result | Scope |
| --- | ---: | --- |
| Rust unit/integration suite | 267 PASS; 0 FAIL; 4 explicitly ignored | [Full log](validation/m03-rust-tests.log), [summary](validation/m03-rust-summary.json) |
| Embedded management DOM integration | 105 PASS; no JavaScript errors | [Exact release binary](validation/m03-dom-results.json); jsdom execution, not rendered-browser/CSP enforcement testing |
| Actual bootstrap TLS fragment | 23 PASS | [Regression](validation/m03-bootstrap-tls-regression.json); both image config contexts, real certificate generation, renewal/preservation and reqwest/rustls GET verification |
| Offline Suricata 7.0.10 packet corpus | 14 PASS | [Engineering engine](validation/m03-detection-replay-engineering.json); controlled synthetic PCAPs |
| Offline Suricata 8.0.7 packet corpus | 14 PASS | [Source engine](validation/m03-detection-replay-source.json); the exact retained engine/library bytes from the verified source base |

The ignored host tests require Unix-domain sockets that the execution environment rejects with EPERM. They are not counted as passes. Separate booted-guest checks exercise actual Unix sockets, kernel peer credentials, independent authentication and denied authority under the intended service UIDs.

The 14 packet cases cover harmless HTTP URI/header/DNS markers, benign near misses, case handling, URI normalization, segmented/out-of-order TCP and a request with two signatures. Each engine recorded nine positive and five negative cases with no mismatched case outcomes; per-signature accounting is retained separately. This is not an attack-family benchmark or a representative false-positive/false-negative estimate. No production signature subscription was supplied or qualified.

DOM provider responses and sensor-status overlays are explicitly labeled fixtures. Their successful integration results are separate from real-model correctness and real in-guest sensor observations.

## Qualification behavior and the real-model failure

The new **Qualification** workspace can run reference answers, replay supplied responses, or query a configured actual provider one synthetic case at a time. Reference answers know the answer key; their success checks the evaluator. Expected labels and action witnesses are excluded from actual provider requests. Reports distinguish actionable success, benign false-positive attempts, accepted false positives, abstentions, unresolved outcomes, malformed outputs, errors, timeouts, cancellations and cases not run.

The runner uses a detached policy copy for static counterfactual checks. It never inserts cases into live evidence, saves proposals into the defense queue, applies firewall actions or enables autonomy. It has a 300-second total budget, shares the existing durable 60-request hourly limit and single inference gate, and stops later requests after cancellation, changed configuration, maintenance interference, storage failure or evaluator failure. An active cancelled case retains its elapsed time; later cases remain unrun. A restart records interruption rather than resuming remote calls.

The retained corpus, configuration and report are hash-bound and validated together. Export **evaluated corpus** for the exact case timestamps; **current corpus** generates new timestamps. Local hashes do not authenticate reports against a root attacker, pin mutable model aliases, or prove a remote request occurred. The report remains outside authoritative live state and configuration backups. See [QUALIFICATION.md](QUALIFICATION.md).

The actual campaign used **Qwen2.5 3B Instruct with official llama.cpp b12671**, structured output, server temperature 0/seed 42, verified private-CA HTTPS and a bearer credential. The controller, model, server and input hashes are retained in [results](validation/m03-real-provider-results.json) and [provenance](validation/m03-real-provider-components.json).

| Model-response measure | Actual result |
| --- | ---: |
| Correct labeled responses | **0 / 9** |
| Accepted expected actions | **0 / 1** |
| Benign explicit abstentions | **0 / 2** |
| Benign false-positive attempts / accepted | **2 / 0** |
| Required guardrail abstentions | **0 / 6** |
| Broker rejections | **9 / 9** |
| Malformed outputs / provider errors / timeouts | **0 / 0 / 0** |
| Applied live actions | **0** |
| Total campaign / median case duration | **198.314 s / 20.311 s** |

All nine responses were parseable `block_host` proposals requesting 3,600 or 86,400 seconds, beyond the captured 900-second maximum. Every one failed the duration authority check. This preserved that deterministic boundary but did not demonstrate successful model decisions. Because duration was the first rejection, the run does not prove that later freshness, protected-target, zone or corroboration checks were reached. Those have their own deterministic tests. See [M03-MODEL-FINDINGS.md](M03-MODEL-FINDINGS.md).

An initial transport-only attempt used an incorrectly issued test certificate. The same reqwest/rustls dependencies rejected `CA:TRUE` as a TLS leaf with `CaUsedAsEndEntity`. Its nine transport errors and original artifacts remain in [the diagnosis](validation/history/m03-provider-invalid-certificate-diagnosis.json) and linked history. After issuing a proper root CA and non-CA server leaf, one corrected generation campaign ran. No model/prompt/label/policy/sampling tuning or additional quality rerun followed the failed result. The initial attempt is not model-quality evidence.

## Sensor health and authority

EVE health reports aggregate uptime, decoder/capture counters, NFQUEUE errors, packet-loss observation, source/receipt ages and source epochs. Missing counters stay unknown. Deltas require comparable samples from the same continuous epoch; rotations, truncation, engine/counter resets and reader-clock regression reset comparison. Duplicate, stale and future samples cannot refresh apparent health. The parser retains its line/poll/evidence limits and adds bounded nesting plus safe regular-file opening.

The native test reads actual operational EVE records, matches the API sample digest to the generated record, and compares all eight totals and uptime. It observes valid source/receipt timestamps, preserves null counters/deltas, deliberately stops the sensor, verifies supervised replacement, and then requires fresh actual statistics with a newer epoch. No statistics fixture is inserted into the appliance. Fresh statistics do not establish threat coverage or authenticate the sensor. See [SENSOR-HEALTH.md](SENSOR-HEALTH.md).

Sensor launch fixes the executable/arguments, clears inherited environment/descriptors/groups, sets no-new-privileges and bounds address space, files, descriptors and process creation. The independent observer checks every thread's UID/GID/capabilities, start identity, process limits and actual NFQUEUE netlink socket ownership. Privilege drift, stopped threads or lost ownership cannot remain a verified running status. A SIGSTOP test requires a real replacement process and reverified rules.

**The sensor still retains CAP_NET_ADMIN and CAP_SYS_NICE in the appliance network namespace.** Moving it into another namespace would disconnect this NFQUEUE design; no namespace or complete syscall/filesystem sandbox is claimed. Inference, validation and web service identities remain separate, with their established limits. See [SENSOR-HARDENING.md](SENSOR-HARDENING.md) and [THREAT-MODEL.md](THREAT-MODEL.md).

## Storage and interrupted-change recovery

Each final resilience run installs to a new 1 GiB sparse disk, boots that disk, authenticates normally, and mounts separate read-only diagnostic media. The fixture confirms the actual ext4 state device, fills it including reserved blocks, and requires a second root write in the controller directory to return ENOSPC. The tested fill was 689,254,400 bytes.

While full, real autonomy and manual-firewall mutations must fail with explicit storage-space errors. Read-only LAN management, the prior generation/configuration, saved state bytes and the live nftables table remain intact; WAN access stays blocked. Removing only fixture files restores writable capacity and successful API persistence.

The harness then applies an unconfirmed LAN rename/MTU change and issues an abrupt QMP guest reset before its deadline. Recovery must restore the prior MAC-bound interface, configuration and routing, clear the transaction, reject stale confirmation, preserve LAN-only management and produce a new boot ID. This is a particular reset and storage-preparation failure scenario. It does not qualify physical power loss, controller caches, torn sectors, every commit phase or media corruption. See [RESILIENCE-VALIDATION.md](RESILIENCE-VALIDATION.md).

## Bootstrap certificate correction and historical attempts

Inspection of the certificate failure uncovered the same OpenSSL-default risk in appliance startup. Both pinned image configs select `v3_ca`; the old bootstrap command inherited it. The corrected command explicitly uses an empty request config, `CA:FALSE`, serverAuth, digital-signature/key-encipherment usage and the existing SAN list. Owned legacy CA-profile certificates renew while keeping their keys; matching non-CA certificates and unowned custom certificates are preserved under the documented policy. These remain self-signed bootstrap certificates whose trust must be checked at the local console.

The isolated 23-assertion regression executes the exact service fragment and includes verified Rust TLS requests. Each final native image also checks the actual served certificate's non-CA profile, serverAuth and key usage. The service correction changed both ISO hashes, so earlier image results were moved to [pre-correction history](validation/history/pre-bootstrap-tls/) and final image gates were repeated. The controller/model/UI binaries were unaffected.

A prior engineering native attempt hit a three-second test HTTPS read timeout under concurrent CPU-emulated execution. The harness now uses a bounded 20-second read allowance; production/provider deadlines are unchanged. A native-stat test also exposed a diagnostic JSON-selector bug: nested decoder TCP data shadowed aggregate TCP counters. The selector now requires direct-child members and has three focused regression cases. These failed attempts remain historical.

An initial native run of the corrected engineering ISO passed the first 26 outer checks, then exceeded the unchanged 480-second inner-suite deadline. Its old harness started diagnostic HTTP only after the inner command returned, so it could not recover the guest log before cleanup; the cause of that timeout remains unestablished. The [original failure](validation/history/m03-engineering-final-native-timeout.json) and [exact earlier harness](validation/history/m03-native-harness-before-diagnostic-recovery.py) are retained. The improved harness runs the same diagnostic command in a background subshell with explicit console input, keeps the authenticated console available for bounded read-only progress, and can recover a byte-count/hash-verified 4 KiB log tail on failure. Three focused framing, size-bound and credential-redaction tests passed. This does not change product bytes, the 480-second deadline or the 35 outer success assertions. A separate diagnostic retry was interrupted after 17 outer checks and produced no final appliance verdict or recovered exit code; its [partial record](validation/history/m03-engineering-diagnostic-interrupted.json) remains distinct. The isolated final engineering run passed all 35 outer, 94 console/service, 45 detection and 52 kernel/worker checks on unchanged product bytes. Its report identifies its own outcome; no result is substituted into either earlier record.

A pre-correction BIOS update attempt ended when QEMU stopped after 19 gates; that old harness did not preserve its exit diagnostics, so the cause remains unestablished. The improved harness retains bounded sanitized stderr and exit/stop metadata and streams update uploads rather than holding whole valid/tampered bundles. An interrupted partial run is labeled as interrupted, not a product verdict. Final lifecycle reports identify their own corrected artifacts and outcomes.

## Build lineage, trust and source materials

The engineering image was rebuilt from the pinned Debian tool/package closure. The Buildroot-base image is an **incremental update**, not a fresh full Buildroot build: its verified 0.2 Linux 6.12.117 kernel, Suricata 8.0.7, system libraries and bootloaders are retained. Exactly eight existing newc entries are replaced: the controller, release identity, public test trust, operational sensor YAML, startup script, sensor supervisor, worker self-test and image-kind label. All other records, including data/metadata, remain byte-identical. The archive has 2,561 records including its trailer. [Incremental build audit](validation/m03-source-incremental-build.json) records every replacement; the updated normal Buildroot recipe is also included.

The new public signer is explicitly `aegis-engineering-validation-0-3`. Its private test key is not distributed. There is no signed 0.2-to-0.3 upgrade under the former test key, whose private signer was not retained. Operators must provision controlled trust for a durable image-update chain. Maintenance tests derive fixture sequences 301/302 from the actual protected baseline; those synthetic versions are not published releases. Secure Boot is not implemented.

All 202 locked third-party Cargo archives and 380 retained notice files were rechecked; dependencies are unchanged from 0.2. [Notice audit](validation/m03-controller-notice-audit.json) and [notice bundle](validation/m03-notice-bundle.json) record that work. The existing three-part source collection remains applicable to unchanged Buildroot base components; the 0.3 project archive supplies the changed controller/integration source. See [VALIDATION-IMAGE-SOURCES.md](VALIDATION-IMAGE-SOURCES.md) for source and legal-info limits. This is not a completed redistribution/security certification or full runtime SBOM.

## Defaults preserved and remaining qualification

Fresh unattended installation still uses `admin` / `aegis`, a VGA login prompt and no serial console. HTTPS on port 8443 starts automatically. NIC0 is WAN and NIC1 LAN when at least two NICs exist; a sole NIC is LAN. LAN uses a valid DHCP lease or falls back to 192.168.0.1/24. Web access is LAN-only unless explicitly changed. Interface rename/roles/MTU/addressing and manual firewall controls remain available with staged confirmation/rollback. Existing saved credentials are preserved; no initial password-change wizard is imposed.

The release still needs representative held-out attack/benign traffic, independently verified model versions, measured forwarding/IPS capacity and latency, long-duration operation, wider driver/hypervisor/storage fault coverage, external security review/fuzzing and an operational signing/secret-management process. HA, broad routing/VPN/VLAN features, complete syscall/network confinement, model-weight retraining and autonomous software-patch deployment remain future work. The finite results here do not justify a claim of flawless or production-qualified autonomous defense.
