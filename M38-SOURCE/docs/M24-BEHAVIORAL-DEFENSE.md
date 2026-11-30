# AEGIS M24 · Behavioral threat intelligence

**Release status.** M24 is a complete source milestone for Linux. Its host model and operator workspace were exercised separately. The Rust controller, live enforcement and native image still require qualification. The retained executable under `bin/` and historical test receipts belong to earlier milestones.

## Operator workflow

1. Build the reconstructed source with Rust/Cargo, a C compiler, a linker and the dependencies pinned in `Cargo.lock`. The project declares Rust 1.88 as its minimum. Earlier source builds used Rust 1.100.0.
2. Run `./scripts/run-lab.sh` from the Linux project directory. The launcher builds M24 and opens the lab service on loopback at port 8088. It prints the access instructions. An explicit `AEGIS_BIN` selects the operator's own executable.
3. Open **Threat intelligence**. Hosts start in **Learning**. Select a host to inspect the one-minute observation, the eight earlier minutes, each feature’s median and review threshold, and retained flows from that host and minute. A dot marks a missing history minute. The page reports inactive hosts and skipped samples separately.
4. For an elevated host, inspect the destination, timestamp, summary and evidence ID. Broader destination activity can be legitimate during a backup, software deployment or network inventory. Use **Defense queue** to review active restrictions and proposals. **Analyze fresh evidence** submits the appliance’s eligible evidence to the configured provider. It uses the appliance-wide selection, even when a host is selected on screen.
5. On the appliance, the flow source requires a running Suricata sensor with inspection enabled. **Defense → Learning** controls adaptive learning. A laboratory can instead supply timestamped Suricata EVE records through the existing `AEGIS_EVE_FILE` option. A fresh empty lab displays a waiting state.

## What drives the decision

The local model maintains ten one-minute buckets for each of up to 256 IPv4 or IPv6 source addresses. Each bucket has two 128-bit occupancy sketches. The first receives a hash of a flow record’s evidence ID. The second receives a hash of its destination address. Repeated identical IDs or destinations set the same bits. Different values can collide. The counters describe diversity in sampled telemetry and saturate at 128.

For each feature, the model computes the upper median and median absolute deviation of populated reference minutes. At least six of the preceding eight minutes must contain observations. The review threshold equals the median plus the greatest of the median, six times the absolute deviation statistic, and a fixed floor. The floors are 12 occupied slots for flow records and six for peers. Either feature may raise a finding. The previous completed minute stays visible through the next minute if it was elevated and the current one is still quiet. Old or future observations cannot train the current profile.

When the provider budget is limited, high-severity eligible evidence comes first. Native flow records from an elevated host and minute are next, ahead of ordinary low-severity traffic. Each provider hint binds the observed values, medians and thresholds to a selected flow evidence ID. The worker accepts up to 16 hints. The live broker independently checks the original evidence and current policy before temporary local containment. Anomaly scores supply zero additional votes for blocking.

This milestone adds a small online statistical model. Provider-based reasoning, operator-confirmed signature patterns and the existing evidence-based mitigation broker remain distinct. There is no estimate of malware probability, field precision or recall. Quiet attacks, saturated sketches, persistent behavior shifts and telemetry that never reaches the sensor can evade this detector.

## Load and recovery

The native sensor writes flow JSON separately from its alert and statistics stream. Every two seconds, the controller reads up to 128 KiB from each input. The primary input takes the first slots in the 64-record transaction. Flow sampling uses the spare slots, skips old backlog and discards a partial record when it seeks forward. Sampling counters cover skipped bytes and excluded parsed records since process start. File rotation, upstream collection gaps and unread data in a rotated file can cause additional loss. The flow supervisor retains one previous segment and reopens the current log after the 2 MiB rotation threshold. The existing 8 MiB per-file process limit still applies.

A new source can replace a profile idle for ten minutes when all 256 slots are occupied. If every slot is recent, the model increments its capacity counter and preserves the active baselines. The console refreshes its threat workspace from status and evidence snapshots and labels failed refreshes with the last observation time.

Learning occurs after the evidence transaction commits. At most once every 30 seconds of new flow arrivals, the controller atomically checkpoints its bounded model in a private file under the controller state directory. On restart it checks size, shape, age, generation and a digest of a retained native flow. A rejected or missing checkpoint starts fresh learning. A failed checkpoint write leaves the model in memory and appears in the console. The learned cache is disposable and kept outside the authoritative state and encrypted configuration archive. Historical builds can still read the original state schema.

The production web frontend also serves the existing service-flow asset. Both router implementations now expose every script referenced by the console.

## Validation commands

From the reconstructed source directory, run:

```sh
./scripts/check-m24.sh --host
./scripts/check-m24.sh --controller
```

The host mode requires a C compiler, Python 3, Node.js and Bash. Controller mode also runs the complete locked Cargo test suite, builds M24 and exercises its compiled lab API, assets, duplicate ingestion and checkpoint restart. The full-browser smoke script is `tests/behavior-browser-lab.py`. It uses a disposable lab controller for authentication and explicit UI fixtures for M24 readings. A native packet test must separately exercise an installed appliance, a working Suricata rule set, alert delivery under flow load, log rotation and local containment expiry.

## Recorded checks from this assembly

| Check | Result |
| --- | --- |
| Supplied M23 source | All 6,493 original paths, file modes and SHA-256 values matched before editing. |
| Native model | Built with GCC, strict C11 warnings, and combined AddressSanitizer and undefined-behavior instrumentation. Replay, distinct features, threshold boundaries, late input, missing minutes, saturation, and rollover passed. LeakSanitizer was disabled because the host disallows its process inspection. The scorer allocates no heap memory. |
| Independent replay | 10,000 consecutive synthetic minute windows matched a set-based Python reference for state, selected minute, flags, occupancy, median, threshold and sample count. |
| Rendered workspace | 15 checks passed in an embedded Chromium engine against the M24 workspace module, its source CSS and explicit fixture data. Covered both feature plots, evidence escaping, IPv6 selection, filters, pagination, stale/paused/missing states, recovery, and layouts at 390 and 1,440 pixels. |
| Surrounding source | 148 tests in 17 appliance unit suites, 14 inherited M23 checks, seven source-qualification unit tests, 26 service-flow regression cases, and all four web JavaScript syntax checks passed. The asset parity check passed on both Rust routers. |
| Scorer microbenchmark | In one optimized run on this build host, 4,000,000 pre-hashed updates averaged 3.40 ns each. Scoring 256 in-memory rings averaged 35.35 μs across 4,000 batches. Each host’s raw ring occupies 400 bytes. These measurements exclude parsing, hashing, Rust orchestration, storage, networking and packet inspection. |

**Open release gates.** This host lacked Cargo/rustc, QEMU and the native qualification images. The Rust integration tests and compiled M24 lab smoke therefore remain unrun. The modern standalone Chromium executable was unavailable for the full authenticated browser suite. The TLS bootstrap and SquashFS ownership harnesses also require separate native build fixtures. Field detection accuracy, production traffic throughput, hardware failover, BIOS/UEFI boot, rollback, legacy backup restoration and live nftables/Suricata behavior have not been measured for M24. M23’s documented large Geo backup limit remains applicable.
