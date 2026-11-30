# Sensor telemetry health

AEGIS 0.3 reads aggregate Suricata EVE statistics separately from threat evidence.
Statistics do not become alerts, model prompts, or firewall actions. The reader
retains a small transient snapshot; polling does not write health records to the
persistent configuration on every interval.

Operational Suricata output uses aggregate statistics every ten seconds, with
`totals: yes`, `threads: no`, and `deltas: no`. Zero-valued counters must remain
enabled. AEGIS computes its own deltas across accepted observations. Per-thread
logs and delta-only logs do not satisfy this input contract.

## What the status means

The snapshot has a separate assessment for observation freshness and an
observation of the available loss counters.

| `assessment` | Meaning |
| --- | --- |
| `unknown` | The file can be read, but no valid aggregate statistics establish an observation. |
| `baseline` | One valid sample exists in the current source epoch. There is no counter interval yet. |
| `fresh` | At least two valid samples form an interval, the latest source and receive times are recent, and no listed degradation condition is present. This does not establish detection coverage. |
| `degraded` | The latest observations include increasing loss/error/gap counters, an unread backlog, rejected records since the last valid stats sample, invalid stats, or a clock anomaly. |
| `stale` | The source sample, its receipt, or the reader heartbeat is more than 35 seconds old. |
| `unavailable` | The file is absent or could not be read safely. |

The caller must also consider whether inspection is enabled and the independent
sensor process/queue status. An intentionally disabled sensor can have no EVE
file. A readable or freshly updated file does not prove that a sensor is running,
has attached to the intended queue, or detects threats correctly.

`loss_observation` describes the last accepted counter interval:

| Value | Meaning |
| --- | --- |
| `unknown` | No comparable loss counter exists. This includes a zero-valued first sample without a prior interval. |
| `historical` | A counter without a prior comparable value reports nonzero cumulative loss, but the time of that loss is not known. |
| `detected` | At least one available loss counter increased within the recorded interval. |
| `none_in_window` | At least one available loss counter is comparable, and none of the comparable loss counters increased. Unavailable counters remain unknown. |

Freshness remains separate: a stale snapshot can retain a historical observation
of loss in its last interval. Neither `fresh` nor `none_in_window` means that every
packet was inspected or that the network is safe.

## Counters and timestamps

Each counter has an optional cumulative total and an optional delta. An absent
counter is serialized as `null`, never zero. A usable aggregate sample requires
`stats.uptime` and `stats.decoder.pkts`. Supported counters are:

| Snapshot field | Suricata aggregate field |
| --- | --- |
| `capture_kernel_packets` | `stats.capture.kernel_packets` |
| `capture_kernel_drops` | `stats.capture.kernel_drops` |
| `capture_kernel_ifdrops` | `stats.capture.kernel_ifdrops` |
| `capture_errors` | `stats.capture.errors` |
| `decoder_packets` | `stats.decoder.pkts` |
| `decoder_bytes` | `stats.decoder.bytes` |
| `tcp_reassembly_gaps` | `stats.tcp.reassembly_gap` |
| `ips_nfq_errors` | `stats.ips.drop_reason.nfq_error` |

The loss observation uses the two capture drop fields and the NFQ error field.
Increasing capture errors or TCP reassembly gaps also degrade the assessment,
but they are not added to a packet-loss count. These counters can overlap and
their meanings depend on the capture mode. No universal loss percentage is
calculated. The independent kernel queue observations, when available, remain
separate from the EVE-reported values.

The snapshot records the last accepted source time, local receipt time, source
age, receipt age, interval length, sensor uptime, and a SHA-256 digest of the
accepted stats record. The digest identifies observed bytes; it does not
authenticate the writer or prove that the reported counters are correct.

Exact duplicate samples do not refresh receipt time or erase the previous loss
interval. Older timestamps, conflicting records at the same source time, and
timestamps more than five seconds in the future are rejected. A stopped reader
cannot keep a stored snapshot fresh: the API refreshes its age assessment when
returning status, even without another poll.

## Rotation, restarts, and reset handling

Each detected continuity break starts a new process-local source epoch. Deltas
are cleared, and two accepted samples are needed to establish a new interval.
Breaks include file replacement, observed truncation, a changed cursor anchor,
file disappearance/reopening, a counter decrease, decreasing uptime, a changed
estimated engine start time, and local clock regression.

The reader compares the file's device/inode identity and keeps a bounded
64-byte anchor before its cursor. This catches a copy-truncate that regrows past
the previous offset when those bytes change. It is not a cryptographic guarantee
against arbitrary rewriting: a writer that recreates identical checked bytes
can evade that particular signal. Uptime, source-time, and counter continuity
checks provide additional evidence, not independent writer authentication.

Partial lines are discarded when a cursor or file epoch changes. On Unix, the
reader opens the final path with `O_NOFOLLOW` and `O_NONBLOCK`, then verifies the
opened descriptor is a regular file. A symlink cannot redirect the read, and a
FIFO cannot block the polling task while waiting for a writer. The configured
parent directory still belongs to the trusted appliance configuration.

## Resource and error bounds

Each poll consumes at most 128 KiB of new file data, plus at most 64 bytes for
the cursor check. A line is limited to 64 KiB and JSON nesting to 32 levels.
Oversized lines are discarded through their next newline without accumulating
their remaining bytes. At most 64 evidence records are returned per poll;
severe alerts remain preferred when that batch saturates. Stats do not consume
an evidence slot.

Known counters must be unsigned integers. Negative, fractional, string, null,
array, and object values are rejected. Unknown Suricata counter fields are
ignored. Status retains cumulative rejected-record, rejected-stats,
out-of-order, duplicate, and evidence-limit counts, with fixed problem labels.
It does not retain entire malformed records or arbitrary error strings from
their contents.

## Integration and validation

`EveTail::poll()` retains its existing `(events, rejected_count)` contract.
`EveTail::health(now)` returns `SensorHealthSnapshot`. A retained snapshot must
call `refresh(now)` before serialization. `poll_at(now)` provides an explicit
clock for deterministic tests.

`tests/telemetry_health.rs` exercises freshness, old/repeated/future samples,
unsupported counters, resets, rotation, copy-truncate regrowth, malformed input,
bounded recovery, and unsafe file types. The release validation report records
which tests and native sensor scenarios actually ran; unit coverage alone does
not establish production packet-loss detection or hardware behavior.

## Primary references

- [Suricata EVE statistics configuration](https://docs.suricata.io/en/suricata-8.0.7/output/eve/eve-json-output.html#stats)
- [Suricata statistics and capture-mode differences](https://docs.suricata.io/en/suricata-8.0.7/performance/statistics.html)
- [Suricata EVE field index](https://docs.suricata.io/en/suricata-8.0.7/_generated/eve-index.html)
