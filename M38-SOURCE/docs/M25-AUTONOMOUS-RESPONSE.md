# AEGIS M25 | Autonomous response

M25 connects the appliance’s local host model to unattended, policy-scoped defensive action. With adaptive learning enabled and native Suricata flow and alert feeds supplying data, the appliance can learn a host’s usual traffic, identify a deviation, correlate corroborating alerts, issue a temporary block and expire it. The local path runs without a configured model provider or an operator reviewing each incident.

## Milestone plan and implementation

| Objective | Implemented behavior |
| --- | --- |
| Automate a learned response | The M24 model compares a minute of flow and destination diversity with at least six observed reference minutes. The M25 controller looks for fresh, severe Suricata alerts from that exact host in the elevated minute. At least two distinct signature IDs and two destinations must be represented, including a pair differing on both. Each additional receipt toward the configured quorum needs a distinct signature/destination pair. |
| Make the action proportional | The response broker can block the exact observed source in an authorized zone for the shorter of 120 seconds and the configured duration. It reuses the protected networks, local interface exclusions, evidence age, feedback suppression and active-action budget. A stable host/minute identifier suppresses repeated decisions while their receipts are retained. |
| Respond without polling delays | Committed evidence wakes the local responder. Notifications coalesce and successful passes have a 200 ms minimum interval. A five-second fallback also evaluates current state. Failed passes back off five seconds. Provider requests run independently. These are scheduler settings. End-to-end response time includes sensor delivery, model maturation, persistence and firewall application. |
| Spend provider capacity on signals | Unattended analysis selects fresh qualifying native events. Routine observations consume no requests on their own. The identity of a batch includes the provider configuration, managed credential revision, policy revision and selected evidence IDs. An isolated-worker deadline permits one retry for an unchanged eligible batch, subject to the 60-second cadence and 60-request hourly budget. Explicit manual analysis retains its existing evidence-selection behavior. |
| Preserve the evidence behind the decision | Each behavioral decision records the host, zone, window time, reference sample count, observed values, thresholds, cited IDS IDs, broker result and configured lifetime. Cross-sensor decisions now reserve space for the actual malware and IDS witnesses even when packet alerts arrive in a burst. Previously recorded groups no longer consume the eight-candidate pass limit ahead of unseen groups. |
| Make operation visible | **Threat intelligence → Autonomous response** shows the active count, mode or pause condition, execution environment and six most recent retained behavioral decisions. Expand a receipt to see its evidence IDs and disposition. **Defense queue** also covers destination, malware, learned-pattern and provider proposals. |

## Deployment behavior

A fresh dedicated-appliance boot and the current loopback lab launcher select autonomous mode when creating a new policy. Reopening a saved policy preserves its selected mode, freeze state and authorized zones. For an existing deployment, **System & policy** contains the autonomy setting. A standalone fresh initialization can select the mode explicitly with `aegis init --autonomous --state-dir PATH`.

On a fresh appliance, provision the native Suricata rules and inspection interfaces and enable inspection. The default IPS policy starts disabled. The host model needs sampled native flows and qualifying native alerts. Short outages, quiet hosts or sparse samples can delay detection. The dashboard shows flow-reader status, inactive hosts and sampling pressure. On live deployments, HTTP-imported observations lack enforcement authority. Additional provider analysis requires an independently configured provider. Anomaly-only windows remain available for investigation.

The shared proposal broker checks pending network changes, configuration restores and appliance update transactions before applying new proposals. The firewall compiler assigns kernel timeouts to temporary address-set elements. The controller subsequently reconciles its action ledger. The source implements both mechanisms. Live kernel behavior is a separate qualification gate.

## Reproduce the checks

From the reconstructed project directory, run the appropriate qualification command.

```bash
./scripts/check-m25.sh --host
./scripts/check-m25.sh --controller
```

Host mode uses Bash, Python 3, Node.js and a C compiler. Controller mode also requires Rust/Cargo, the locked dependencies and a native linker. It runs the Rust test suite, builds the current controller and starts temporary loopback controllers for the M24 and M25 API smoke tests. The M25 smoke test seeds a synthetic learned history in a stopped lab, ingests fresh synthetic alerts through the API and waits for automatic activation and expiry across restart. The project declares Rust 1.88 as its minimum. The retained executable under `bin/` is historical.

## Qualification results from this build host

| Check | Evidence |
| --- | --- |
| Input integrity | The reconstructed M24 baseline matched all 6,504 manifest entries. |
| M25 native decision selector | All 20,480 comparisons matched an independent enumeration over ordered histories with duplicates, different arrival orders and quorums from two through six. Fifteen full-buffer cases tested quorums through 16 with decisive observations at the tail. Six invalid calls were rejected. The selector passed a second run under AddressSanitizer and UndefinedBehaviorSanitizer, with leak detection disabled. |
| Model regression | The production C scorer passed its feature, boundary and rollover checks. The Python replay compared 10,000 minute windows with an independent reference. |
| Operator console | 21 rendered checks passed in an embedded Chromium engine using the production workspace JavaScript and CSS with explicit fixture data. They covered decision expansion, receipt and explanation escaping, freeze and failure states, lab labeling, host filtering, pagination and 390 px and 1,440 px layouts. Node checks covered additional status and backwards-compatibility cases. |
| Broker compatibility replay | A temporary loopback lab received receipts selected by the compiled M25 C code from a synthetic elevated window. The historical AEGIS broker applied the exact host action in simulation, rejected a duplicate and expired the action after restart. A test driver bridged these components during this check. |
| Surrounding regressions | 148 appliance unit tests in 17 suites, 16 Python milestone tests, 26 service-flow cases, all web JavaScript syntax checks and changed shell entry-point syntax checks passed. The 16 Python tests include the model replay counted above. |
| Selector performance | An optimized C build averaged 1.25 microseconds per 512-pair batch in a 100,000-batch run with a quorum of 16 and the decisive pairs at the tail. This measures the in-memory selector on this host. Packet processing, hashing, correlation, disk writes and firewall application are outside the measurement. |
| Full M25 controller and native image | The host checks completed. Controller qualification stopped before Rust compilation because Cargo and rustc were unavailable. QEMU and the required native image inputs were also unavailable. The M25 Rust tests, full authenticated controller/browser flow, appliance boot and live nftables/Suricata enforcement remain unverified. |

## Remaining acceptance criteria

Before a production release, build the locked controller, run its tests and M25 smoke, boot a dedicated image, feed actual sensor traffic, and observe kernel rule installation and expiry across a controller restart. Qualify IPv4 and IPv6, provider deadlines, policy freeze, restore/update interlocks and recovery from failed applies. Measure false containment, missed detections, event-to-enforcement latency and throughput under representative traffic. This source milestone covers autonomous defensive response. Field accuracy and performance against emerging threats remain open.
