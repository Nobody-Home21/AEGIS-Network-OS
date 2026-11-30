# Synthetic offline detection corpus

These 14 deterministic PCAP files contain only harmless HTTP and DNS traffic
between benchmark-range addresses. They are replayed from disk; the harness
does not transmit traffic or open a live network interface.

Five cases are benign or close negative controls. Nine contain one or two
reviewed markers. The cases exercise URI/header/DNS selection, TCP segmentation,
out-of-order delivery, URI normalization and case handling. None contains an
exploit or represents a qualified real-world attack corpus.

The three signatures in `synthetic.rules` use SIDs 9901001–9901003. They are test
signatures and are never installed as an appliance's production ruleset.
`manifest.json` pins every PCAP, the rules and the offline configuration by
SHA-256, with the expected signature set and exact input packet count per case.

From the project root, run:

```sh
python3 scripts/replay-detection.py \
  --engine /usr/bin/suricata \
  --output output/detection-replay.json
```

The harness checks the actual engine identity, signature set, exit status,
bounded execution and final aggregate packet accounting. It reports both
case-level and signature-level confusion counts. An engine or accounting error
fails the case even when its observed alert set happens to match. Successful
results establish regression behavior for this corpus only; they do not
establish attack recall, operational false-positive rates, inline drop verdicts,
throughput or autonomous mitigation quality.

The helper supports an explicit ELF loader and library directories when testing
the unmodified source-image engine outside its appliance. The report pins the
engine executable digest; library/build provenance remains a separate record.

To reproduce the fixtures exactly:

```sh
python3 scripts/replay-detection.py \
  --generate-fixtures tests/detection-replay-fixtures
```

Rule content and packet payloads were authored specifically for this regression
corpus and carry the project's Apache-2.0 license.
