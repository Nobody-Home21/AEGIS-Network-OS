# Behavior intelligence, learning and provider qualification

## Behavioral intelligence

AEGIS's behavioral subsystem measures host traffic rate and peer diversity over bounded time windows, identifies anomalous patterns and presents them in **Workspace > Threat intelligence**. Results are tied to observed telemetry; no model or missing data is represented as unavailable, not a fabricated neutral score.

## Model and detection evaluation

**Defense > Qualification** evaluates labeled synthetic cases or supplied responses without writing live evidence or modifying the firewall. Supported native offline commands:

```sh
aegis qualification-corpus --config /secure/policy.json --output /tmp/corpus.json
aegis qualification-replay --config /secure/policy.json \
  --corpus /tmp/corpus.json --observations /tmp/observed.json \
  --output /tmp/report.json
```

The exact corpus/observations schema is validated. **Reference** answers and model provider responses answer different questions: a reference run checks evaluation logic, while a real provider run checks model behavior under the current configuration. Neither proves zero false positives on live traffic.

### GUI procedure

1. In Qualification, review current report, provider fingerprint, number of evaluated cases and failure details.
2. Choose **Run reference check** or **Evaluate a provider**, with a configured provider and correct credential.
3. For a slow run, check cancellation and progress. Download the report and evaluated corpus for audit.
4. Compare metrics to a baseline; examine false positives, false negatives, invalid responses and task-specific coverage.
5. Before enabling autonomous response, repeat tests using representative, approved local traffic and verify protected-target policies.

### Limits

The source does not claim a self-improving foundation model, independent internet browsing for models, or unbounded authority. Real model API endpoints can change without warning; retain manually entered model IDs and rerun connection tests after provider configuration changes.

---

**UX7 implementation references:** `src/behavior.rs`, `src/qualification.rs`, `src/ai.rs`, `web/behavior-ui.js`.
