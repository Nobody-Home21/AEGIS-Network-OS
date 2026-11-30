# IPS/IDS, detection rule sources and sensor health

## Defense stack

AEGIS supports Suricata sensor/IPS management, rule-source validation, staged rule activation and rollback, authenticated evidence ingestion and operator review. The firewall's IPS switch is distinct from a verified running sensor. Inline inspection requires actual NFQUEUE ownership and a healthy process; a configured `ips.enabled=true` by itself proves neither.

### GUI setup

1. **Firewall > Packet inspection**: configure IPS enabled flag, interfaces, NFQUEUE identifier and fail-open preference where allowed.
2. **Defense > Detection rules**: register a trusted source, fetch/upload candidates, review validation and stage activation.
3. Check sensor health, queue/process identity, decoder counters and packet drops. Missing stats should be reported as unavailable rather than zero.
4. Use **Defense > Evidence** to inspect observed alerts and **Defense > Qualification** for nonenforcing tests.

### Minimal inspection JSON

```json
{"enabled":true,"interfaces":["lan0"],"queue_num":0,"fail_open":false}
```

This is an `IpsConfig` object, not a complete `PUT /api/inspection` request. The endpoint requires `{expected_revision,ips}` and returns a staged policy/service result. Ensure that the chosen queue and interfaces are supported by this appliance image.

### CLI switch and observations

```sh
sudo aegis cli --execute '/security/ips print'
sudo aegis cli --execute '/security/ips set enabled=yes'
sudo aegis cli --execute '/system/policy confirm id=<ID>'
sudo aegis cli --execute '/system/health print'
```

The native CLI does not manage rule-source downloads or activate rules; use **Defense > Detection rules** or the authenticated API. Rule-source changes must be validated and staged; do not blindly replace local Suricata files outside AEGIS ownership.

### Failure-policy testing

- Sensor stopped while IPS enabled: check configured fail-open/fail-closed mode and the actual traffic result; do not infer behavior from label alone.
- Repeated NFQUEUE drops: verify CPU/memory, offload compatibility, queue ownership, rule set and throughput load.
- Rule upload failure: inspect format, signature/trust, size and validation output.
- Detection alerts with no action: policy may be in observe mode, evidence may be stale, protected destinations and approval gates may prevent activation.

---

**UX7 implementation references:** `src/detection.rs`, `src/sensor.rs`, `src/policy.rs`, `src/server.rs`, `web/app.js`.
