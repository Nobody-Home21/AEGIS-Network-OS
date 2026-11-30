# Granular firewall predicates, logging and connections

## Granular filtering

The **Firewall > Granular filters** workspace exposes typed match fields including address predicates, connection state/status, TCP flags, packet/byte ranges, masked values, connection/rate limits, mark actions, NFLOG and tracing. It is not a raw kernel scripting editor; every predicate is validated before rules are compiled.

### Example use case: rate-limited telemetry

A bounded telemetry rule might match the `forward` chain, TCP protocol, a monitoring source subnet, numeric destination port, an explicit per-source rate and a log flag. **Use the GUI** to create the exact fields, inspect the pending typed rule object and verify the generated nftables plan. No native CLI `granular add` command exists in UX7.

### Connection tracking

**Firewall > Connections** reads observed conntrack data. The native CLI menu `/ip/firewall/connection print` is supported for read-only status. Connection entries do not create static NAT or policy rules, and a connection count alone does not establish all packets were inspected.

```sh
sudo aegis cli --execute '/ip/firewall/connection print'
sudo aegis cli --execute '/ip/firewall print'
```

### Guardrails and failure modes

- Classifying traffic on marks that belong to SD-WAN or QoS can disrupt policy routing.
- Connection limits without a clear scope can unexpectedly block legitimate bursts.
- Logging/NFLOG at a high rate can overload the appliance; test log volume under peak load.
- An enabled rule without packet-match evidence may reflect a misconfigured chain or inactive traffic path.
- If the sensor is unhealthy, do not assume granular packet rules provide full application-layer malware inspection.

---

**UX7 implementation references:** `src/granular_firewall.rs`, `web/security-ui.js`, `src/policy.rs`.
