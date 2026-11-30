# Audit log, remote logging, time synchronization and evidence

## Audit trail

**System > Audit trail** displays ordered events with timestamps, sequence and hash-chain fragments. A hash-chain is evidence of stored ordering, not independent proof that a failed disk has no lost records. Preserve source logs and signed build/backup records for forensic investigations.

### GUI steps

1. Inspect recent configuration saves, policy/network confirmations, AI provider edits, credential-vault writes, update and restore activity.
2. Correlate event time with current appliance time, provider requests and service restarts.
3. Export evidence with organizational retention and privacy controls. Avoid copying secret credential fields into tickets.
4. If an audit store write fails and the actuator blocks further writes, investigate storage and restore paths instead of disabling audit enforcement.

### CLI

```sh
sudo aegis cli --execute '/system/log print'
sudo aegis cli --execute '/system/health print'
```

### Remote logging

`AdvancedConfig.logging` supports a remote host, port, TLS switch, server name and explicit trusted public CA certificates. Config is made through **Services > Operational services** / `PUT /api/advanced`. Validate remote endpoint certificate and reachability before enabling TLS forwarding.

```json
{"enabled":true,"host":"log.example.internal","port":6514,
 "tls":true,"server_name":"log.example.internal",
 "trusted_ca_certificates_pem":[]}
```

This is a fragment; system root trust may be sufficient for a publicly trusted server, while a private collector may need a specifically approved enterprise root.

### Time synchronization

Operational services also provides chrony/NTS configuration. Accurate time matters for provider TLS, update-signature freshness, audit ordering, certificate expiry and access logs. Do not use time-service success as proof of all external networking; validate NTS/TLS from the actual appliance.

---

**UX7 implementation references:** `src/runtime.rs`, `src/advanced.rs`, `src/server.rs`, `web/app.js`.
