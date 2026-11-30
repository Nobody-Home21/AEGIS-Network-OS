# Queue shaping, prioritization and QoS

## QoS model

AEGIS uses typed HTB/FQ-CoDel queue structures, ingress via IFB where enabled, DSCP/ECN, classes and validated transmit-queue selection. It reserves distinct packet/connection mark bits from SD-WAN. A QoS policy does not guarantee hardware offload or a fixed line rate.

### GUI setup

1. **Firewall > Queues & QoS**. Enable the QoS master switch.
2. Add a link matching the intended interface and direction (`egress`/`ingress`) with realistic `bandwidth_kbit`.
3. Create classes with `id`, rate, ceiling, priority, burst and FQ-CoDel defaults.
4. Add classification rules for traffic categories (addresses, protocol, ports, DSCP etc.) as supported by the form.
5. Stage/confirm policy and test with real bidirectional load; monitor latency and dropped packets.

### JSON shape example

```json
{
  "interface":"wan0", "direction":"egress", "bandwidth_kbit":50000,
  "default_class":10,
  "classes":[
    {"id":10,"parent":null,"rate_kbit":50000,"ceil_kbit":50000,
     "priority":4,"burst_bytes":65536,"quantum":1514,
     "fq_codel":{"limit_packets":4096,"memory_limit_bytes":4194304,
       "flows":1024,"target_ms":5,"interval_ms":100,"ecn":true},"tx_queue":null}
  ]
}
```

The above is a `QosLink` fragment; add it only within an otherwise valid `Policy.qos` configuration. Unknown/invalid class references and incompatible queue assignments are rejected. Per-rule structure is described in `src/qos.rs`.

### Native CLI

```sh
sudo aegis cli --execute '/queue/simple print'
sudo aegis cli --execute '/queue/simple set enabled=yes'
sudo aegis cli --execute '/system/policy confirm id=<ID>'
```

The direct CLI can only switch the master enable flag, **not create classes or rules**. Use GUI/API for complete configuration.

### Verify

Measure actual WAN uplink capacity and apply shaping below the bottleneck, then test sustained throughput and low-latency applications under saturation. Check FQ-CoDel counters and IFB ownership on the appliance rather than assuming a configured class is active.

---

**UX7 implementation references:** `src/qos.rs`, `web/security-ui.js`, `src/router_cli.rs`.
