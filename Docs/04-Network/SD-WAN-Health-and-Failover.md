# SD-WAN: uplinks, weighting, health, IPv6 and continuity limits

## Implemented model

Native SD-WAN uses typed multi-uplink policy, independent WAN health probes, per-uplink route tables and connection-affine marking. The configured LAN names specify eligible forwarded traffic. It does **not** add an independent accept hook that bypasses the AEGIS firewall. New traffic may select a healthy uplink according to the policy; established NAT sessions bound to the failed public WAN are **not transparently moved** to another ISP's public IP.

### Requirements

- At least two eligible dedicated static WANs for the multi-WAN editor, each with IP/prefix, numeric on-link gateway and probe endpoints.
- Clear LAN and management interface role assignment; do not use the management LAN as a WAN.
- Distinct table ownership and mark identity; no conflicting routing software adopting AEGIS tables.
- Two or more independent TCP probe endpoints per IPv4 WAN (check exact validator on the build).
- NAT/filter rules for LAN outbound to each configured uplink.

### GUI workflow

1. **Network > SD-WAN**, review eligible interfaces and observed WAN health.
2. Enable SD-WAN; select LAN and two WANs.
3. For each WAN, set configured `source4`, `gateway4`, route-table ID, relative weight and probe hosts/ports.
4. For IPv6, opt into dual-stack only after every WAN has its own valid IPv6 path and independent probes.
5. Stage the native network transaction, verify both route tables and session selection, then confirm.
6. Simulate WAN loss by disabling upstream connectivity in a disposable network. Validate *new* session reachability and restoration after health recovers.

### Configuration fragment

```json
{
  "enabled":true,
  "lan":["lan0"],
  "uplinks":[
    {"name":"wan0","device":"wan0","source4":"198.51.100.2/24","gateway4":"198.51.100.1","table":2100,"weight":3,"probes4":[{"host":"1.1.1.1","port":443},{"host":"9.9.9.9","port":443}]},
    {"name":"wan1","device":"wan1","source4":"203.0.113.2/24","gateway4":"203.0.113.1","table":2101,"weight":1,"probes4":[{"host":"1.0.0.1","port":443},{"host":"149.112.112.112","port":443}]}
  ]
}
```

This is `NetworkConfig.sdwan`, **not** a complete API body; real WAN source IPs must match the corresponding configured interface and gateways. API `PUT /api/network` still requires the whole config and revision.

### CLI

```sh
sudo aegis cli --execute '/routing/sdwan print'
sudo aegis cli --execute '/routing/sdwan set enabled=yes'
sudo aegis cli --execute '/system/network confirm id=<PENDING-ID>'
```

The CLI setter only exposes `enabled` and `ipv6-enabled`. It cannot construct the uplink array, probe list or overlay anchor. Those require GUI/API.

### Failover versus load balancing

The first-time wizard's "Fail-over" profile uses 100:1 weighted selection. **It is not a strict active/passive zero-traffic standby design**; do not guarantee standby is idle while the primary is healthy. For consistent public-IP egress continuity, the source includes an optional managed WireGuard **egress anchor** concept; it requires a separately functioning stable remote endpoint and independent qualification, not just a checkbox.

### Onsite validation

Record per-WAN health, probe reachability, route tables, new connection traffic, session stickiness and what happens to long-lived sessions when each WAN fails. Test both IPv4 and IPv6 if enabled. A successful test in a single uplink VM is not sufficient qualification for dual ISP continuity.

---

**UX7 implementation references:** `src/sdwan.rs`, `src/sdwan_routes.rs`, `src/sdwan_dualstack.rs`, `web/sdwan-ui.js`, `web/quickstart.js`.
