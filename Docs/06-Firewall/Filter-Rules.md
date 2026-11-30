# Filter rules, address selection and native CLI examples

## Direct CLI grammar

`/ip/firewall/filter add` accepts `id`, `name`, `chain`, `action`, `family`, `source`, `destination`, `protocol`, `in-interface`, `out-interface`, `dst-port`, `src-port`, `disabled`. Ports are a **single numeric port per option** in this CLI helper; richer arrays/ranges belong to GUI/API.

```sh
# Drop inbound Telnet forwarding:
sudo aegis cli --execute '/ip/firewall/filter add id=deny-telnet chain=forward action=drop protocol=tcp dst-port=23'
# Limit HTTPS management from a trusted subnet only, after checking platform policy:
sudo aegis cli --execute '/ip/firewall/filter add id=mgmt-trusted name="Trusted management" chain=input action=accept family=ip source=192.168.50.0/24 protocol=tcp dst-port=8443'
# Review, confirm, remove:
sudo aegis cli --execute '/ip/firewall/filter print'
sudo aegis cli --execute '/system/policy confirm id=<ID>'
sudo aegis cli --execute '/ip/firewall/filter remove id=deny-telnet'
```

Rules must comply with the full native policy validator and management guards. A single accept rule does not necessarily change the default input policy or expose a listener; verify compiled ordering and resulting access. Do not weaken management restrictions by broadly accepting WAN input.

### Full rule object

```json
{
  "id":"deny-bad-telnet", "name":"Block outbound Telnet",
  "chain":"forward","action":"drop","family":"ip",
  "source":"192.168.50.0/24","destination":"",
  "in_interface":"lan0","out_interface":"wan0",
  "protocol":"tcp","source_ports":[],"destination_ports":[23],
  "source_port_ranges":[],"destination_port_ranges":[],
  "connection_states":[],"log":true,"enabled":true
}
```

Use the GUI to configure log, lists and advanced match conditions or preserve a complete valid rule via `PUT /api/policy` with expected revision. Note that adding a rule with a global ID identical to any NAT ID is rejected by the native CLI helper.

### Troubleshooting

Missing traffic drops: check selected chain, interface naming, rule ordering, disabled flag, wrong family, zone context and whether traffic traverses routed forwarding rather than local input. Test negative paths and review actual compiled nftables rule ownership.

---

**UX7 implementation references:** `src/router_cli.rs`, `src/policy.rs`, `web/app.js`.
