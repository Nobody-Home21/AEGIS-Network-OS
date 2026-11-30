# Typed configuration schema and safe update patterns

## Three major configuration roots

| Root | Source type | API and owner |
|---|---|---|
| General policy | `Policy` (`src/policy.rs`) | `GET/PUT /api/policy`, contains firewall, NAT, AI limits, DNS/DHCP, IPS, Geo, QoS, UTM, operational services |
| Physical/logical network | `NetworkConfig` (`src/network.rs`) | `GET/PUT /api/network`, carries `interfaces`, `management`, static `routes`, `sdwan` |
| Operational service config | `AdvancedConfig` (`src/advanced.rs`) | `GET/PUT /api/advanced`; embedded within current policy for services that need it |

These structs use `serde(deny_unknown_fields)` extensively. Some fields have compatibility `#[serde(default)]` attributes; this does not make arbitrary old schema changes safe. Always inspect the exact source and current API before constructing a full write request.

## Core NetworkConfig example

```json
{
  "schema_version":1,"revision":42,
  "interfaces":[
    {"id":"<STABLE-LAN-ID>","mac":"02:00:00:00:00:01","name":"lan0","label":"LAN","role":"lan","enabled":true,"mtu":1500,"ipv4_mode":"static","addresses":["192.168.50.1/24"],"fallback_address":null,"dhcp_server":true},
    {"id":"<STABLE-WAN-ID>","mac":"02:00:00:00:00:02","name":"wan0","label":"ISP","role":"wan","enabled":true,"mtu":1500,"ipv4_mode":"dhcp","addresses":[],"fallback_address":null,"dhcp_server":false,"dhcp_route_distance":100,"dhcp_use_peer_dns":true}
  ],
  "management":{"interfaces":["<STABLE-LAN-ID>"],"allow_wan":false,"allowed_networks":["192.168.50.0/24"],"https_port":8443},
  "routes":[],"sdwan":{"enabled":false,"lan":[],"uplinks":[]}
}
```

This demonstrates field names but is **not guaranteed importable** without actual discovered interface identities, schema version and runtime constraints. A manually invented MAC as stable ID can be rejected by hardware enrollment. Prefer fetching `GET /api/network` and editing a copy.

## Sample: preserve typed policy fields

```sh
# Uses BASE, CA and TOKEN from 03-Administration/Authenticated-API.md
curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/policy" | jq . > current-policy.json
# Add one validated filter rule and keep all other fields:
jq '.rules += [{"id":"demo-drop","name":"Demo drop",
  "chain":"forward","action":"drop","family":"ip",
  "source":"192.168.50.0/24","destination":"",
  "in_interface":"lan0","out_interface":"wan0", "protocol":"tcp",
  "source_ports":[],"destination_ports":[23],
  "source_port_ranges":[],"destination_port_ranges":[],
  "connection_states":[],"log":false,"enabled":true}]' \
  current-policy.json > next-policy.json
jq -n --slurpfile p next-policy.json \
  '{expected_revision:$p[0].revision, policy:$p[0]}' > policy-request.json
curl -fsS --cacert "$CA" -X PUT \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @policy-request.json "$BASE/api/policy" | jq .
```

**Caution:** do this only in a disposable lab or authorized change window, confirm the returned policy ID and inspect effects. The example creates a drop rule; it is not safe as a production default. Use a private working directory instead of `/tmp` and remove temporary payloads after review.

## Fields and nested types

A compact mechanically extracted field index follows in `10-Reference/Typed-Configuration-Field-Index.md`. It is a navigation aid, **not a JSON Schema** with all value constraints. Read Rust validators for bounds (IP canonicalization, port ranges, CIDR exclusions, module interdependencies), and test the compiled API rather than trusting a hand-edited configuration file.

## Migration rules

UX7 identifies as OS 0.6.6, state generation 4. New optional fields may receive safe defaults when a compatible generation-4 saved state is loaded. Unknown fields or incompatible earlier state generations are **not** silently normalized. Do not use `serde(default)` as justification to auto-migrate unknown schema generations 1-3.

---

**UX7 implementation references:** `src/policy.rs`, `src/network.rs`, `src/advanced.rs`, `src/runtime.rs`, `README-M38-UX6.md`.
