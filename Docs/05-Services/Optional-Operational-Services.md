# Operational services: time, DHCP relay, VPN, routing and logging

The **Services > Operational services** page configures the typed `AdvancedConfig` subtree, not a separate arbitrary daemon manager. Supported families include time service (chrony/NTS), DHCP relay, IPv6 RA/DHCPv6/prefix delegation, WireGuard, GRE/GRETAP/IPIP/SIT/VXLAN tunnels, VRFs, FRR BGP/OSPF, keepalived/conntrackd high availability and remote TLS audit forwarding.

### GUI procedure

1. Open **Operational services** and identify the feature panel. Check dependencies and currently owned interface/listener.
2. Define the configuration using the exact fields the editor presents; avoid enabling unrelated optional components.
3. Stage the full advanced-service configuration and confirm changes when required.
4. Verify process state, port ownership, routes and actual peer sessions; a configured peer is not evidence of a connected peer.

### API shape

```json
{
  "expected_revision":42,
  "config": {"time":{},"dhcp_relay":[],"dhcpv6_enabled":false,"router_advertisements_enabled":false,"ipv6":[],"prefix_delegation":[],"wireguard":[],"tunnels":[],"vrfs":[],"routing":{},"ha":{},"logging":{}}
}
```

This is a **shape illustration**, not a valid complete write: replace every object with the **full typed config obtained from `GET /api/advanced`** or trusted existing state, including defaults required by `AdvancedConfig`. `PUT /api/advanced` uses a revision and strict validation. Unknown fields are rejected.

### CLI status

```sh
sudo aegis cli --execute '/system/service print'
sudo aegis cli --execute '/system/health print'
```

The native CLI has **no** `/interface/wireguard add`, `/routing/bgp set` or `/system/ntp` setter. Use GUI/API. See separate chapters for WireGuard/tunnels and HA/dynamic routing examples.

### Time-service example fragment

```json
{
  "enabled":true,
  "servers":[{"host":"time.example.org","nts":true,"use_custom_trust":false}],
  "require_nts":true,
  "serve_networks":[],
  "max_step_seconds":1,
  "trusted_ca_certificates_pem":[]
}
```

Time accuracy is a prerequisite for validating TLS certificates and many signed updates. Configure trusted DNS/upstream routing first, then enable NTS where supported. A lab host process test is not equivalent to verified NTS exchanges on the appliance.

---

**UX7 implementation references:** `src/advanced.rs`, `web/security-ui.js`, `src/server.rs`.
