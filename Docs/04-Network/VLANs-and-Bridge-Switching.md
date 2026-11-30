# 802.1Q VLANs, bridges and VLAN filtering

## Concepts

A VLAN child interface carries a single 802.1Q VLAN ID on a physical/bond/other eligible parent. A software bridge joins ports in one L2 switching domain. Optional per-port bridge VLAN admission implements **access**, **trunk** and **hybrid** membership. Router-facing bridge VLAN membership is distinct from a port's egress classification. AEGIS does not promise hardware-switch ASIC offload or full QinQ feature parity.

### GUI: add VLAN

1. Go to **Network > VLANs**, select **Add VLAN**.
2. Choose the parent interface from the current inventory, VLAN ID 1-4094, a unique name, correct WAN/LAN role, MTU and whether it should carry an L3 address.
3. Stage and confirm. Test tagged and untagged traffic from the upstream switch.

### GUI: bridge ports

1. Go to **Network > Bridges**, select **Add bridge**.
2. Choose eligible members in compatible roles; verify none has incompatible independent addressing.
3. For bridge VLAN filtering, set each port's admission mode: **access** (PVID, untagged egress), **trunk** (tagged allowlist), or **hybrid** (native PVID plus tagged allowlist).
4. Define the bridge/router PVID or tagged router VLANs where L3 management or forwarding is needed.
5. Stage/confirm and verify that bridge membership, IP path and management remain reachable.

### Bridge VLAN JSON fragment

```json
{
  "ports": [
    {"interface_id":"<ACCESS-ID>","mode":"access","pvid":10,"tagged":[]},
    {"interface_id":"<TRUNK-ID>","mode":"trunk","pvid":null,"tagged":[10,20]},
    {"interface_id":"<HYBRID-ID>","mode":"hybrid","pvid":10,"tagged":[20]}
  ],
  "router":{"pvid":10,"tagged":[20]}
}
```

This is a **fragment** of `NetworkInterface.bridge_vlan`; it is not accepted as a complete `PUT /api/network` request. The validator rejects duplicate memberships, invalid VLAN IDs and conflicts between native/tagged membership. A management bridge/VLAN needs at least one valid live access path.

### CLI coverage

```sh
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/interface bonding print'
```

The native CLI currently **does not implement** `/interface/vlan add` or `/interface/bridge add`. Use GUI or the full validated `PUT /api/network` object. Linux `bridge vlan show` and `ip -d link show` are read-only troubleshooting utilities, not supported persistence paths.

### Failure modes

- VLAN appears in config but no traffic: check parent carrier, switch tagging, allowed VLANs, VLAN ID mismatch and bridge router admission.
- Management disappears: an unconfirmed network transaction must time out or be rolled back from the console.
- Same member in bridge and bond: invalid topology; use a clear hierarchy and transfer the L3 address through a supported workflow.
- Spanning tree assumptions: verify the actual supported STP settings and upstream loop protection; do not assume MSTP or per-port vendor-specific controls.

---

**UX7 implementation references:** `src/bridge_vlan.rs`, `src/network.rs`, `web/app.js`, `docs/CORE-NETWORK-0.5.md`.
