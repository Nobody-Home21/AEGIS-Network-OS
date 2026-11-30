# Example: guest VLAN and isolated Internet access

## Goal

Add VLAN 20 for guest Wi-Fi, give it `192.168.60.0/24` addressing, a DHCP pool and NAT out WAN0 without access to the protected LAN.

### GUI steps

1. **Network > VLANs**: create `guest20` under the managed switch-trunk parent, VLAN ID `20`, LAN role.
2. If bridged, configure the physical trunk tagged allowlist to include VLAN 20 and ensure the bridge/router allows tagged VLAN 20.
3. Set `192.168.60.1/24` on the correct logical L3 guest interface, stage/confirm.
4. **Services > DHCPv4 server**: pool `192.168.60.100-199`, gateway/DNS `.1`, confirm.
5. **Firewall > Filter rules**: allow guest forward to WAN, deny guest to `192.168.50.0/24` and protected management subnets; stage/confirm.
6. **Firewall > NAT**: add guest masquerade for WAN0 (or edit source network on a controlled shared rule), confirm.
7. Test a real VLAN-tagged client for lease, DNS, Internet access and blocked management/LAN lateral movement.

### Sample CLI checks

```sh
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/ip/address print'
sudo aegis cli --execute '/ip/firewall/filter print'
sudo aegis cli --execute '/ip/firewall/nat print'
```

The native CLI cannot create VLAN links or full DHCP pools; use GUI/API. Do not assume the firewall's forward deny automatically prevents L2 switching between ports in the same bridge; bridge VLAN admission must also be configured correctly.

## Acceptance

Guest client gets only VLAN 20, reaches external web with expected source NAT, cannot reach LAN management or enterprise subnets, and isolation survives restart and rollback tests.

---

**UX7 implementation references:** `src/bridge_vlan.rs`, `src/policy.rs`, `web/app.js`.
