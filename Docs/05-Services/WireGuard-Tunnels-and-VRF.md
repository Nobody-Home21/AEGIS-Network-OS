# WireGuard VPN, IP tunnels and VRF

## WireGuard

AEGIS's `AdvancedConfig.wireguard[]` supports interface name/zone, a **protected private key ID**, listen port, addresses, MTU, peers, and an `enabled` flag. Peer attributes include public key, optional PSK secret ID, endpoint, AllowedIPs, keepalive and optional route installation. **Do not put raw private keys in policy JSON.** Store them through the protected advanced-secret path and reference the key ID.

### Example fragment

```json
{
  "name":"wg-branch","zone":"vpn","private_key_id":"wg-branch-key",
  "listen_port":51820,"addresses":["10.250.0.1/30"],"mtu":1420,
  "peers":[{
    "public_key":"<VALID_WIREGUARD_PUBLIC_KEY>",
    "preshared_key_id":null,
    "endpoint":"198.51.100.10:51820",
    "allowed_ips":["10.20.0.0/16","10.250.0.2/32"],
    "keepalive_seconds":25,"install_routes":true
  }],
  "enabled":true
}
```

This is a fragment. GUI/API validation must accept real key formats and enforce interface/route ownership. Test the remote peer's return routes and firewall allowances.

## Generic IP tunnels

Supported typed tunnel kinds: `gre`, `gretap`, `ipip`, `sit`, `vxlan`. Fields include name, zone, local and remote numeric addresses, parent interface, MTU, optional key, destination port, optional addresses and enabled. The source does not claim full IPsec provisioning or arbitrary tunnel plugins.

Example VXLAN fragment:

```json
{"name":"vxlan100","zone":"vpn","kind":"vxlan", "local":"192.0.2.10", "remote":"198.51.100.10", "parent":"wan0", "mtu":1450, "key":100, "destination_port":4789,"addresses":[],"enabled":true}
```

VXLAN/bridging requires correct underlay MTU, source ACLs and loop prevention. Never expose a tunnel to an untrusted Internet source without explicit authentication/isolation where the protocol lacks it.

## VRF

A VRF fragment has `name`, routing `table`, owned `interfaces` and `enabled`, for example:

```json
{"name":"vrf-guest","table":1301,"interfaces":["guest0"],"enabled":true}
```

Avoid routing table numbers reserved by SD-WAN or other AEGIS owners. Confirm route readback and policy zones after adding an interface to VRF.

## Workflow and CLI boundary

Configure these through **Services > Operational services** (advanced form) or the typed `PUT /api/advanced` full config transaction. `aegis cli` can observe `/system/service print` but does not implement VPN/tunnel creation. Use the same expected revision and confirmation safeguards described in `03-Administration/Transactions-Confirmations-and-Rollback.md`.

---

**UX7 implementation references:** `src/advanced.rs`, `src/server.rs`, `web/security-ui.js`, `src/sdwan.rs`.
