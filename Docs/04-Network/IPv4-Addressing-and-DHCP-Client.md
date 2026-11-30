# IPv4 addressing: static, DHCP and fallback

## Modes and normal workflow

Physical and logical AEGIS interfaces can use `ipv4_mode` values such as `static`, `dhcp`, `dhcp_fallback` and `disabled`, subject to validation and device topology. For static mode, `addresses` contains CIDR values. DHCP clients are bound to controlled interfaces; fallback addressing is used when explicitly configured and lease acquisition fails under the relevant conditions.

### GUI: configure a WAN DHCP client

1. **Network > Interfaces** or **Services > DHCPv4 client**.
2. Choose the intended WAN interface. Select DHCP for IPv4 addressing; leave static address list empty unless designing a supported fallback.
3. Decide route distance/metric (`null` = automatic) and **Use peer DNS** (true = consider lease DNS; false = ignore peer DNS).
4. Stage/confirm the network change. Wait for a lease; inspect actual address, router and DNS rather than assuming it succeeded.
5. In **Services > DHCPv4 client**, select **Renew** to ask `udhcpc` for a fresh lease or **Release** to release and pause the client until Renew or reboot.

### GUI: static LAN

Open **Network > Interfaces** or **Network > IP addresses**, assign `192.168.50.1/24` to the LAN in static mode, ensure management is on LAN and validate any DHCP-server pool separately. **Adding an address in the native CLI requires the interface to already be in static mode.**

```sh
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/ip/address print'
sudo aegis cli --execute '/ip/address add interface=<LAN-ID> address=192.168.50.2/24'
sudo aegis cli --execute '/system/network confirm id=<PENDING-ID>'
# Later remove the additional address:
sudo aegis cli --execute '/ip/address remove interface=<LAN-ID> address=192.168.50.2/24'
```

### DHCP client API operations (not native CLI verbs)

```json
{"interface_id":"<WAN-ID>","action":"renew"}
```

Or, to release the lease (NOT for management interfaces):

```json
{"interface_id":"<WAN-ID>","action":"release"}
```

Send one JSON object via authenticated `POST /api/network/dhcp-client/action`. The backend checks managed PID ownership before sending a signal; Release is refused for management-critical clients and while incompatible network transactions are pending. An HTTP 200 from Renew confirms acceptance of the request, **not** a successful subsequent lease.

### Route distance and peer DNS fields

```json
{"dhcp_route_distance":100,"dhcp_use_peer_dns":true}
```

These are fields of a **full** `NetworkInterface` within `NetworkConfig`, not a standalone endpoint. Route distance is translated to a Linux route metric; lower values are preferred. The UI supports setting or clearing the explicit metric; clearing returns to role/ifindex-derived auto metric. Peer DNS controls whether DHCP-learned resolvers enter router DNS selection, not whether the client receives an IP.

### Troubleshooting

- No lease: check carrier, ISP MAC binding, VLAN upstream, DHCP renew/release state and whether another interface owns the protocol.
- Lease exists but no internet: check default route, NAT and firewall forward policy; lease success alone is insufficient.
- Router resolver wrong: verify Use peer DNS and the DNS upstream mode; see `05-Services/DNS-Server-and-Client.md`.
- User releases a lease and sees it return on reboot: release state is intentionally temporary across reboot.

---

**UX7 implementation references:** `src/network.rs`, `appliance/validation/udhcpc.script`, `web/app.js`, `src/server.rs`.
