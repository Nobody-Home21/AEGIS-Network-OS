# DHCPv4 server, pools, leases and reservations

## Design

AEGIS uses typed dnsmasq DHCPv4 pools and an independent `dhcpv4_enabled` master switch. Disabling the master retains saved pool/reservation configuration so it can be safely reenabled later. DHCP client and server roles cannot be casually mixed on the same interface; choose explicit LAN ownership.

### GUI: create a pool

1. Assign the intended LAN interface a **static address** first (e.g. `192.168.50.1/24`).
2. Open **Services > DHCPv4 server**, create or edit the LAN pool.
3. Set range `192.168.50.100` through `192.168.50.199`, lease duration, gateway `192.168.50.1`, and DNS server(s) such as `192.168.50.1`.
4. Optionally configure domain name, up to four NTP servers, and classless routes.
5. Ensure the DHCPv4 master switch is enabled, stage/confirm, then renew a **client** lease on an isolated test network.
6. Open **Services > DHCPv4 leases** to inspect current observations; use reservations to fix known MAC->IP assignments.

### Pool JSON example

```json
{
  "interface":"lan0",
  "start":"192.168.50.100",
  "end":"192.168.50.199",
  "lease_seconds":43200,
  "gateway":"192.168.50.1",
  "dns_servers":["192.168.50.1"],
  "domain_name":"home.arpa",
  "ntp_servers":["192.168.50.2"],
  "classless_routes":[
    {"destination":"10.20.0.0/16","gateway":"192.168.50.2"}
  ]
}
```

### Reservation example

```json
{"interface":"lan0","mac":"02:00:00:00:50:10","address":"192.168.50.10","hostname":"printer01"}
```

Use real unique client MACs and addresses that do not conflict with the pool, gateway or other statics. Option 121 classless routes are client advertisements, **not routes installed on AEGIS**. An explicit default classless route can override option-3 behavior on clients supporting RFC 3442.

### CLI and API

`aegis cli` supports `'/system/service print'` and `'/ip/dns print'` for observation; it does not implement DHCP-server pool mutations. GUI edits or authenticated `PUT /api/services` are supported. The JSON body must contain **all required keys**:

```json
{
  "expected_revision":42,
  "dns":{"...":"FULL EXISTING DnsConfig FROM GET /api/policy"},
  "dhcpv4_enabled":true,
  "dhcp":[{"...":"FULL VALID DhcpPool"}],
  "dhcp_reservations":[]
}
```

The above uses **pseudocode placeholders**; it is *not* directly executable JSON. Fetch `GET /api/policy` to obtain the real typed `dns`, `dhcp`, reservations and current policy revision; change only the necessary fields, then stage and confirm via actual response. Do not send an incomplete DNS object while changing DHCP.

### Verification / troubleshooting

- Confirm DHCP traffic reaches the LAN VLAN and no second server is serving the same subnet.
- A lease in a persisted file can be historical, not proof of an active daemon. Compare service status and current time.
- If client receives wrong DNS, inspect pool `dns_servers` and router DNS switch separately.
- If client gets an address but cannot route, inspect gateway, firewall forwarding and NAT.

---

**UX7 implementation references:** `src/policy.rs`, `src/services.rs`, `src/server.rs`, `web/app.js`.
