# DHCPv4 client: Renew, Release, route distance and peer DNS

The DHCPv4 client is the WAN-side dynamic addressing **client**, not the LAN DHCP **server**. UX7 uses the existing BusyBox `udhcpc` engine with a verified process-owner boundary.

## GUI configuration

1. Go to **Services > DHCPv4 client** (also linked under Network).
2. Select a managed Ethernet/bond/interface configured for DHCP, review status and lease.
3. Set **Route distance** to an integer accepted by the UI (typically `1-65535`) or Auto. Lower Linux metrics are generally preferred; this does not override all policy-routing rules.
4. Toggle **Use peer DNS** to control whether DNS learned from that WAN lease is eligible for the appliance resolver.
5. Save; confirm the staged network transaction and inspect lease/readback.

## Manual actions

- **Renew**: requests a lease renewal; a previously released client can resume.
- **Release**: requests a lease release and suppresses immediate restart/reacquisition until Renew or reboot. It does not permanently delete the interface's configured DHCP mode.
- The controller rejects release of management-critical clients, wrong interface, unknown owned process or incompatible pending network changes.

## API samples

```sh
curl -fsS --cacert "$CA" -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"interface_id":"<WAN-ID>","action":"renew"}' \
  "$BASE/api/network/dhcp-client/action" | jq .
```

```sh
curl -fsS --cacert "$CA" -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"interface_id":"<WAN-ID>","action":"release"}' \
  "$BASE/api/network/dhcp-client/action" | jq .
```

Use a non-management lab WAN for Release tests. A successful response means the command was accepted; **check observed address, route, gateway and DNS after the DHCP exchange**. The native RouterOS-style CLI currently has no `/ip/dhcp-client renew` or `release` verb.

## Full interface config fragment

```json
{
  "ipv4_mode":"dhcp",
  "addresses":[],
  "fallback_address":null,
  "dhcp_route_distance":100,
  "dhcp_use_peer_dns":false
}
```

These fields belong to one `NetworkConfig.interfaces[]` entry and require a complete revisioned network update, not a partial JSON PATCH. Auto route distance is represented by `null`/omitted optional field. After changing ISP MAC override, Renew may be needed to obtain a lease bound to the new identity.

## Problems and diagnostics

| Symptom | Check |
|---|---|
| No new IP after Renew | Cable, VLAN, DHCP server reachability, ISP MAC binding, client state |
| Good lease, no internet | Forwarding, NAT, default route, DNS resolution and WAN upstream |
| Wrong DNS resolver | `dhcp_use_peer_dns`, DNS upstream mode and server/client switches |
| Route loses priority | Route metric and competing static/SD-WAN policy routes |
| Release instantly reappears | Confirm UX5+ code and managed Release state; investigate competing manager |

On dedicated appliances avoid running a second standalone `udhcpc` against the same NIC.

---

**UX7 implementation references:** `src/network.rs`, `appliance/validation/udhcpc.script`, `web/app.js`, `src/server.rs`.
