# Static routes and neighbor observations

## Routes

AEGIS persists typed IPv4/IPv6 routes with stable ID, destination, interface ID, optional gateway, metric, route kind and optional on-link flag. Supported route kinds include `unicast`, `blackhole`, `unreachable` and `prohibit`. Its route reconciler owns only routes it installed, with an explicit ownership journal; it should not sweep all manually installed kernel routes.

### GUI procedure

1. **Network > Routes** > Add route.
2. Select IPv4/IPv6 destination (CIDR), optional next-hop gateway, outgoing stable interface ID, metric and route type.
3. Stage/confirm network change; check `ip route` and observed route state.
4. Test a destination behind the new route in both directions, especially if forwarding/NAT/firewall policies need adjustment.

Example route fragment:

```json
{
  "id":"branch-v4", "enabled":true,
  "destination":"10.20.0.0/16", "interface_id":"<LAN-ID>",
  "gateway":"192.168.50.2", "metric":25,
  "kind":"unicast", "onlink":false
}
```

`interface_id` is the native stable ID, not necessarily the displayed Linux name. This is one `NetworkConfig.routes[]` item; do not send it as a standalone API body.

### CLI status

```sh
sudo aegis cli --execute '/ip/route print'
sudo aegis cli --execute '/ipv6/route print'
```

The native CLI supports **printing** routes only. There is no `/ip/route add`/`remove` branch in `src/router_cli.rs`. Route writes use the GUI or the staged `PUT /api/network` full-object update.

## ARP and IPv6 neighbors

Use **Network > ARP & IPv6 neighbors** for observed neighbor tables. These are ephemeral kernel observations, not configured static addresses. A neighbor entry may be stale or incomplete; do not assume its presence means the host is reachable.

```sh
ip neigh show                 # read-only Linux observation
ip -6 neigh show
```

Neighbor entries and routes belong to separate layers. A correct ARP entry does not prove a forwarding rule permits traffic. A valid default route does not prove ISP DHCP, DNS or upstream connectivity.

---

**UX7 implementation references:** `src/network_routing.rs`, `src/network.rs`, `src/router_cli.rs`, `web/app.js`.
