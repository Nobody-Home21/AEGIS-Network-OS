# NAT, masquerade, SNAT, DNAT and redirect

## Modes

AEGIS's native NAT model includes `masquerade`, `snat`, `dnat`, and `redirect`. Masquerade is typical for a dynamically addressed WAN; SNAT uses a designated source address; DNAT forwards an inbound destination to an internal host. NAT is not an allow rule: forwarding and management policy must separately permit the traffic.

### Simple outbound WAN masquerade (native CLI)

```sh
sudo aegis cli --execute '/ip/firewall/nat add id=masq-lan kind=masquerade source=192.168.50.0/24 out-interface=wan0'
sudo aegis cli --execute '/system/policy confirm id=<POLICY-ID>'
sudo aegis cli --execute '/ip/firewall/nat print'
```

### Port forwarding example

Forwarding a public TCP port requires both a DNAT rule **and** an explicit protective forward-filter rule scoped to the intended destination. Example CLI NAT only:

```sh
sudo aegis cli --execute '/ip/firewall/nat add id=web-dnat kind=dnat protocol=tcp in-interface=wan0 dst-port=8444 to-address=192.168.50.20 to-port=443'
# Separately build a restrictive forward allow in the GUI; review source restrictions.
sudo aegis cli --execute '/system/policy confirm id=<POLICY-ID>'
```

Verify the native policy validator accepts the chosen combination and that no unexpected rule shadowing occurs. Test only on an isolated test WAN first. Do not expose an administrative HTTPS service to the whole internet unless deliberately reviewed.

### NAT JSON example

```json
{
  "id":"masq-primary","kind":"masquerade",
  "source":"192.168.50.0/24","destination":"",
  "in_interface":"","out_interface":"wan0",
  "protocol":"any","destination_port":null,
  "to_address":"","to_port":null,"enabled":true
}
```

NAT entries are part of the `Policy.nat[]` list. Full JSON mutation is a revisioned `PUT /api/policy` followed by **policy** confirmation. The CLI's `out-interface` argument takes a configured interface name, not a stable ID.

### Diagnosing NAT

Compare outbound source IP with the intended uplink; check forwarding accept, route, connection tracking and WAN carrier. Some client-to-public-IP tests also need hairpin behavior, which should not be assumed merely because a DNAT rule exists.

---

**UX7 implementation references:** `src/policy.rs`, `src/router_cli.rs`, `web/app.js`.
