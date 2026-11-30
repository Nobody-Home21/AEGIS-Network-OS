# IPv6 addresses, routes and WAN considerations

## IPv6 source capabilities

AEGIS supports typed IPv6 addresses, read-only observed routes, configured IPv6 static routes, IPv6 RA/DHCPv6 services and optional dual-stack SD-WAN. These are separate mechanisms; enabling an IPv6 server does not automatically configure all ISP connectivity or firewall permissions.

### GUI

Use **Network > IP addresses** for IPv6 addresses, **Network > Routes** for static IPv6 routes, **Services > DHCPv6 server** for RA/DHCPv6 and **Network > SD-WAN** for optional dual-stack WAN steering. Verify RA advertisements and prefix delegation from a client on the actual LAN.

### CLI directly supported

```sh
sudo aegis cli --execute '/ipv6/address print'
sudo aegis cli --execute '/ipv6/address add interface=<LAN-ID> address=2001:db8:50::1/64'
sudo aegis cli --execute '/ipv6/route print'
sudo aegis cli --execute '/routing/sdwan set ipv6-enabled=yes'
```

The CLI **does not** implement `/ipv6/route add` or setting an IPv6 DHCPv6 pool; configure these via the GUI/API. The `ipv6/address add` helper requires static-mode interface semantics; it does not bypass the network validator.

### Static IPv6 route full-object example

The `NetworkConfig.routes` array uses the same `StaticRoute` schema for IPv4/IPv6. An illustrative IPv6 route object is:

```json
{"id":"corp-v6","enabled":true,"destination":"2001:db8:100::/48", "interface_id":"<LAN-ID>","gateway":"2001:db8:50::2","metric":50,"kind":"unicast","onlink":false}
```

The gateway must be valid and appropriately on-link for the interface. Stage and confirm using the network API. For a blackhole route, use a validated non-forwarding `kind`, and do not supply incompatible gateway fields.

### Dual-stack SD-WAN restrictions

IPv6 SD-WAN requires independent IPv6 WAN addressing, on-link/link-local IPv6 gateways, distinct numeric TCP probe endpoints, and validated route table ownership. The controller rejects ambiguous or partial v6 configuration. Direct WAN failover does **not** preserve ordinary public-source TCP sessions across ISP address changes.

### Validation

```sh
ip -6 addr show            # read-only Linux diagnostic
ip -6 route show           # read-only
sudo aegis cli --execute '/ipv6/route print'
```

Use real IPv6 connectivity checks from a LAN host. A global address on an interface is not evidence that remote IPv6 routes and return paths work.

---

**UX7 implementation references:** `src/network.rs`, `src/network_routing.rs`, `src/sdwan.rs`, `src/advanced.rs`.
