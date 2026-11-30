# FRR BGP/OSPF and HA service configuration

## Dynamic routing

`AdvancedConfig.routing` contains `enabled`, `router_id`, local autonomous system `local_as`, `bgp` peers, `originate` network list and `ospf` interface descriptors. AEGIS generates validated native FRR configuration; it does not accept arbitrary CLI snippets as router configuration.

### BGP/OSPF example fragments

```json
{
  "enabled":true,
  "router_id":"192.0.2.2",
  "local_as":64512,
  "bgp":[{"address":"198.51.100.1","remote_as":64513,"multihop":0}],
  "originate":["192.0.2.0/24"],
  "ospf":[{"interface":"lan0","area":"0.0.0.0","cost":10,"passive":true,"ipv6":false}]
}
```

This is an **illustrative fragment**; inspect exact peer fields and native validation before staging. Do not announce production prefixes to a real peering partner from an unqualified test appliance.

### GUI workflow

1. Enable routing under **Services > Operational services**; define router ID, AS and peer auth/trust as supported by the GUI.
2. Configure only authorized prefixes in originate filters; inspect effective policy.
3. Stage/confirm; validate actual neighbor state, received/advertised routes and failover behavior.
4. Check that AEGIS-owned static and SD-WAN routes are not overwritten by a foreign manager.

## High availability

The `ha` subtree supports `enabled`, HA interface, VRRP router ID and priority, local/peer, virtual addresses and optional state sync with its own sync interface/local/peer. It uses keepalived/conntrackd family service control; HA does not make storage replicated automatically or guarantee seamless application flows.

```json
{
  "enabled":true,"interface":"lan0","router_id":51,"priority":120,
  "local_address":"192.168.50.2","peer_address":"192.168.50.3",
  "virtual_addresses":["192.168.50.1/24"],
  "state_sync":false,"sync_interface":"","sync_local":"","sync_peer":""
}
```

This is a config fragment; use valid master/backup pair values and test both nodes in isolated networks first. MAC movement, return routes, conntrack sync and upstream switch behavior must be verified independently.

## CLI limitation

`aegis cli` does not implement `/routing/bgp` or `/routing/ospf` add commands. Use Operational services GUI or `PUT /api/advanced` with the complete typed config. Observe through **Services > Service status** and `/system/service print`.

---

**UX7 implementation references:** `src/advanced.rs`, `src/network_routing.rs`, `src/sdwan.rs`.
