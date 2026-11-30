# IPv6 DHCPv6, router advertisements and prefix delegation

## Independent IPv6 services

AEGIS has independent settings for **DHCPv6 server** and **router advertisements (RA)**; enabling DHCPv4 does not enable DHCPv6, and disabling DHCPv6 need not remove RA. The operational services config also supports upstream prefix-delegation intent and mapped downstream subnets.

### GUI procedure

1. In **Services > DHCPv6 server**, inspect separate DHCPv6 and router-advertisement master switches.
2. Select a LAN interface and choose `slaac`, `stateless` or `stateful` mode, lease duration, RA interval, router lifetime and optional IPv6 DNS servers.
3. If using ISP prefix delegation, configure it under **Services > Operational services**, specifying upstream, IAID and downstream prefix assignments.
4. Stage and confirm the relevant services transaction, then inspect real client IPv6 address, RA and delegated prefix state.

### JSON fragments

```json
{
  "dhcpv6_enabled":true,
  "router_advertisements_enabled":true,
  "ipv6":[{
    "interface":"lan0", "mode":"stateful", "lease_seconds":86400,
    "ra_interval":300, "router_lifetime":1800,
    "dns_servers":["2001:db8:50::1"], "enabled":true
  }],
  "prefix_delegation":[{
    "uplink":"wan0", "iaid":1, "enabled":true,
    "downstream":[{"interface":"lan0","subnet_id":1,"prefix_length":64}]
  }]
}
```

This is a fragment of `AdvancedConfig`, not a complete network/policy/API payload. Check validator constraints for RA timing and delegated prefixes; not every arbitrary prefix combination is accepted.

### CLI

```sh
sudo aegis cli --execute '/ipv6/address print'
sudo aegis cli --execute '/system/service print'
# Offline policy compiler, on a separate engineering host:
aegis compile-dhcpv6 --config /secure/policy.json --output /tmp/dhcpv6.conf
```

The native CLI does not have a `/ipv6/dhcp-server set` or `/ipv6/nd` command. Use GUI or authenticated `PUT /api/advanced` with `{expected_revision,config}` for operational IPv6 settings. Static IPv6 addresses and forwarding rules are separate configurations.

### Common failure causes

RA disabled on an otherwise correct pool; client expects SLAAC but server uses stateful addressing; no global IPv6 WAN route; missing ISP delegated prefix; firewall blocks necessary ICMPv6; stale observed lease. IPv6 success must be tested with actual remote IPv6 connectivity rather than only a local address.

---

**UX7 implementation references:** `src/advanced.rs`, `src/services.rs`, `web/app.js`, `src/policy.rs`.
