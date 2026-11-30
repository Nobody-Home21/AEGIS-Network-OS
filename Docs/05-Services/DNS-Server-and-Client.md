# DNS server, router resolver, records and forwarding

## Independent switches

**Services > DNS server & client** separates the LAN DNS service (`dns.enabled`) from the appliance's own DNS client/resolver (`dns.client_enabled`). Omission of `client_enabled` inherits the legacy shared setting. Depending on switches, AEGIS uses shared/dedicated dnsmasq instances or no resolver listener; an independent DHCP pool may continue even when DNS serving is disabled.

### Common deployment

1. Set LAN DNS to enabled, listen on `lan0`, and choose a local domain such as `home.arpa`.
2. Configure router DNS client according to whether AEGIS itself needs upstream name resolution.
3. Set upstream selection mode (DHCP or manual) and explicit trusted upstreams as appropriate.
4. Create local A/AAAA records; optional aliases, PTR, SRV, TXT and forwarding zones.
5. Configure DNSSEC only when the installed dnsmasq build and trust anchors are **verified**. A policy field alone does not prove DNSSEC support.
6. Stage/confirm and test a LAN query plus an appliance-local query.

### Basic DNS config fragment

```json
{
  "enabled":true,
  "client_enabled":true,
  "listen_interfaces":["lan0"],
  "upstream_servers":["1.1.1.1","9.9.9.9"],
  "upstream_mode":"manual",
  "local_domain":"home.arpa",
  "local_records":[{"name":"router.home.arpa","address":"192.168.50.1"}],
  "dnssec":false,
  "aliases":[{"name":"gateway.home.arpa","target":"router.home.arpa"}],
  "ptr_records":[{"address":"192.168.50.20","target":"server.home.arpa"}],
  "srv_records":[{"name":"_ldap._tcp.home.arpa","target":"server.home.arpa","port":389,"priority":10,"weight":20}],
  "txt_records":[{"name":"_dmarc.home.arpa","text":"v=DMARC1; p=reject"}],
  "forward_zones":[{"domain":"corp.example","servers":["192.168.50.20"],"allow_private_answers":true}]
}
```

This is an **illustrative subset**. Every non-optional field of `DnsConfig` must be preserved when submitting full typed JSON. CNAME aliases must ultimately resolve to a managed local A/AAAA owner; conflicting record names, cycles and invalid conditional-forwarding domains fail validation.

### CLI and offline compiler

```sh
sudo aegis cli --execute '/ip/dns print'
sudo aegis cli --execute '/system/service print'
aegis compile-dnsmasq --config /secure/policy.json --output /tmp/dnsmasq.conf
aegis compile-system-dns --config /secure/policy.json --output /tmp/router-dns.conf
```

The native CLI **does not implement** `/ip/dns set server=...`. Use the GUI or `PUT /api/services` with all required DNS and DHCP fields and an expected revision.

### Validation

```sh
nslookup router.home.arpa 192.168.50.1
nslookup example.org 192.168.50.1
# Or use dig if available:
dig @192.168.50.1 router.home.arpa A
```

For DNSSEC, test signed, unsigned and intentionally bogus responses *and* appliance time; presence of a CA or anchor file alone does not certify enforcement. DHCP-learned DNS selection is influenced by per-client `dhcp_use_peer_dns` and upstream mode.

---

**UX7 implementation references:** `src/policy.rs`, `src/services.rs`, `docs/CORE-NETWORK-0.5.md`, `web/app.js`.
