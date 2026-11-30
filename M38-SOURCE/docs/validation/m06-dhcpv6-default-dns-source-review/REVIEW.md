# DHCPv6 empty DNS-list behavior after process separation

This is a read-only source finding. No daemon, guest, packet test, Cargo build or product source edit was performed. The proposed correction still requires ordinary and matching-appliance validation.

## Confirmed behavior

Pinned dnsmasq 2.91 generates its implicit DHCPv6 DNS-server option only when its own DNS port equals 53 and no matching DNS option has been emitted (`src/rfc3315.c`, `add_options`, line 1415). Its RA default RDNSS option has the same port condition and requires an observed link-local address (`src/radv.c`, line 527). The independent Aegis IPv6 engine always has `port=0`. An empty `Ipv6Lan.dns_servers` list currently produces no explicit option. Consequently it advertises neither implicit DHCPv6 DNS nor default RA RDNSS, even when the separate core LAN DNS service is enabled on that interface. This is a concrete default-behavior regression from sharing the DNS-serving process. It does not automatically advertise a dead resolver when LAN DNS is disabled.

The guided IPv6 form initializes `dns_servers: []`, allows an empty textarea and does not explain the new omission. Validation permits zero through four IPv6 DNS addresses. The ordinary switch matrix and prepared native family fixture use explicit DNS addresses; their existing success cannot establish this empty-list behavior.

## Placeholder choice

| Configured native value | DHCPv6 option | RA RDNSS | Consequence |
| --- | --- | --- | --- |
| Omitted option, own DNS port 0 | No implicit DNS-server option | No default RDNSS | Current regression for empty lists with eligible core DNS |
| `[::]` | Adds context-local addresses, or fallback address | Substitutes only an observed global address | Unsuitable common default: ULA-only RA can omit it |
| `[fd00::]` | Substitutes an observed ULA | Substitutes an observed ULA | Requires a ULA |
| `[fe80::]` | Substitutes the actual link-local address on the arrival interface | Substitutes the output interface's preferred link-local address | Suitable same-link router default for both protocols |

Explicit options are processed before and independently of the implicit port-53 condition. DHCPv6 initializes the address observations, enumerates the receiving interface, then passes its link-local address to `dhcp6_reply`. RA already refuses to transmit without a link-local source. The exact placeholder macro requires all zero bits after `fe80::`; it is not a generic link-local prefix match.

## Proposed minimal correction

Make IPv6 native compilation aware of the core `DnsConfig`. For each enabled, active row with an empty saved DNS list, emit the same row-tagged `option6:dns-server,[fe80::]` only when `dns.enabled` is true and `dns.listen_interfaces` contains that exact interface. Preserve explicit custom DNS lists, stored empty lists, masters and lifecycle ownership unchanged. Emit no automatic default if LAN DNS is disabled or not selected for that interface. Router-only loopback DNS does not make an interface eligible.

The same per-interface predicate controls the core DNS interface configuration and generated TCP/UDP port-53 firewall accepts. The core engine is required when LAN DNS is enabled; its IPv6 interface enumeration includes link-local addresses with the proper scope ID. Actual post-change serving and advertised values still need the prepared native test.

## Provenance and limits

The exact original source archive, Debian source descriptor and patch archive match the dnsmasq 2.91-1+deb13u2 record in the previously signature-verified Debian Sources index. The retained index and signed-release bytes were rehashed against that existing verification receipt; this review did not rerun its signature command. None of the ten applied Debian patches changes the DHCPv6/RA/default-option/network-address files examined. The one dnsmasq.h patch changes the bigname buffer length only.

The local 496,824-byte daemon and local manual were independently compared to the complete entries in the exact signed-index-bound binary package, without executing them. Full bindings and the patch-path inventory are in RESULTS.json and PACKAGE-BINDING.json.

Primary references: https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html and https://deb.debian.org/debian/pool/main/d/dnsmasq/ . The installed manual explains `[::]`, `[fd00::]` and `[fe80::]` at lines 1362–1369; the source supplies the otherwise undocumented port-53 condition.
