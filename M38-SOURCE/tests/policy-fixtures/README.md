# Guest validation fixtures

These are explicit synthetic test configurations, not observed incidents or a recommended deployment policy. They exist to validate native nftables parsing and application inside a disposable Linux VM. Do not apply the feature fixtures to a production firewall.

Each numbered case has its declarative `.json` policy, `.actions.json` synthetic action input, and the compiled `.nft` transaction. The fixed compiler clock is Unix second `1800000000`. `guest_fixtures_match_the_current_compiler` verifies that the native files still match the current compiler.

| Case | Coverage |
| --- | --- |
| 01-default | LAN firewall, protected management, WAN DHCP, DNS/DHCP input, IPv4 masquerade, first installation and repeat replacement |
| 02-containment-dualstack | IPv4/IPv6 host and destination action sets, expirations and both traffic directions |
| 03-features-ips-closed | Empty/overlapping address sets, manual filter ports/logging/reject, SNAT/DNAT, raw drop, marks, IPv4/IPv6 DSCP, MSS, output reroute, IPS queue |
| 04-features-ips-bypass | Explicit NFQUEUE bypass behavior |
| 05-notrack | Scoped raw NOTRACK without NAT |
| 06-helpers | Scoped FTP IPv4/IPv6, TFTP and SIP TCP/UDP connection helpers |
| 07-services-protocols | IPv4 protocol-number matches, routed ICMPv6, SCTP port selectors, TCP port ranges and connection states, LAN-only DNS redirect, DSCP, DNS cache/local TTL/dual-stack host records, custom DHCP pool and reservation |

The VM validation runs `nft -c -f CASE`, applies the transaction, and applies it again. Case06 requires the corresponding kernel helper modules. A successful syntax test does not by itself prove forwarding performance, IDS coverage, or helper protocol behavior. Those need traffic-based tests.

`default-dnsmasq.conf` is the compact service configuration for `01-default.json`; it is checked using the native dnsmasq parser.

`07-services-protocols.dnsmasq.conf` is also generated and checked against its policy in the Rust gate. The separate `services-m04-selftest.sh` diagnostic script compiles it again using the shipped appliance controller and tests DNS A/AAAA answers, TTL, caching after upstream shutdown, reserved and dynamic DHCP allocation/options, TCP range filtering, LAN DNS redirect and raw protocol counters inside disposable guest network namespaces. Its standard-library-only `services-probe.rs` helper is delivered on diagnostic media; it is not part of the installed appliance. Protocol counter tests demonstrate matching and dropping the IP protocol number, not full GRE/IPsec/routing-protocol session interoperability.
