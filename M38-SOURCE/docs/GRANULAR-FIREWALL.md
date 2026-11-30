# Granular firewall rules

`Policy.granular_rules` is an ordered list of typed rules. Empty is the default.
These rules run after protected platform/management and active containment
guards, and before ordinary user rules and established-connection allowances in
their selected input, forward or output chain. Geographic and IPS stages remain
independent later hooks; a granular accept does not remove those stages.

The compiler accepts no raw nftables statements. It emits deterministic nftables
matches, owned helper chains and bounded dynamic sets inside the existing Aegis
table. IDs, references, protocol/family combinations, resources and numeric
ranges are validated before compilation. Unknown JSON fields are rejected.

## Supported fields

| Group | Fields and behavior |
| --- | --- |
| Rule | ID, display name, enabled state, input/forward/output chain, accept/drop/reject/continue action |
| Network | IPv4, IPv6 or inferred family; numeric IP/CIDR or existing address-list selectors; source/destination negation |
| Interfaces | Multiple managed ingress/egress interfaces with optional negation; invalid chain directions are rejected |
| Protocol | TCP, UDP, SCTP, ICMP/ICMPv6, GRE, ESP, AH, IGMP, OSPF, PIM, VRRP or an explicit numeric IANA protocol; optional negation |
| Ports | Ordered non-overlapping source/destination ranges, including port zero for defensive filtering; optional negation |
| TCP | An explicit flag mask and expected masked value, including exact SYN-without-ACK/RST conditions |
| ICMP | Numeric type/code sets with independent negation and enforced family/protocol compatibility |
| Conntrack | State set/negation, status mask/value, original/reply direction, zone, bytes/packets and directional counters |
| Packet metadata | Packet/connection mark masks, DSCP, ECN, TTL/hop limit and packet-length range |
| Limits | Packet or byte rate, time unit and burst; connection admission limit; whole-rule or per-source scope |
| Logging | Independently limited kernel log or NFLOG group, bounded snap length and queue threshold |
| Tracing | Independently limited packet trace activation |
| Tagging | Mask-preserving packet/connection mark assignments and copying, DSCP/ECN changes, skb priority |
| Reject | Default reject, TCP reset, or family-neutral ICMP no-route, host-unreachable, port-unreachable or admin-prohibited |

Fields that change an IPv4/IPv6 header require a concrete or unambiguously
inferred family. Port matches require positive TCP/UDP/SCTP selection. TCP reset
requires positive TCP selection. Mark writes preserve bits outside their mask;
when QoS is enabled, writes that overlap its reserved class bits are rejected.

The action helper applies a configured mark copy first, then explicit packet and
connection assignments, then IP-header/priority changes. `continue` returns to
the next baseline rule. IDs and their order remain stable across compilation.
Partial mark copying is compatible with the appliance's Linux 6.12 kernel: it
clears only selected destination bits and conditionally copies each selected
source bit with constant masks. It does not rely on the unsupported operation
of OR-ing two dynamic nftables registers. A full-width copy uses one direct
mark assignment. Source marks remain unchanged throughout the copy.

## Stateful limits and logging

A stateful predicate executes once for a matching packet. The compiler then
jumps into that rule's action helper. Logging and tracing use separate buckets
inside the helper; exhausting a logging bucket never suppresses the selected
drop, reject, accept or tag operation. Counters are attached to the selected
action, separately from the limited logging rule.

Whole-rule rates and connection limits support both ordinary and `over`
matching. Whole-rule means one bucket/count for all traffic matching that rule;
it does not mean a separate allowance for every source. Connection limits are
admission tests on NEW connections, not retrospective bandwidth measurements.

Per-source limits are explicitly blocking over-limit admission guards. They
require a concrete address family and a drop or reject action. The bounded set
tests the under-limit case and returns to subsequent policy rules only when
that test succeeds. Exceeding the limit or failing to allocate a bounded source
entry reaches the blocking action. Thus set exhaustion cannot turn a configured
source admission guard into an implicit allowance. Source rate and source
connection guards use separate ordered rules when both are needed.

Source-set capacity is 16–65,536 entries per guard, with 131,072 entries total
across the granular policy. Source rate expiry is derived from its burst refill
time; it cannot grant a new full burst before the original bucket could refill.
Connection-count sets deliberately have no timeout: conntrack owns connection
lifetimes, and combining nft connection counts with an expiring set is not
supported by the kernel interface.

Kernel logs are limited to 1–100 events/second and 1–1,000 burst events. NFLOG
uses an explicit nonzero group, 1–256 byte snap length and 1–64 packet queue
threshold. Tracing is limited to 1–10 packets/second and a 1–100 packet burst.
An NFLOG consumer is a separate operational component; configuring a group does
not by itself prove a userspace collector is attached.

## Accounting and native qualification

Conntrack byte/packet predicates require actual connection accounting. The
appliance enables `net.netfilter.nf_conntrack_acct=1` before network services;
native preflight refuses those predicates if accounting is missing or disabled.
Connections created while accounting was disabled have no historical counters.
They must be re-established before these predicates can be treated as observed
flow counters. Enabling a sysctl cannot reconstruct traffic that was not counted.

The source suite covers closed parsing, invalid combinations, masks and
negation, logging/verdict independence, source guard fallthrough behavior,
capacity budgets, QoS bit protection and deterministic compilation. It exports
the actual complete nftables fixture for a dedicated guest native parser and
isolated-table readback gate. Host netlink creation is prohibited in the
execution sandbox; host tests do not substitute for native kernel acceptance or
traffic tests. Qualification receipts must identify the kernel, nftables binary
and fixture actually executed.

The native fixture contains connection-zone matches, which require the kernel's
`CONFIG_NF_CONNTRACK_ZONES`, and connection-count expressions, which require
`CONFIG_NFT_CONNLIMIT`. A separate ignored
`tests/native_utm.rs::guest_granular_mark_copy_gate` installs generated helpers
inside a fresh guest network namespace and sends a harmless UDP packet. Exact
counter predicates prove packet-to-connection and connection-to-packet masked
copying preserve unrelated bits, as well as full-width copying. Native parser
acceptance alone is not substituted for these packet-value assertions.

Reference semantics are the shipped nftables manual and the upstream
[connlimit documentation](https://wiki.nftables.org/wiki-nftables/index.php/Connlimits),
[meter documentation](https://wiki.nftables.org/wiki-nftables/index.php/Meters)
and [conntrack matching documentation](https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation).
