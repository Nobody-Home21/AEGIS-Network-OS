# Geographic policy and traffic queues

This document describes the new typed controller modules. Native syntax,
packet behavior, rollback, persistence, and throughput must be qualified on
the exact image being delivered. A compiled plan is not a native pass result.

## Uploaded country database

The management upload supplies CSV bytes to `geo::import_csv`. There is no
fixed input filename, embedded database, remote lookup, or built-in country
table. The importer accepts IP2Location's leading `ip_from`, `ip_to`,
`country_code`, and `country_name` columns, with an optional matching header.
It also accepts a consistent set of up to 28 additional bounded columns.

Ranges are inclusive decimal integers. IPv6 endpoints are exact unsigned
128-bit values; they never pass through a floating-point value. Explicit
`ipv4` and `ipv6` import types are supported. If omitted, the importer selects
IPv6 when any endpoint exceeds the IPv4 range, otherwise IPv4. A partial IPv6
dataset containing only low-numbered addresses therefore requires explicit
IPv6 selection.

The parser accepts UTF-8, an initial BOM, CRLF/LF, quoted commas, and doubled
quotes. It rejects malformed quoting, controls in records, inverted or
overlapping ranges (including duplicates), inconsistent country names,
inconsistent column counts, numeric overflow, and addresses outside an explicitly
selected IPv4 family's bounds.
Limits are 1 GiB input per CSV, 10,000,000 data ranges, 4,096 bytes per field, and 256 bytes
per country name. The special `-` code is reserved/unassigned data and is
reported separately from countries.

An uploaded dataset is stored under its SHA-256 identity with bounded metadata
and private permissions. Publishing an upload does not change the active
policy. Every load verifies the original bytes and regenerates metadata before
using them. Import does not silently replace an existing digest with different
family metadata.

Up to eight uploads are retained. The authenticated retained-upload interface
lists their digest, family, country and range counts and permits removal of an
unselected upload. The serialized controller rejects removal while a protected
policy/network/restore/update transaction is pending or either active family
slot references the digest. The storage helper validates both exact digest-named
files before deletion and rejects symlinks. A CSV left by an interrupted import
can be listed for removal or explicit reupload; listing does not activate it or
publish inferred metadata.

### Country policy

`GeoConfig` defaults to disabled, with no selected country blocks. Every
country is initially geographically allowed. `blocked_countries` records
selection; badges report the effective enabled/disabled policy. A geographic
allow does not override the normal firewall or IDS/IPS.

Enforcement requires an imported digest and at least one explicit scope. A
scope names the input, forward, or output chain, an inbound/source or
outbound/destination match, and one or more known interfaces. Input/outbound
and output/inbound combinations are rejected. This avoids applying a WAN
country policy accidentally to all local management or internal traffic.

The compiler creates the owned `inet aegis_geo` table. Selected ranges are
normalized into interval sets; adjacent selected ranges are merged. The
base chains run at priority `-20`, so ordinary firewall accepts and established
connection shortcuts cannot bypass this deny stage. No per-country rule
grants general access and no flowtable acceleration is installed.

`database_sha256` remains compatible with a primary IPv4 or IPv6-only upload.
`ipv6_database_sha256` adds a simultaneous IPv6 dataset; two datasets of the same
family are rejected. The country catalog is the union of their country codes,
and one country choice applies to both families. Both requested files must load
and pass integrity validation together. A corrupt or missing file cannot
silently remove one family from enforcement.

`unknown_action=block` denies addresses outside each database's named-country
ranges and denies the uncovered address family within the configured scopes.
With the default `allow` setting, addresses without country coverage remain
geographically allowed. Coverage reports distinguish having an IPv4 dataset
from having an IPv6 dataset; an uncovered-family deny is not country
classification.

### Protected administration

The production `compile_policy` path adds narrow returns from the Geo input and
output chains for protected administration. They require an exact management
interface and authorized source/destination CIDR, and match the configured HTTPS
port or SSH port 22 only while SSH is enabled. Output exceptions require the
connection's reply direction and service source port. These are Geo-local
returns; the main firewall's source/interface guards and all later enforcement
stages still run. Forwarded traffic has no administration exception.

When an authorized IPv6 management network is configured, interface-scoped
neighbor solicitations and advertisements with hop limit 255 and code 0 also
return from Geo. This preserves address resolution without exempting arbitrary
ICMPv6 traffic or forwarded packets. Router advertisements and unrelated service
ports receive no Geo management exception.

### Recovery

After a successful native apply, the runtime calls `remember_policy_compiled`.
This stores a digest-checked copy of the compiled Geo artifact bound to the
entire Geo configuration, effective interface set and complete management
permissions. `compile_policy_or_recover` can then
restore that exact policy if the uploaded database becomes unreadable or
corrupt. It reports the database error and recovered state. A changed country
selection, scope, digest, interface set, management network, management interface,
HTTPS port or SSH permission cannot reuse a different policy's receipt. The
artifact carries the management binding as well, preventing accidental use of a
pure unprotected compiler result in a protected receipt. The legacy pure APIs
remain available for isolated compiler fixtures. No receipt exists merely
because an upload or compilation succeeded.

Portable backups carry the selected CSV files and metadata and regenerate
compiled policy during restoration. Compiled recovery is a separate bounded
local cache. After a serialized transition, retention protects the exact active
and rollback policies and keeps two other recent valid receipts. It validates
ordinary digest-named receipts before deletion and rejects symlinks or corrupted
identity evidence. The QoS runtime ownership journal remains boot-bound state.

## Queues and classification

`QosConfig` consists of enabled state, explicitly selected interface/direction
trees, and ordered classifiers. There are at most 16 trees, 256 classes per
tree, and 1,024 rules. Disabled configurations generate an empty owned nftables
table and no native queue plan.

Every tree has a link bandwidth, a default leaf, and HTB classes. Classes expose
guaranteed rate, ceiling, borrowing priority, burst, quantum, and parent
selection. Validation rejects cycles, absent parents, unclassifiable defaults,
child ceilings above ancestors, and aggregate child guarantees above the parent
rate. Only leaf classes receive packet classification. Each leaf has an
explicit FQ-CoDel queue with packet/memory/flow bounds, target, interval, and ECN.
An egress leaf may select a software TX queue through `tx_queue`. Native
preflight reads the device's reported queue count and rejects an unavailable
index before changing any tree. Ingress/IFB classes cannot select a physical
transmit queue.

The classifier supports IPv4/IPv6 CIDRs, TCP/UDP and exact ports, DSCP matches,
class selection, DSCP changes, and Linux skb priority. DSCP rewriting preserves
ECN. Egress rules can save the class field into the connection mark. Saving an
ingress classification to conntrack is rejected because the early ingress
classification point does not establish a conntrack attachment.

Bits 16–27 (`0x0fff0000`) are reserved for QoS class selection. All generated
mark operations preserve other bits. Legacy mangle operations and future
routing/inspection subsystems must respect this allocation. Packet priority
is restricted to 0–15 to prevent a caller from injecting an HTB class handle.

### Egress

The `inet aegis_qos` postrouting chain classifies by the actual egress
interface. Ordered first matches choose the class, optional DSCP/priority
changes, and optional connection-mark save. Unmatched traffic receives the
bounded default class. The shaper uses HTB root handle `ae61:` and masked `fw`
filters to send traffic into explicit FQ-CoDel leaves.

### Ingress and downloads

Incoming traffic is classified with TC flower filters before redirection into
an owned IFB egress queue. This deliberately does not depend on a mark set later
in nftables prerouting. IPv4/IPv6 classifiers are generated separately, and a
catch-all default redirects remaining traffic into the default queue. DSCP
rewrites use bounded extended pedit operations; IPv4 header checksums are
updated. Each edit/checksum action explicitly continues with `pipe` to the final
IFB redirect. Relying on pedit or checksum action defaults can terminate the
chain, skip shaping and leave an invalid IPv4 header checksum; native packet
tests therefore require separate positive selected-IFB-class counter changes
for IPv4 and IPv6. IFB names are deterministic private names, with an ownership
alias.

Ingress shaping cannot recover bandwidth already consumed on the upstream
link. Its queueing effect and transport response require measurements under
representative load. Fragmented traffic that cannot match transport ports
follows the default classifier; this is an explicit default, not an inspection
exception.

### Native ownership and rollback

Live apply requires root and the dedicated appliance marker. Generated native
operations are typed argument arrays for fixed `tc` and `ip` executables;
there is no shell evaluation. Each subprocess has output and execution bounds.

The live journal is private, locked, bound to the current boot and network
namespace under `/run/aegis/qos/`, and outside exchangeable configuration banks.
Known device identities and native readback are checked before modification.
The ownership comparison preserves configured qdiscs, HTB classes, classifier
matches, masks, actions and their native handles. It excludes FQ-CoDel's
temporary flow-bucket pseudo-classes only when their exact three-field shape,
parent leaf and flow-number bounds agree with an observed FQ-CoDel queue.
HTB's `direct_packets_stat` is a packet counter printed even without `tc -s`,
so it is also excluded from the configuration comparison. Status retains these
traffic observations. Changes to real settings or unrecognized class entries
still cause ownership refusal.

An unknown nondefault root qdisc, ingress qdisc, or IFB name is a conflict.
Only implicit handle-zero default root queues are eligible for initial egress
replacement. AEGIS does not adopt a preexisting tree solely because it has the
reserved handle.

Candidate failures attempt to remove only successfully created candidate
resources and reconstruct the previous owned typed trees. A rollback failure
is an error with retained evidence, not a successful configuration. Process
termination between a kernel mutation and its ownership receipt can require
explicit recovery; broad power-loss resilience must be qualified separately.

### VLAN wire priority

`vlan_priority_maps` binds an existing VLAN interface to explicit mappings.
Ingress pairs map a wire PCP from 0–7 into Linux skb priority 0–15. Egress pairs
map skb priority 0–15 into wire PCP 0–7. Each source priority is unique; omitted
sources map to zero. This is separate from DSCP and firewall/connection marks.
For example, egress `{ "from": 5, "to": 6 }` sends a packet with skb priority 5
using PCP 6, and ingress `{ "from": 6, "to": 9 }` assigns priority 9 after VLAN
decapsulation. A map-only configuration is supported.

Native apply checks the VLAN device type, parent, VLAN ID/protocol and ifindex,
reads current maps, and refuses a preexisting nonzero foreign mapping. Applied
maps have a separate boot-bound receipt. Replacement and rollback verify exact
current mappings; disabling QoS restores the original zero maps without deleting
the VLAN interface. A physical interface rename must withdraw owned QoS before
the rename and reapply against the new names.

nftables and TC are separate transaction domains. The controller must coordinate
their commits and rollback; appending the classification table to an atomic
nft batch does not make all TC changes atomic.

## Scope of this implementation

This module implements internal class/connection marking, DSCP/ECN behavior,
Linux priority, explicit VLAN PCP mappings, bounded software TX queue selection,
HTB/FQ-CoDel trees, and IFB ingress shaping. Arbitrary encapsulation tag rewriting,
RX hardware steering, switch-ASIC QoS, and hardware offload remain device-specific
capabilities and are not claimed by software queue selection. Linux documents
the TX/RX distinction in [TC queue filters](https://docs.kernel.org/networking/tc-queue-filters.html).

## Tests

`tests/geo_qos.rs` covers the parser, exact IPv6 boundaries, malicious CSV and
policy rejection, derived country badges, scope isolation, immutable import,
exact-policy recovery, corrupt recovery rejection, hierarchy/rate validation,
management permission binding, retained-upload deletion, compiled-cache
retention, mark separation, ingress classification order, and appliance
boundaries.
The isolated guest test `native_geo_qos_advanced` additionally exercises actual
IPv4/IPv6 packets, existing-flow Geo deny/reallow, HTB/IFB counters, preserved
ECN/mark fields, PCP observation on the peer, ingress priority mapping, TX queue
bounds, foreign-resource conflicts and disable behavior. Its presence is not a
native pass receipt: the image qualification records report the executed result.
`native_geo_management` separately exercises authorized administration through
unknown-address blocking, IPv6 neighbor resolution, disabled/enabled SSH,
ordinary non-management Geo drops, main-chain source/interface guards and a
live management permission change.

The opt-in supplied-file test is run with:

```sh
AEGIS_GEO_CSV=/path/to/uploaded.csv cargo test --locked --test geo_qos \
  supplied_ip2location_database_full_import -- --ignored --nocapture
```

The supplied path is a test input and is never embedded in the product.
Native nftables/TC syntax, combined packet policy, throughput/latency,
failure-recovery, and disk-only persistence remain separate image gates.

`tests/native-geo-full-database.sh` is a separate capacity gate for the frozen
13,825,304-byte uploaded CSV, identified by SHA256
`4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428`.
The CSV belongs on separate diagnostic media. Aegis's own `geo-import` command
must parse and store it inside the appliance and report 284,067 rows, 245
countries and 7,622 unknown-country ranges. The script reads only the validated
country catalog from that result to construct its selections; it does not
implement an external CSV parser or ship the database in the appliance.

The gate compiles and applies four policies in an initially empty child network
namespace: default allowed countries, 123 alternating countries blocked, all
245 countries blocked, and the restored default. The mixed selection produces
78,062 intervals; the all-country selection coalesces to 7,621. Testing the
mixed selection therefore exercises a substantially larger native set. Each
case requires the real `nft --check`, atomic application and interval-count
readback, and records bounded command timings and artifact hashes. The script
also verifies unchanged input bytes, deterministic default restoration and
withdrawal of its exact tables. Its native pass marker is emitted only after
all those checks complete; host import/compiler checks alone do not establish
that result.

### Recorded component evidence

The following saved receipts identify the actual image on which each check ran.
They remain distinct from qualification of a later release image.

| Check | Executed image | Recorded result |
| --- | --- | --- |
| Geo IPv4/IPv6 and simultaneous datasets; existing-flow deny/reallow; HTB/FQ-CoDel and IFB counters; DSCP/ECN and masked marks; idempotence; foreign-resource refusal; VLAN PCP and TX queue bounds | Engineering candidate6, kernel4, `6.12.117-aegis06.1` | [Complete component pass](validation/m06-components-kernel4/geo-qos-advanced-run2.json) |
| Actual supplied CSV import and default/mixed/all-country/restored-default native sets | Engineering candidate6, kernel4, `6.12.117-aegis06.1` | [Capacity pass](validation/m06-components-kernel4/geo-capacity-run2.json): 284,067 rows, 245 countries, and 78,062 intervals in the mixed selection |
| Protected Geo administration, IPv6 neighbor resolution, source/interface restrictions, raw DROP/NOTRACK, DNAT, transit boundaries and output granular rules | Engineering candidate5b, `6.12.117-aegis06` | [Complete management packet pass](validation/m06-native-intermediate/candidate5b-geo-management-run2.json) |

All three receipts used disposable BIOS guests and isolated child namespaces;
they record no writable guest disk and no host-network changes. They establish
the listed packet and capacity outcomes, not installed-disk persistence,
throughput under load, physical NIC offload behavior or final-image qualification.
The module sources bound by the preserved Geo/QoS v8 component manifest match
the candidate7 source freeze, but the final controller and runtime closure have
additional changes. A candidate7 result requires its own image-bound receipt.
