#!/bin/sh
# Diagnostic media only. The parent gate applies a real product configuration,
# copies its exact generated bridge-vlan.nft, and starts this in a pristine child
# network namespace. The topology and route fixture below are manual Linux
# fixtures. Access-port packet denial uses the unchanged product artifact.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ip() { /usr/sbin/ip "$@"; }
bridge() { /usr/sbin/bridge "$@"; }
fail() { echo "AEGIS_CORE_M05_NETWORK_FAIL: $*"; exit 1; }
checks=0
check() { "$@" || fail "$*"; checks=$((checks + 1)); echo "PASS $checks: $*"; }
positive_ping() {
    for attempt in 1 2 3; do
        if "$@"; then return 0; fi
    done
    return 1
}
negative_ping() {
    if "$@"; then return 1; else status=$?; fi
    # The same ping executable/interface has a preceding successful control.
    # Do not turn an invalid invocation or a missing tool into a denial pass.
    [ "$status" = 1 ]
}
namespace_baseline() {
    [ "$(id -u)" = 0 ] || fail 'root in the disposable appliance is required'
    [ "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE ] || fail 'dedicated guest marker missing'
    baseline_self=$(readlink /proc/self/ns/net) || fail 'self namespace identity unavailable'
    baseline_init=$(readlink /proc/1/ns/net) || fail 'PID1 namespace identity unavailable'
    for baseline_identity in "$baseline_self" "$baseline_init"; do
        printf '%s\n' "$baseline_identity" | awk 'NR!=1 || $0 !~ /^net:\[[0-9]+\]$/ {bad=1} END {exit bad || NR!=1}' || fail 'invalid namespace identity'
    done
    [ "$baseline_self" != "$baseline_init" ] || fail 'child network namespace required'
    baseline_links=$(ip -d -o link show) || fail 'namespace link inventory unavailable'
    baseline_up=$(ip -o link show up) || fail 'namespace active-link inventory unavailable'
    baseline_ipv4=$(ip -o -4 address show) || fail 'namespace IPv4 inventory unavailable'
    baseline_ipv6=$(ip -o -6 address show) || fail 'namespace IPv6 inventory unavailable'
    baseline_routes4=$(ip -o -4 route show table all) || fail 'namespace IPv4 route inventory unavailable'
    baseline_routes6=$(ip -o -6 route show table all) || fail 'namespace IPv6 route inventory unavailable'
    [ -z "$baseline_up$baseline_ipv4$baseline_ipv6$baseline_routes4$baseline_routes6" ] || fail 'namespace contains active links, addresses or routes'
    baseline_tables=$(nft list tables) || fail 'namespace firewall inventory unavailable'
    [ -z "$baseline_tables" ] || fail 'namespace contains existing firewall tables'
    # Observed final7/kernel4 default devices. Permit only these complete inert
    # rows after normalizing whitespace, the interface index, and the generated
    # IPv6 tunnel permanent hardware address. Every type, flag, MTU, qdisc,
    # endpoint, key and displayed tunnel setting must otherwise match exactly.
    # The independent inventories above reject all assigned addresses/routes.
    baseline_kind=$(printf '%s\n' "$baseline_links" | awk '
        BEGIN {
            expected["lo:"]="lo: <LOOPBACK> mtu 65536 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00 promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 addrgenmode eui64 numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 524280 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
            expected["tunl0@NONE:"]="tunl0@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/ipip 0.0.0.0 brd 0.0.0.0 promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 \\ ipip any remote any local any ttl inherit nopmtudisc numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 65536 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
            expected["gre0@NONE:"]="gre0@NONE: <NOARP> mtu 1476 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/gre 0.0.0.0 brd 0.0.0.0 promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 \\ gre remote any local any ttl inherit nopmtudisc numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 65536 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
            expected["gretap0@NONE:"]="gretap0@NONE: <BROADCAST,MULTICAST> mtu 1462 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 0 \\ gretap remote any local any ttl inherit nopmtudisc addrgenmode eui64 numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 65536 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
            expected["erspan0@NONE:"]="erspan0@NONE: <BROADCAST,MULTICAST> mtu 1450 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/ether 00:00:00:00:00:00 brd ff:ff:ff:ff:ff:ff promiscuity 0 allmulti 0 minmtu 68 maxmtu 0 \\ erspan remote any local any ttl inherit nopmtudisc okey 0.0.0.0 erspan_index 0 erspan_ver 1 addrgenmode eui64 numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 65536 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
            expected["sit0@NONE:"]="sit0@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/sit 0.0.0.0 brd 0.0.0.0 promiscuity 0 allmulti 0 minmtu 1280 maxmtu 65555 \\ sit ip6ip remote any local any ttl 64 nopmtudisc addrgenmode eui64 numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 65536 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
            expected["ip6tnl0@NONE:"]="ip6tnl0@NONE: <NOARP> mtu 1452 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/tunnel6 :: brd :: permaddr KERNEL_GENERATED promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \\ ip6tnl ip6ip6 remote any local any hoplimit inherit encaplimit 0 tclass 0x00 flowlabel 0x00000 addrgenmode eui64 numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 65536 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
            expected["ip6gre0@NONE:"]="ip6gre0@NONE: <NOARP> mtu 1448 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\ link/gre6 :: brd :: permaddr KERNEL_GENERATED promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 \\ ip6gre remote any local any hoplimit inherit encaplimit 0 tclass 0x00 flowlabel 0x00000 addrgenmode eui64 numtxqueues 1 numrxqueues 1 gso_max_size 65536 gso_max_segs 65535 tso_max_size 65536 tso_max_segs 65535 gro_max_size 65536 gso_ipv4_max_size 65536 gro_ipv4_max_size 65536"
        }
        {
            if ($1 !~ /^[0-9]+:$/ || ++indexes[$1]!=1) bad=1
            name=$2
            if (!(name in expected) || ++seen[name]!=1) bad=1
            row=$0
            sub(/^[0-9]+:[[:space:]]+/, "", row)
            gsub(/[[:space:]]+/, " ", row)
            sub(/ $/, "", row)
            if (name=="ip6tnl0@NONE:" || name=="ip6gre0@NONE:") {
                permanent=0
                for (i=3; i<=NF; i++) if ($i=="permaddr") {
                    permanent++
                    if ($(i+1) !~ /^[0-9a-f:]+$/ || $(i+1) !~ /:/) bad=1
                }
                if (permanent!=1) bad=1
                gsub(/permaddr [^ ]+/, "permaddr KERNEL_GENERATED", row)
            }
            if (row!=expected[name]) bad=1
        }
        END {
            if (bad || seen["lo:"]!=1 || NR<1 || NR>8) exit 1
            if (NR>1) print "loopback-plus-inert-default-tunnels"; else print "loopback-only"
        }') || fail 'namespace baseline contains an unknown or configured interface'
    echo "NATIVE_NAMESPACE_BASELINE kind=$baseline_kind child_isolated=1 active_links=0 addresses=0 routes=0 firewall_tables=0"
}

namespace_baseline
rules=${AEGIS_CORE_VLAN_RULES:-}
[ -n "$rules" ] && [ -f "$rules" ] || fail 'exact product-generated bridge VLAN rules are required'
[ "$(wc -c <"$rules")" -le 65536 ] || fail 'compiled VLAN rules exceed fixture bound'
grep -F 'comment "AEGIS bridge VLAN admission v1"' "$rules" >/dev/null || fail 'compiled artifact owner marker missing'
grep -F 'iifname "lan0" ether type { 0x8100, 0x88a8 } counter drop' "$rules" >/dev/null || fail 'compiled artifact must contain the product lan0 access admission rule'
bb=${AEGIS_TEST_BUSYBOX:-/bin/busybox}
[ -x "$bb" ] || fail 'diagnostic BusyBox is required'
digest=$(sha256sum "$rules" | awk '{print $1}')
echo "PRODUCT_VLAN_RULES_SHA256=$digest"
echo 'CORE_NATIVE_SCOPE topology=manual_linux static_routes=manual_linux access_admission=exact_product_compiler_artifact product_api_transactions=separate_parent_gate'

work=/run/aegis-core-m05-$$
access=core-access-$$
trunk=core-trunk-$$
guest=core-guest-$$
remote=core-remote-$$
mkdir -m 700 "$work"
cleanup() {
    for ns in "$access" "$trunk" "$guest" "$remote"; do ip netns del "$ns" 2>/dev/null || :; done
    for link in lan0 trunk0 guest0 wan0 br-core; do ip link del "$link" 2>/dev/null || :; done
    nft delete table bridge aegis_vlan 2>/dev/null || :
}
trap cleanup EXIT HUP INT TERM

for ns in "$access" "$trunk" "$guest" "$remote"; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done
ip link add lan0 type veth peer name peer_a
ip link add trunk0 type veth peer name peer_t
ip link add guest0 type veth peer name peer_g
ip link add wan0 type veth peer name peer_r
ip link set peer_a netns "$access"
ip link set peer_t netns "$trunk"
ip link set peer_g netns "$guest"
ip link set peer_r netns "$remote"

# Exact source copy, without editing rule matches or verdicts. A product
# replacement artifact starts with deletion of its previous owned table.
if grep -q '^delete table bridge aegis_vlan$' "$rules"; then nft add table bridge aegis_vlan; fi
check nft --check --file "$rules"
check nft --file "$rules"
nft list table bridge aegis_vlan >"$work/compiled-admission.txt"
check grep -F 'aegis-access:lan0' "$work/compiled-admission.txt"

check ip link add br-core type bridge stp_state 0 vlan_filtering 1 vlan_default_pvid 0
for member in lan0 trunk0 guest0; do ip link set "$member" master br-core; done
bridge -j vlan show >"$work/empty-membership.json"
if grep -E '"vlan"[[:space:]]*:' "$work/empty-membership.json"; then fail 'fresh filtered bridge leaked an implicit VLAN membership'; fi
checks=$((checks + 1)); echo "PASS $checks: zero default PVID has no implicit VLAN1 membership"
check bridge vlan add dev br-core vid 10 pvid untagged self
check bridge vlan add dev br-core vid 20 self
check bridge vlan add dev lan0 vid 10 pvid untagged master
check bridge vlan add dev trunk0 vid 10 master
check bridge vlan add dev trunk0 vid 20 master
check bridge vlan add dev guest0 vid 20 pvid untagged master
bridge -j -d vlan show >"$work/membership.json"
cat "$work/membership.json"
if grep -E '"vlan"[[:space:]]*:[[:space:]]*1([,}])' "$work/membership.json"; then fail 'VLAN1 leaked into explicit membership'; fi
ip -j -d link show dev br-core >"$work/bridge.json"
check grep -E '"vlan_filtering"[[:space:]]*:[[:space:]]*1([,}])' "$work/bridge.json"
check grep -E '"vlan_default_pvid"[[:space:]]*:[[:space:]]*0([,}])' "$work/bridge.json"
bridge vlan show dev trunk0 >"$work/trunk-membership.txt"
if grep -F PVID "$work/trunk-membership.txt"; then fail 'tagged-only trunk acquired a native PVID'; fi
checks=$((checks + 1)); echo "PASS $checks: tagged-only trunk has no native PVID"

ip link add link br-core name router20 type vlan id 20
ip address add 192.168.10.1/24 dev br-core
ip -6 address add 2001:db8:10::1/64 dev br-core nodad
ip address add 192.168.20.1/24 dev router20
ip address add 192.0.2.1/29 dev wan0
ip -6 address add 2001:db8:2::1/64 dev wan0 nodad
for link in lo lan0 trunk0 guest0 br-core router20 wan0; do ip link set "$link" up; done
ip netns exec "$access" ip link set peer_a up
ip netns exec "$access" ip address add 192.168.10.2/24 dev peer_a
ip netns exec "$access" ip -6 address add 2001:db8:10::2/64 dev peer_a nodad
ip netns exec "$access" ip route add default via 192.168.10.1
ip netns exec "$access" ip -6 route add default via 2001:db8:10::1
ip netns exec "$trunk" ip link set peer_t up
ip netns exec "$trunk" ip address add 192.168.10.4/24 dev peer_t
for vid in 10 20 30 1; do
    ip netns exec "$trunk" ip link add link peer_t name "v$vid" type vlan id "$vid"
    ip netns exec "$trunk" ip link set "v$vid" up
done
ip netns exec "$trunk" ip address add 192.168.10.3/24 dev v10
ip netns exec "$trunk" ip address add 192.168.20.3/24 dev v20
ip netns exec "$trunk" ip address add 192.168.10.30/24 dev v30
ip netns exec "$trunk" ip address add 192.168.10.11/24 dev v1
ip netns exec "$guest" ip link set peer_g up
ip netns exec "$guest" ip address add 192.168.20.2/24 dev peer_g
ip netns exec "$guest" ip address add 192.168.10.77/24 dev peer_g
ip netns exec "$remote" ip link set peer_r up
ip netns exec "$remote" ip address add 192.0.2.2/29 dev peer_r
ip netns exec "$remote" ip -6 address add 2001:db8:2::2/64 dev peer_r nodad
ip netns exec "$remote" ip address add 198.51.100.9/32 dev lo
ip netns exec "$remote" ip -6 address add 2001:db8:3::9/128 dev lo nodad
ip netns exec "$remote" ip route add 192.168.10.0/24 via 192.0.2.1
ip netns exec "$remote" ip -6 route add 2001:db8:10::/64 via 2001:db8:2::1

check positive_ping ip netns exec "$access" "$bb" ping -I peer_a -c 1 -W 2 192.168.10.1
check positive_ping ip netns exec "$trunk" "$bb" ping -I v10 -c 1 -W 2 192.168.10.2
check positive_ping ip netns exec "$trunk" "$bb" ping -I v20 -c 1 -W 2 192.168.20.2
check positive_ping ip netns exec "$guest" "$bb" ping -I peer_g -c 1 -W 2 192.168.20.1
check positive_ping ip netns exec "$access" "$bb" ping -6 -I peer_a -c 1 -W 2 2001:db8:10::1
check negative_ping ip netns exec "$trunk" "$bb" ping -I peer_t -c 1 -W 2 192.168.10.1
check negative_ping ip netns exec "$trunk" "$bb" ping -I v30 -c 1 -W 2 192.168.10.1
check negative_ping ip netns exec "$trunk" "$bb" ping -I v1 -c 1 -W 2 192.168.10.1
check negative_ping ip netns exec "$guest" "$bb" ping -I peer_g -c 1 -W 2 192.168.10.2

admission_counter() {
    nft list table bridge aegis_vlan | awk '/aegis-access:lan0/ {for(i=1;i<=NF;i++) if($i=="packets") {print $(i+1); found++}} END {if(found!=1) exit 1}'
}
before=$(admission_counter) || fail 'product access counter unavailable'
ip netns exec "$access" ip link add link peer_a name forged10 type vlan id 10
ip netns exec "$access" ip address add 192.168.10.66/24 dev forged10
ip netns exec "$access" ip link set forged10 up
check negative_ping ip netns exec "$access" "$bb" ping -I forged10 -c 1 -W 2 192.168.10.1
after=$(admission_counter) || fail 'product access counter unavailable after tag probe'
check test "$after" -gt "$before"
before=$after
ip netns exec "$access" ip link add link peer_a name forgedad type vlan protocol 802.1ad id 10
ip netns exec "$access" ip address add 192.168.10.67/24 dev forgedad
ip netns exec "$access" ip link set forgedad up
check negative_ping ip netns exec "$access" "$bb" ping -I forgedad -c 1 -W 2 192.168.10.1
after=$(admission_counter) || fail 'product access counter unavailable after provider tag probe'
check test "$after" -gt "$before"
check positive_ping ip netns exec "$access" "$bb" ping -I peer_a -c 1 -W 2 192.168.10.1
echo "PRODUCT_ACCESS_PACKET_PROOF source_sha256=$digest customer_tag_denied=1 provider_tag_denied=1 untagged_control=1 counter=$after"

# Native routing data-plane controls. The parent independently runs the product
# route API, persistence, collision and ownership reconciliation against the VM.
check sysctl -w net.ipv4.ip_forward=1
check sysctl -w net.ipv6.conf.all.forwarding=1
check ip -4 route add unicast 198.51.100.9/32 via 192.0.2.2 dev wan0 metric 73 proto 242 table main
check ip -4 route add unicast 198.51.100.9/32 via 192.0.2.2 dev wan0 metric 190 proto 242 table main
check ip -6 route add unicast 2001:db8:3::9/128 via 2001:db8:2::2 dev wan0 metric 73 proto 242 table main
ip -4 route get fibmatch 198.51.100.9 >"$work/selected-route4"
check grep -F 'metric 73' "$work/selected-route4"
check positive_ping ip netns exec "$access" "$bb" ping -I peer_a -c 1 -W 2 198.51.100.9
check positive_ping ip netns exec "$access" "$bb" ping -6 -I peer_a -c 1 -W 2 2001:db8:3::9
check ip -4 route del unicast 198.51.100.9/32 via 192.0.2.2 dev wan0 metric 73 proto 242 table main
ip -4 route get fibmatch 198.51.100.9 >"$work/selected-route4-backup"
check grep -F 'metric 190' "$work/selected-route4-backup"
check positive_ping ip netns exec "$access" "$bb" ping -I peer_a -c 1 -W 2 198.51.100.9
check ip -4 route del unicast 198.51.100.9/32 via 192.0.2.2 dev wan0 metric 190 proto 242 table main
check ip -6 route del unicast 2001:db8:3::9/128 via 2001:db8:2::2 dev wan0 metric 73 proto 242 table main
for kind in blackhole unreachable prohibit; do
    check ip -4 route add "$kind" 198.51.100.9/32 metric 73 proto 242 table main
    check ip -6 route add "$kind" 2001:db8:3::9/128 metric 73 proto 242 table main
    ip -j -4 route show table main exact 198.51.100.9/32 >"$work/reject4-$kind.json"
    ip -j -6 route show table main exact 2001:db8:3::9/128 >"$work/reject6-$kind.json"
    check grep -E "\"type\"[[:space:]]*:[[:space:]]*\"$kind\"" "$work/reject4-$kind.json"
    check grep -E "\"type\"[[:space:]]*:[[:space:]]*\"$kind\"" "$work/reject6-$kind.json"
    check negative_ping ip netns exec "$access" "$bb" ping -I peer_a -c 1 -W 2 198.51.100.9
    check negative_ping ip netns exec "$access" "$bb" ping -6 -I peer_a -c 1 -W 2 2001:db8:3::9
    check ip -4 route del "$kind" 198.51.100.9/32 metric 73 proto 242 table main
    check ip -6 route del "$kind" 2001:db8:3::9/128 metric 73 proto 242 table main
done
check ip -4 route add unicast 198.51.100.9/32 via 192.0.2.2 dev wan0 metric 73 proto 242 table main
check ip -6 route add unicast 2001:db8:3::9/128 via 2001:db8:2::2 dev wan0 metric 73 proto 242 table main
check positive_ping ip netns exec "$access" "$bb" ping -I peer_a -c 1 -W 2 198.51.100.9
check positive_ping ip netns exec "$access" "$bb" ping -6 -I peer_a -c 1 -W 2 2001:db8:3::9
ip -j -4 route show table main >"$work/final-routes4.json"
ip -j -6 route show table main >"$work/final-routes6.json"
ip -j neigh show >"$work/final-neighbors.json"
cat "$work/final-routes4.json" "$work/final-routes6.json" "$work/final-neighbors.json"
echo 'NATIVE_ROUTE_PACKET_PROOF fixture=manual_linux ipv4_forwarded=1 ipv6_forwarded=1 lower_metric_selected=1 backup_metric_selected=1 blackhole_denied=1 unreachable_denied=1 prohibit_denied=1 restored_controls=1'
echo "AEGIS_CORE_M05_NETWORK_PASS checks=$checks"
