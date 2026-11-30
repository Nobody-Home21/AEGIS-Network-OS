#!/bin/sh
# Diagnostic media only. Run in an otherwise empty child network namespace in
# a disposable AEGIS guest; never change the appliance's physical interfaces.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ip() { /usr/sbin/ip "$@"; }
fail() { echo "AEGIS_SERVICES_M04_FAIL: $*"; exit 1; }
checks=0
check() { "$@" || fail "$*"; checks=$((checks + 1)); echo "PASS $checks: $*"; }
probe_once() {
    probe_label=$1
    probe_attempt=$2
    shift 2
    probe_started=$(awk '{print $1}' /proc/uptime)
    if "$@"; then probe_exit=0; else probe_exit=$?; fi
    probe_finished=$(awk '{print $1}' /proc/uptime)
    probe_duration=$(awk -v started="$probe_started" -v finished="$probe_finished" 'BEGIN {printf "%.2f",finished-started}')
    echo "NATIVE_PROBE_ATTEMPT label=$probe_label attempt=$probe_attempt elapsed_seconds=$probe_duration exit=$probe_exit"
    return "$probe_exit"
}
positive_ping_ready() {
    convergence_label=$1
    shift
    for convergence_attempt in 1 2 3; do
        if probe_once "$convergence_label" "$convergence_attempt" "$@"; then return 0; fi
    done
    return 1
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

fixtures=${AEGIS_SERVICES_FIXTURES:-/tests/policy-fixtures}
probe=${AEGIS_SERVICES_PROBE:-/run/verify/services-probe}
bb=${AEGIS_TEST_BUSYBOX:-busybox}
[ -x "$probe" ] || fail 'compiled diagnostic services-probe is required'
policy=$fixtures/07-services-protocols.json
[ -f "$policy" ] || fail 'service fixture policy missing'
work=/run/aegis-services-m04-$$
client=svc-client-$$
remote=svc-remote-$$
mkdir -m 755 "$work"
mkdir -m 755 "$work/www"
mkdir -m 700 "$work/leases"
chown nobody:nogroup "$work/leases"
echo disposable-qemu-service-namespace-only >/run/aegis-services-probe-authorized
http_one=
http_two=
cleanup() {
    for pidfile in "$work/dnsmasq.pid" "$work/upstream.pid"; do
        if [ -f "$pidfile" ]; then
            pid=$(cat "$pidfile")
            case "$pid" in ''|*[!0-9]*) continue ;; esac
            if grep -a -F "$work" "/proc/$pid/cmdline" >/dev/null 2>&1; then kill "$pid" 2>/dev/null || :; fi
        fi
    done
    for pid in $http_one $http_two; do
        if grep -a -F "$work" "/proc/$pid/cmdline" >/dev/null 2>&1; then kill "$pid" 2>/dev/null || :; fi
    done
    ip netns del "$client" 2>/dev/null || :
    ip netns del "$remote" 2>/dev/null || :
    ip link del lan0 2>/dev/null || :
    ip link del wan0 2>/dev/null || :
    rm -f /run/aegis-services-probe-authorized
}
trap cleanup EXIT HUP INT TERM

check aegis check --config "$policy"
check aegis compile --config "$policy" --output "$work/firewall.nft"
check aegis compile-dnsmasq --config "$policy" --output "$work/dnsmasq.conf"
check cmp "$work/firewall.nft" "$fixtures/07-services-protocols.nft"
check cmp "$work/dnsmasq.conf" "$fixtures/07-services-protocols.dnsmasq.conf"
check dnsmasq --test --conf-file="$work/dnsmasq.conf"
check nft --check --file "$work/firewall.nft"
check nft --file "$work/firewall.nft"
check nft --file "$work/firewall.nft"

ip netns add "$client"
ip netns add "$remote"
ip link add lan0 type veth peer name client0
ip link add wan0 type veth peer name remote0
ip link set client0 netns "$client"
ip link set remote0 netns "$remote"
ip link set lo up
ip address add 192.168.50.1/24 dev lan0
ip address add 192.0.2.1/24 dev wan0
ip -6 address add 2001:db8:1::1/64 dev lan0 nodad
ip -6 address add 2001:db8:2::1/64 dev wan0 nodad
ip link set lan0 up
ip link set wan0 up
ip netns exec "$client" ip link set lo up
ip netns exec "$client" ip link set client0 address 02:11:22:33:44:55
ip netns exec "$client" ip link set client0 up
ip netns exec "$client" ip address add 192.168.50.20/24 dev client0
ip netns exec "$client" ip -6 address add 2001:db8:1::20/64 dev client0 nodad
ip netns exec "$client" ip route add default via 192.168.50.1
ip netns exec "$client" ip -6 route add default via 2001:db8:1::1
ip netns exec "$remote" ip link set lo up
ip netns exec "$remote" ip link set remote0 up
ip netns exec "$remote" ip address add 192.0.2.2/24 dev remote0
ip netns exec "$remote" ip -6 address add 2001:db8:2::2/64 dev remote0 nodad
ip netns exec "$remote" ip route add 192.168.50.0/24 via 192.0.2.1
ip netns exec "$remote" ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
check sysctl -w net.ipv4.ip_forward=1
check sysctl -w net.ipv6.conf.all.forwarding=1
check positive_ping_ready ipv4-forward ip netns exec "$client" ping -c 1 -W 2 192.0.2.2
check positive_ping_ready ipv6-forward ip netns exec "$client" "$bb" ping -6 -c 1 -W 2 2001:db8:2::2

# Native kernel wire proof, separate from the outer harness's product VLAN API
# transaction. Both VLAN peers live on this diagnostic namespace's veth only.
# Initiating from the router uses the fixture's existing output/established
# policy; no additional firewall rule or physical interface change is needed.
check ip link add link lan0 name lan0.37 type vlan id 37
check ip address add 192.168.37.1/30 dev lan0.37
check ip link set lan0.37 up
check ip netns exec "$client" ip link add link client0 name client0.38 type vlan id 38
check ip netns exec "$client" ip address add 192.168.37.2/30 dev client0.38
check ip netns exec "$client" ip link set client0.38 up
ip -d link show lan0.37 >"$work/vlan37-router"
check grep -F 'vlan protocol 802.1Q id 37' "$work/vlan37-router"
if probe_once vlan37-38-denial 1 ping -I lan0.37 -c 1 -W 2 192.168.37.2; then fail 'mismatched VLAN 37/38 tags unexpectedly communicated'; fi
checks=$((checks + 1)); echo "PASS $checks: mismatched VLAN 37/38 tags isolate the diagnostic peers"
check ip netns exec "$client" ip link del client0.38
check ip netns exec "$client" ip link add link client0 name client0.37 type vlan id 37
check ip netns exec "$client" ip address add 192.168.37.2/30 dev client0.37
check ip netns exec "$client" ip link set client0.37 up
ip netns exec "$client" ip -d link show client0.37 >"$work/vlan37-client"
check grep -F 'vlan protocol 802.1Q id 37' "$work/vlan37-client"
# The deliberate mismatch leaves unresolved neighbor state. Reset only this
# synthetic destination before starting the independent matching-tag phase.
ip neigh show to 192.168.37.2 dev lan0.37
check ip neigh flush to 192.168.37.2 dev lan0.37
vlan_ready=0
if positive_ping_ready vlan37-matched ping -I lan0.37 -c 1 -W 2 192.168.37.2; then vlan_ready=1; fi
if [ "$vlan_ready" != 1 ]; then
    ip neigh show to 192.168.37.2 dev lan0.37
    ip -s -d link show lan0.37
    ip netns exec "$client" ip -s -d link show client0.37
    ip -4 route show
    ip netns exec "$client" ip -4 route show
    nft list ruleset
    # One final diagnostic packet observes the failing route; it cannot turn
    # this failed assertion into a pass or change any filtering verdict.
    nft insert rule inet aegis output oifname lan0.37 ip daddr 192.168.37.2 meta nftrace set 1
    nft insert rule inet aegis input iifname lan0.37 ip saddr 192.168.37.2 meta nftrace set 1
    nft monitor trace >"$work/vlan37-trace" 2>&1 &
    trace_pid=$!
    sleep 1
    probe_once vlan37-failure-trace 1 ping -I lan0.37 -c 1 -W 2 192.168.37.2 || :
    kill "$trace_pid" 2>/dev/null || :
    wait "$trace_pid" 2>/dev/null || :
    cat "$work/vlan37-trace"
    fail 'matching VLAN37 peers did not exchange ICMP after three bounded attempts'
fi
checks=$((checks + 1)); echo "PASS $checks: matching VLAN37 peers exchanged an ICMP request/reply"
vlan_counters() {
    ip -s link show dev lan0.37 | awk '
        /RX:/ { getline; if ($2 > 0) received=1 }
        /TX:/ { getline; if ($2 > 0) sent=1 }
        END { exit !(received && sent) }'
}
check vlan_counters
echo 'VLAN37_WIRE_PROOF: isolated 802.1Q peers exchanged a tagged ICMP request/reply; mismatched tags failed'
check ip netns exec "$client" ip link del client0.37
check ip link del lan0.37

cat >"$work/upstream.conf" <<'EOF'
bind-dynamic
interface=remote0
no-resolv
no-hosts
cache-size=0
local-ttl=120
domain=fixture.example
local=/fixture.example/
# These are response comparisons only; no packets are sent to either address.
# The public answer exercises caching while TEST-NET exercises rebind denial.
host-record=cache.fixture.example,8.8.4.4
host-record=rebind.fixture.example,198.51.100.20
EOF
check ip netns exec "$remote" dnsmasq --test --conf-file="$work/upstream.conf"
check ip netns exec "$remote" dnsmasq --conf-file="$work/upstream.conf" --pid-file="$work/upstream.pid" --user=nobody --group=nogroup --log-queries --log-facility="$work/upstream-dns.log"
check dnsmasq --conf-file="$work/dnsmasq.conf" --pid-file="$work/dnsmasq.pid" --user=nobody --group=nogroup --dhcp-leasefile="$work/leases/leases" --log-queries --log-facility="$work/router-dns.log"
check ip netns exec "$client" "$probe" local
check ip netns exec "$client" "$probe" redirect
check ip netns exec "$remote" "$probe" wan-denied
check ip netns exec "$remote" "$probe" rebind-upstream
check ip netns exec "$client" "$probe" rebind-denied
check grep -F 'possible DNS-rebind attack detected: rebind.fixture.example' "$work/router-dns.log"
cache_probe() {
    if ip netns exec "$client" "$probe" cache; then return 0; fi
    echo 'CACHE_FAILURE_ROUTER_LOG:'
    tail -c 8192 "$work/router-dns.log"
    echo 'CACHE_FAILURE_UPSTREAM_LOG:'
    tail -c 8192 "$work/upstream-dns.log"
    return 1
}
check cache_probe
kill "$(cat "$work/upstream.pid")"
rm -f "$work/upstream.pid"
sleep 1
check cache_probe
echo 'CACHE_PROOF: upstream stopped before second successful query'

printf 'AEGIS harmless range fixture\n' >"$work/www/index.html"
ip netns exec "$remote" "$bb" httpd -f -p 8080 -h "$work/www" >"$work/http-8080.log" 2>&1 &
http_one=$!
ip netns exec "$remote" "$bb" httpd -f -p 8082 -h "$work/www" >"$work/http-8082.log" 2>&1 &
http_two=$!
ready=0
for attempt in 1 2 3 4 5; do
    if curl --silent --fail --max-time 1 http://192.0.2.2:8082/index.html >"$work/http-ready"; then ready=1; break; fi
    sleep 1
done
check test "$ready" = 1
check ip netns exec "$client" curl --silent --fail --max-time 3 http://192.0.2.2:8080/index.html
if ip netns exec "$client" curl --silent --fail --max-time 2 http://192.0.2.2:8082/index.html; then fail 'TCP port inside denied range was reachable'; fi
checks=$((checks + 1)); echo "PASS $checks: TCP range denies 8082 while adjacent 8080 is reachable"

counter_seen() {
    nft list chain "$1" "$2" "$3" | awk -v marker="$4" '
        index($0,"comment \"" marker "\"") { for(i=1;i<NF;i++) if($i=="packets" && $(i+1)>0) found=1 }
        END { exit !found }'
}
check counter_seen inet aegis forward manual:service-range-drop
check counter_seen inet aegis mangle_forward mangle:service-dscp
check counter_seen ip aegis_nat prerouting nat:service-dns-redirect
check ip netns exec "$client" "$probe" protocols
for protocol in igmp gre esp ah sctp udplite ipip ipv6 ospf pim vrrp; do
    check counter_seen inet aegis raw_prerouting "raw:probe-$protocol"
done

cat >"$work/dhcp-hook" <<EOF
#!/bin/sh
case "\$1" in
    bound|renew)
        printf '%s\n' "ip=\$ip" "subnet=\$subnet" "router=\$router" "dns=\$dns" "lease=\$lease" >"$work/acquired"
        ;;
esac
EOF
chmod 755 "$work/dhcp-hook"
ip netns exec "$client" ip -4 address flush dev client0 scope global
check ip netns exec "$client" udhcpc -f -q -n -t 3 -T 2 -i client0 -s "$work/dhcp-hook"
check grep -qx 'ip=192.168.50.20' "$work/acquired"
check grep -qx 'subnet=255.255.255.0' "$work/acquired"
check grep -qx 'router=192.168.50.1' "$work/acquired"
check grep -qx 'dns=192.168.50.1' "$work/acquired"
check grep -qx 'lease=3600' "$work/acquired"
lease_visible=0
for lease_attempt in 1 2 3; do
    if [ -f "$work/leases/leases" ]; then lease_visible=1; break; fi
    echo "LEASE_VISIBILITY_WAIT attempt=$lease_attempt expected=$work/leases/leases"
    sleep 1
done
if [ "$lease_visible" != 1 ]; then
    echo 'LEASE_FAILURE_ROUTER_LOG:'
    tail -c 8192 "$work/router-dns.log"
    echo 'LEASE_FAILURE_PATHS:'
    ls -ld "$work/leases" /var/lib/aegis /var/lib/aegis/dhcp 2>&1 || :
    ls -l "$work/leases/leases" /var/lib/aegis/dnsmasq.leases /var/lib/aegis/dhcp/leases 2>&1 || :
    echo 'LEASE_FAILURE_NATIVE_COMMAND:'
    tr '\000' ' ' <"/proc/$(cat "$work/dnsmasq.pid")/cmdline"
    echo
    fail 'DHCP lease was acknowledged but expected lease file did not appear within three seconds'
fi
check grep -q '02:11:22:33:44:55 192.168.50.20 ' "$work/leases/leases"
ip netns exec "$client" ip link set client0 down
ip netns exec "$client" ip link set client0 address 02:11:22:33:44:56
ip netns exec "$client" ip link set client0 up
rm -f "$work/acquired"
check ip netns exec "$client" udhcpc -f -q -n -t 3 -T 2 -i client0 -s "$work/dhcp-hook"
check grep -Eq '^ip=192\.168\.50\.11[0-9]$' "$work/acquired"
check grep -q '02:11:22:33:44:56 192.168.50.11' "$work/leases/leases"
echo "AEGIS_SERVICES_M04_CHECKS=$checks"
echo AEGIS_SERVICES_M04_PASS
