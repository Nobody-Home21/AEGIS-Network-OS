#!/bin/sh
# Diagnostic media only. A pristine child network namespace in a disposable
# AEGIS guest is mandatory. No appliance physical interface is ever changed.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ip() { /usr/sbin/ip "$@"; }
fail() { echo "AEGIS_CORE_M05_SERVICES_FAIL: $*"; exit 1; }
checks=0
check() { "$@" || fail "$*"; checks=$((checks + 1)); echo "PASS $checks: $*"; }

namespace_baseline() {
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
    # The source kernel supplies an inert sit0 in every fresh namespace. Accept
    # only its observed actual type/default endpoints alongside loopback, leave
    # it untouched, and reject every configured or unknown interface.
    baseline_kind=$(printf '%s\n' "$baseline_links" | awk '
        {
            if ($1 !~ /^[0-9]+:$/) bad=1
            down=0; links=0; looptype=0; sittype=0; sitinfo=0
            for (i=3; i<=NF; i++) {
                if ($i=="state") { if ($(i+1)=="DOWN") down++; else bad=1 }
                if ($i ~ /^link\//) {
                    links++
                    if ($i=="link/loopback" && $(i+1)=="00:00:00:00:00:00" && $(i+2)=="brd" && $(i+3)=="00:00:00:00:00:00") looptype++
                    if ($i=="link/sit" && $(i+1)=="0.0.0.0" && $(i+2)=="brd" && $(i+3)=="0.0.0.0") sittype++
                }
                if ($i=="sit" && $(i+1)=="ip6ip" && $(i+2)=="remote" && $(i+3)=="any" && $(i+4)=="local" && $(i+5)=="any") sitinfo++
                if ($i=="alias" || $i=="master") bad=1
            }
            if (down!=1 || links!=1) bad=1
            if ($2=="lo:" && $3=="<LOOPBACK>" && looptype==1 && sittype==0 && sitinfo==0) lo++
            else if ($2=="sit0@NONE:" && $3=="<NOARP>" && sittype==1 && looptype==0 && sitinfo==1) sit++
            else bad=1
        }
        END {
            if (bad || lo!=1 || sit>1 || NR!=lo+sit) exit 1
            if (sit==1) print "loopback-plus-inert-sit0"; else print "loopback-only"
        }') || fail 'namespace baseline contains an unknown or configured interface'
    echo "NATIVE_NAMESPACE_BASELINE kind=$baseline_kind child_isolated=1 active_links=0 addresses=0 routes=0"
}

namespace_baseline

fixtures=${AEGIS_CORE_SERVICES_FIXTURES:-${AEGIS_SERVICES_FIXTURES:-/tests/policy-fixtures}}
probe=${AEGIS_CORE_SERVICES_PROBE:-/run/verify/core-services-probe}
[ -x "$probe" ] || fail 'compiled core-services-probe is required'
for fixture in dns-advanced dns-lan-only dns-client-only dns-disabled; do
    [ -f "$fixtures/$fixture.json" ] || fail "typed policy fixture missing: $fixture"
done
work=/run/aegis-core-m05-services-$$
client=core-svc-client-$$
mkdir -m 755 "$work"
mkdir -m 700 "$work/leases"
chown nobody:nogroup "$work/leases"
printf '%s\n' disposable-qemu-core-services-namespace-only >/run/aegis-core-m05-services-probe-authorized

stop_owned() {
    stop_file=$1
    if [ ! -f "$stop_file" ]; then return 0; fi
    stop_pid=$(cat "$stop_file")
    case "$stop_pid" in ''|*[!0-9]*) return 1 ;; esac
    if [ -r "/proc/$stop_pid/cmdline" ] && grep -a -F "$work" "/proc/$stop_pid/cmdline" >/dev/null 2>&1; then
        kill "$stop_pid" || return 1
        for stop_attempt in 1 2 3; do
            [ ! -d "/proc/$stop_pid" ] && break
            sleep 1
        done
        # A lingering zombie has no sockets, but any still-running process must
        # be reported rather than letting the next phase reuse its listener.
        if [ -r "/proc/$stop_pid/stat" ]; then
            awk '$3!="Z" {exit 1}' "/proc/$stop_pid/stat" || return 1
        fi
    fi
    rm -f "$stop_file"
}
cleanup() {
    stop_owned "$work/router.pid" 2>/dev/null || :
    stop_owned "$work/system.pid" 2>/dev/null || :
    stop_owned "$work/upstream.pid" 2>/dev/null || :
    ip netns del "$client" 2>/dev/null || :
    ip link del lan0 2>/dev/null || :
    rm -f /run/aegis-core-m05-services-probe-authorized
}
trap cleanup EXIT HUP INT TERM

for fixture in dns-advanced dns-lan-only dns-client-only dns-disabled; do
    check aegis check --config "$fixtures/$fixture.json"
    check aegis compile-dnsmasq --config "$fixtures/$fixture.json" --output "$work/$fixture.conf"
    check aegis compile-system-dns --config "$fixtures/$fixture.json" --output "$work/$fixture.system.conf"
    check dnsmasq --test --conf-file="$work/$fixture.conf"
    check dnsmasq --test --conf-file="$work/$fixture.system.conf"
done

ip netns add "$client"
ip link add lan0 type veth peer name client0
ip link set client0 netns "$client"
ip link set lo up
ip address add 192.168.50.1/24 dev lan0
ip -6 address add 2001:db8::1/64 dev lan0 nodad
ip link set lan0 up
ip netns exec "$client" ip link set lo up
ip netns exec "$client" ip link set client0 address 02:11:22:33:44:55
ip netns exec "$client" ip address add 192.168.50.9/24 dev client0
ip netns exec "$client" ip -6 address add 2001:db8::9/64 dev client0 nodad
ip netns exec "$client" ip link set client0 up
# This route exists only inside the peer namespace. It selects the synthetic
# interface for limited broadcast without reaching any physical guest network.
ip netns exec "$client" ip route add default via 192.168.50.1

cat >"$work/upstream.conf" <<'EOF'
bind-dynamic
interface=client0
no-resolv
no-hosts
cache-size=0
local-ttl=120
local=/corp.example/
local=/public.example/
host-record=private.corp.example,10.66.0.9
host-record=private.public.example,10.77.0.9
EOF
check ip netns exec "$client" dnsmasq --test --conf-file="$work/upstream.conf"
check ip netns exec "$client" dnsmasq --conf-file="$work/upstream.conf" --pid-file="$work/upstream.pid" --user=nobody --group=nogroup --log-facility="$work/upstream.log"
check "$probe" upstream-control

start_main() {
    dnsmasq --conf-file="$work/$1.conf" --pid-file="$work/router.pid" --user=nobody --group=nogroup --dhcp-leasefile="$work/leases/leases" --log-queries --log-facility="$work/router-$1.log"
}
dhcp_wire() {
    ip netns exec "$client" "$probe" dhcp >"$work/dhcp-wire" || { cat "$work/dhcp-wire"; return 1; }
    cat "$work/dhcp-wire"
    lease_address=$(sed -n 's/^DHCP_LEASE_ADDRESS=//p' "$work/dhcp-wire")
    [ -n "$lease_address" ] || return 1
    for lease_attempt in 1 2 3; do
        if [ -f "$work/leases/leases" ] && grep -F "02:11:22:33:44:55 $lease_address dynamic-probe " "$work/leases/leases" >/dev/null; then return 0; fi
        sleep 1
    done
    return 1
}

# Shared mode retains a single source of truth for dynamic DHCP hostname DNS.
check start_main dns-advanced
check "$probe" loopback-records
check ip netns exec "$client" "$probe" lan-records
check "$probe" loopback-forwarding
check ip netns exec "$client" "$probe" lan-forwarding
check grep -F 'possible DNS-rebind attack detected: private.public.example' "$work/router-dns-advanced.log"
check dhcp_wire
check "$probe" loopback-lease "$lease_address"
check ip netns exec "$client" "$probe" lan-lease "$lease_address"
echo CORE_DNS_MODE_PASS=shared

# LAN-only mode is a native bind exclusion; no nft rule hides a wrong listener.
check stop_owned "$work/router.pid"
check start_main dns-lan-only
check "$probe" loopback-denied
check ip netns exec "$client" "$probe" lan-records
check ip netns exec "$client" "$probe" lan-lease "$lease_address"
check dhcp_wire
echo CORE_DNS_MODE_PASS=lan-only

# The independent local resolver never opens LAN sockets. DHCP stays active in
# the separate port=0 instance, and its dynamic-name limitation is explicit.
check stop_owned "$work/router.pid"
check start_main dns-client-only
check dnsmasq --conf-file="$work/dns-client-only.system.conf" --pid-file="$work/system.pid" --user=nobody --group=nogroup --log-queries --log-facility="$work/system.log"
check "$probe" loopback-records
check "$probe" loopback-forwarding
check ip netns exec "$client" "$probe" lan-denied
check dhcp_wire
check "$probe" dedicated-lease-unshared
echo CORE_DNS_MODE_PASS=dedicated

# Turning both DNS services off continues to offer the independently enabled
# DHCP pool and its typed options, without a DNS UDP or TCP listener.
check stop_owned "$work/router.pid"
check stop_owned "$work/system.pid"
check start_main dns-disabled
check "$probe" loopback-denied
check ip netns exec "$client" "$probe" lan-denied
check dhcp_wire
echo CORE_DNS_MODE_PASS=disabled

echo "AEGIS_CORE_M05_SERVICES_CHECKS=$checks"
echo AEGIS_CORE_M05_SERVICES_PASS
