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

fixtures=${AEGIS_CORE_SERVICES_FIXTURES:-${AEGIS_SERVICES_FIXTURES:-/tests/policy-fixtures}}
probe=${AEGIS_CORE_SERVICES_PROBE:-/run/verify/core-services-probe}
[ -x "$probe" ] || fail 'compiled core-services-probe is required'
for fixture in dns-advanced dns-lan-only dns-client-only dns-disabled; do
    [ -f "$fixtures/$fixture.json" ] || fail "typed policy fixture missing: $fixture"
done
work=/run/aegis-core-m05-services-$$
client=core-svc-client-$$
dnsmasq_exe=$(readlink -f "$(command -v dnsmasq)") || fail 'dnsmasq executable identity unavailable'
router_config=$work/dns-advanced.conf
mkdir -m 755 "$work"
mkdir -m 700 "$work/leases"
chown nobody:nogroup "$work/leases"
printf '%s\n' disposable-qemu-core-services-namespace-only >/run/aegis-core-m05-services-probe-authorized

owned_process_identity() {
    # Strip the parenthesized comm before counting fields; it may contain spaces.
    # Field 22 (start time) distinguishes a reused PID during the bounded wait.
    awk '
        NR==1 {
            if (!sub(/^[0-9]+ \(.*\) /, "") || NF<20 || $20 !~ /^[0-9]+$/ || $1 !~ /^[A-Za-z]$/) bad=1
            else identity=$20 " " $1
        }
        END {if (bad || NR!=1) exit 1; print identity}
    ' "/proc/$1/stat"
}

stop_owned() {
    stop_file=$1
    stop_config=$2
    [ ! -L "$stop_file" ] || return 1
    if [ ! -e "$stop_file" ]; then return 0; fi
    [ -f "$stop_file" ] || return 1
    stop_pid=$(cat "$stop_file") || return 1
    case "$stop_pid" in ''|0*|1|*[!0-9]*) return 1 ;; esac
    if [ ! -d "/proc/$stop_pid" ]; then rm -f "$stop_file"; return; fi
    stop_identity=$(owned_process_identity "$stop_pid") || return 1
    stop_start=${stop_identity%% *}
    # A dead child can remain a zombie until reaped, but it owns no sockets.
    if [ "${stop_identity#* }" = Z ]; then rm -f "$stop_file"; return; fi
    [ "$(readlink "/proc/$stop_pid/exe")" = "$dnsmasq_exe" ] || return 1
    # The engineering BusyBox grep misses later NUL-delimited argv with -a;
    # the source BusyBox lacks -z. Convert NUL separators explicitly,
    # rejecting embedded newlines before checking complete argument values.
    stop_lines=$(wc -l <"/proc/$stop_pid/cmdline") || return 1
    [ "$stop_lines" -eq 0 ] || return 1
    stop_arguments=$(tr '\000' '\n' <"/proc/$stop_pid/cmdline") || return 1
    printf '%s\n' "$stop_arguments" | awk -v config="$stop_config" -v pidfile="$stop_file" -v executable="$dnsmasq_exe" '
        NR==1 {if ($0!="dnsmasq" && $0!=executable) bad=1; next}
        /^--conf-file/ || /^-C/ {if ($0=="--conf-file=" config) configs++; else bad=1}
        /^--pid-file/ || /^-x/ {if ($0=="--pid-file=" pidfile) pids++; else bad=1}
        END {exit bad || configs!=1 || pids!=1}
    ' || return 1
    stop_identity=$(owned_process_identity "$stop_pid") || return 1
    [ "${stop_identity%% *}" = "$stop_start" ] || return 1
    [ "$(readlink "/proc/$stop_pid/exe")" = "$dnsmasq_exe" ] || return 1
    kill -TERM "$stop_pid" || return 1
    for stop_attempt in 1 2 3 4; do
        if [ ! -d "/proc/$stop_pid" ]; then rm -f "$stop_file"; return; fi
        if ! stop_identity=$(owned_process_identity "$stop_pid" 2>/dev/null); then
            # PID1 may reap the child between the existence check and stat read.
            if [ ! -d "/proc/$stop_pid" ]; then rm -f "$stop_file"; return; fi
            return 1
        fi
        [ "${stop_identity%% *}" = "$stop_start" ] || return 1
        if [ "${stop_identity#* }" = Z ]; then rm -f "$stop_file"; return; fi
        [ "$stop_attempt" -eq 4 ] || sleep 1
    done
    # A running, changed or unknown owner is a failure. Preserve the PID file.
    return 1
}
cleanup() {
    cleanup_status=$?
    trap - EXIT HUP INT TERM
    cleanup_stop_failed=0
    stop_owned "$work/router.pid" "$router_config" || cleanup_stop_failed=1
    stop_owned "$work/system.pid" "$work/dns-client-only.system.conf" || cleanup_stop_failed=1
    stop_owned "$work/upstream.pid" "$work/upstream.conf" || cleanup_stop_failed=1
    if [ "$cleanup_stop_failed" -ne 0 ]; then
        echo 'AEGIS_CORE_M05_SERVICES_FAIL: refused or failed to stop a fixture process' >&2
        if [ "$cleanup_status" -eq 0 ]; then cleanup_status=1; fi
    fi
    ip netns del "$client" 2>/dev/null || :
    ip link del lan0 2>/dev/null || :
    rm -f /run/aegis-core-m05-services-probe-authorized
    exit "$cleanup_status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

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
    [ ! -e "$work/router.pid" ] && [ ! -L "$work/router.pid" ] || return 1
    router_config=$work/$1.conf
    dnsmasq --conf-file="$router_config" --pid-file="$work/router.pid" --user=nobody --group=nogroup --dhcp-leasefile="$work/leases/leases" --log-queries --log-facility="$work/router-$1.log"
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
check stop_owned "$work/router.pid" "$router_config"
check start_main dns-lan-only
check "$probe" loopback-denied
check ip netns exec "$client" "$probe" lan-records
check ip netns exec "$client" "$probe" lan-lease "$lease_address"
check dhcp_wire
echo CORE_DNS_MODE_PASS=lan-only

# The independent local resolver never opens LAN sockets. DHCP stays active in
# the separate port=0 instance, and its dynamic-name limitation is explicit.
check stop_owned "$work/router.pid" "$router_config"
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
check stop_owned "$work/router.pid" "$router_config"
check stop_owned "$work/system.pid" "$work/dns-client-only.system.conf"
check start_main dns-disabled
check "$probe" loopback-denied
check ip netns exec "$client" "$probe" lan-denied
check dhcp_wire
echo CORE_DNS_MODE_PASS=disabled

echo "AEGIS_CORE_M05_SERVICES_CHECKS=$checks"
echo AEGIS_CORE_M05_SERVICES_PASS
