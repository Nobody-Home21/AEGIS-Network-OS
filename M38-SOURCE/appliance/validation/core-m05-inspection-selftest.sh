#!/bin/sh
# Diagnostic media only: compile existing product policy fixtures, then reuse
# the harmless historical IDS/IPS markers against the shipped NFQUEUE engine.
# This exercises native compatibility, not production sensor supervision or
# privilege-drop behavior. Every fixture process/log lives under a private
# work directory; physical interfaces and product runtime files stay outside.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ip() { /usr/sbin/ip "$@"; }
fail() { echo "AEGIS_CORE_M05_INSPECTION_FAIL: $*" >&2; exit 1; }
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
    echo "NATIVE_NAMESPACE_BASELINE kind=$baseline_kind child_isolated=1 active_links=0 addresses=0 routes=0"
}


namespace_baseline
[ "$(id -u)" = 0 ] || fail 'root in the disposable appliance is required'
baseline_tables=$(nft list tables) || fail 'namespace firewall inventory unavailable'
[ -z "$baseline_tables" ] || fail 'the diagnostic namespace must have no existing firewall tables'
bb=${AEGIS_TEST_BUSYBOX:-busybox}
[ -x /usr/bin/suricata ] || fail 'shipped Suricata is required; inspection cannot be skipped'
[ -x /usr/bin/curl ] || fail 'shipped curl is required'
command -v "$bb" >/dev/null || fail 'diagnostic BusyBox is required'
for applet in timeout httpd; do
    "$bb" --list | grep -x "$applet" >/dev/null || fail "diagnostic BusyBox lacks $applet"
done
# A hard outer bound also covers native syntax/engine shutdown failures. TERM
# gives the inner EXIT trap time to stop only its identified fixture processes.
case "${1:-}" in
    '') exec "$bb" timeout -k 25 120 sh "$0" --bounded ;;
    --bounded) ;;
    *) fail 'unexpected diagnostic argument' ;;
esac
inspection_family=${AEGIS_INSPECTION_FAMILY:-ipv4}
case "$inspection_family" in
    ipv4)
        ping_applet=ping
        remote_host=192.0.2.2
        http_listen=8080
        http_origin=http://192.0.2.2:8080
        ;;
    ipv6)
        ping_applet=ping6
        remote_host=fd42:0::2
        http_listen='[fd42:0::2]:8080'
        http_origin='http://[fd42:0::2]:8080'
        ;;
    *) fail 'AEGIS_INSPECTION_FAMILY must be ipv4 or ipv6' ;;
esac
"$bb" --list | grep -x "$ping_applet" >/dev/null || fail "diagnostic BusyBox lacks $ping_applet"
echo "AEGIS_INSPECTION_FAMILY=$inspection_family"
fixtures=${AEGIS_INSPECTION_FIXTURES:-/tests/policy-fixtures}
for fixture in 01-default 03-features-ips-closed 04-features-ips-bypass; do
    [ -f "$fixtures/$fixture.json" ] && [ -f "$fixtures/$fixture.nft" ] || fail "missing policy fixture: $fixture"
done
[ -f /tests/suricata.yaml ] && [ -f /tests/selftest.rules ] || fail 'shipped harmless sensor fixtures are required'
work=/run/aegis-core-m05-inspection-$$
client=core-ips-client-$$
remote=core-ips-remote-$$
sensor_exe=$(readlink -f /usr/bin/suricata) || fail 'sensor executable identity unavailable'
http_exe=$(readlink -f "$(command -v "$bb")") || fail 'HTTP fixture executable identity unavailable'
umask 077
mkdir "$work"
mkdir "$work/log" "$work/www"
client_created=0
remote_created=0
sensor_pid=
sensor_start=
sensor_args=
http_pid=
http_start=
http_args=
inspection_complete=0

owned_identity() {
    awk '
        NR==1 {
            if (!sub(/^[0-9]+ \(.*\) /, "") || NF<20 || $20 !~ /^[0-9]+$/ || $1 !~ /^[A-Za-z]$/) bad=1
            else identity=$20 " " $1
        }
        END {if (bad || NR!=1) exit 1; print identity}
    ' "/proc/$1/stat"
}
argv_hash() { sha256sum "/proc/$1/cmdline" | awk '{print $1}'; }
expected_hash() { printf '%s\000' "$@" | sha256sum | awk '{print $1}'; }
record_failure() {
    record_observed_exe=$(readlink "/proc/$record_pid/exe" 2>/dev/null || :)
    record_observed_args=$(argv_hash "$record_pid" 2>/dev/null || :)
    record_observed_identity=$(owned_identity "$record_pid" 2>/dev/null || :)
    [ -n "$record_observed_identity" ] || record_observed_identity='unavailable ?'
    record_exe_matches=false; record_args_match=false
    [ "$record_observed_exe" != "$record_exe" ] || record_exe_matches=true
    [ "$record_observed_args" != "$record_args" ] || record_args_match=true
    printf 'PROCESS_IDENTITY_FAILURE reason=%.32s pid=%.12s expected_exe=%.256s observed_exe=%.256s expected_argv_sha256=%.64s observed_argv_sha256=%.64s exe_matches=%s argv_matches=%s start=%.20s state=%.1s\n' \
        "$record_reason" "$record_pid" "$record_exe" "${record_observed_exe:-unavailable}" \
        "$record_args" "${record_observed_args:-unavailable}" "$record_exe_matches" "$record_args_match" \
        "${record_observed_identity%% *}" "${record_observed_identity#* }" >&2
}
record_process() {
    record_pid=$1; record_exe=$2; record_args=$3
    record_reason=timeout
    for record_attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ "$(readlink "/proc/$record_pid/exe" 2>/dev/null || :)" = "$record_exe" ] &&
           [ "$(argv_hash "$record_pid" 2>/dev/null || :)" = "$record_args" ]; then
            if ! record_identity=$(owned_identity "$record_pid"); then record_reason=identity_unavailable; break; fi
            if [ "${record_identity#* }" = Z ]; then record_reason=zombie; break; fi
            printf '%s\n' "${record_identity%% *}"
            return 0
        fi
        if ! kill -0 "$record_pid" 2>/dev/null; then record_reason=exited; break; fi
        sleep 0.2
    done
    record_failure
    return 1
}
stop_owned() {
    stop_pid=$1; stop_exe=$2; stop_args=$3; stop_start=$4
    [ -n "$stop_pid" ] || return 0
    case "$stop_pid" in ''|0*|1|*[!0-9]*) return 1 ;; esac
    if [ ! -d "/proc/$stop_pid" ]; then return 0; fi
    case "$stop_start" in ''|*[!0-9]*) return 1 ;; esac
    stop_identity=$(owned_identity "$stop_pid") || return 1
    [ "${stop_identity%% *}" = "$stop_start" ] || return 1
    if [ "${stop_identity#* }" = Z ]; then wait "$stop_pid" 2>/dev/null || :; return 0; fi
    [ "$(readlink "/proc/$stop_pid/exe")" = "$stop_exe" ] || return 1
    [ "$(argv_hash "$stop_pid")" = "$stop_args" ] || return 1
    # Recheck birth identity immediately before signalling a recorded PID.
    stop_identity=$(owned_identity "$stop_pid") || return 1
    [ "${stop_identity%% *}" = "$stop_start" ] || return 1
    kill -TERM "$stop_pid" || return 1
    for stop_attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ ! -d "/proc/$stop_pid" ]; then wait "$stop_pid" 2>/dev/null || :; return 0; fi
        if ! stop_identity=$(owned_identity "$stop_pid" 2>/dev/null); then
            [ ! -d "/proc/$stop_pid" ] && return 0
            return 1
        fi
        [ "${stop_identity%% *}" = "$stop_start" ] || return 1
        if [ "${stop_identity#* }" = Z ]; then wait "$stop_pid" 2>/dev/null || :; return 0; fi
        [ "$stop_attempt" = 10 ] || sleep 1
    done
    return 1
}
cleanup() {
    cleanup_status=$?
    trap - EXIT HUP INT TERM
    stop_owned "$sensor_pid" "$sensor_exe" "$sensor_args" "$sensor_start" || cleanup_status=1
    stop_owned "$http_pid" "$http_exe" "$http_args" "$http_start" || cleanup_status=1
    [ "$client_created" = 0 ] || ip netns del "$client" 2>/dev/null || cleanup_status=1
    [ "$remote_created" = 0 ] || ip netns del "$remote" 2>/dev/null || cleanup_status=1
    if [ "$cleanup_status" -ne 0 ]; then
        echo "AEGIS_CORE_M05_INSPECTION_FAIL: diagnostic or owned-process cleanup failed; private logs: $work" >&2
        [ ! -f "$work/sensor.log" ] || "$bb" tail -c 16384 "$work/sensor.log"
        if [ -f "$work/log/eve.json" ]; then
            echo "AEGIS_INSPECTION_EVE_TAIL_BEGIN family=$inspection_family max_bytes=16384"
            "$bb" tail -c 16384 "$work/log/eve.json" || :
            printf '\nAEGIS_INSPECTION_EVE_TAIL_END\n'
        fi
    elif [ "$inspection_complete" = 1 ]; then
        echo "NATIVE_INSPECTION_SCOPE family=$inspection_family compiler=shipped_aegis sensor=shipped_suricata topology=isolated_fixture production_supervision=not_tested"
        echo "AEGIS_CORE_M05_INSPECTION_PASS checks=$checks"
    fi
    exit "$cleanup_status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

check /usr/bin/suricata -V
for fixture in 01-default 03-features-ips-closed 04-features-ips-bypass; do
    check "$bb" timeout -k 2 10 aegis compile --config "$fixtures/$fixture.json" --output "$work/$fixture.nft"
    check cmp "$work/$fixture.nft" "$fixtures/$fixture.nft"
    check "$bb" timeout -k 2 5 nft -c -f "$work/$fixture.nft"
done
# Only synthetic veths are created in the verified empty child namespace.
ip netns add "$client"; client_created=1
ip netns add "$remote"; remote_created=1
ip link add lan0 type veth peer name client0
ip link add wan0 type veth peer name remote0
ip link set client0 netns "$client"
ip link set remote0 netns "$remote"
case "$inspection_family" in
    ipv4)
        ip address add 192.168.50.1/24 dev lan0
        ip address add 192.0.2.1/24 dev wan0
        ;;
    ipv6)
        # These fixed addresses exist only in three freshly owned namespaces.
        # Skip DAD for these synthetic endpoints, without changing a host sysctl.
        ip -6 address add fd42:50::1/64 dev lan0 nodad
        ip -6 address add fd42:0::1/64 dev wan0 nodad
        ;;
esac
ip link set lo up
ip link set lan0 up
ip link set wan0 up
ip netns exec "$client" ip link set lo up
ip netns exec "$client" ip link set client0 up
ip netns exec "$remote" ip link set lo up
ip netns exec "$remote" ip link set remote0 up
case "$inspection_family" in
    ipv4)
        ip netns exec "$client" ip address add 192.168.50.100/24 dev client0
        ip netns exec "$client" ip route add default via 192.168.50.1
        ip netns exec "$remote" ip address add 192.0.2.2/24 dev remote0
        ip netns exec "$remote" ip route add 192.168.50.0/24 via 192.0.2.1
        sysctl -w net.ipv4.ip_forward=1
        ;;
    ipv6)
        ip netns exec "$client" ip -6 address add fd42:50::100/64 dev client0 nodad
        ip netns exec "$client" ip -6 route add default via fd42:50::1
        ip netns exec "$remote" ip -6 address add fd42:0::2/64 dev remote0 nodad
        ip netns exec "$remote" ip -6 route add fd42:50::/64 via fd42:0::1
        sysctl -w net.ipv6.conf.all.forwarding=1
        ;;
esac
positive_ping() {
    for ping_attempt in 1 2 3; do
        ip netns exec "$client" "$bb" "$ping_applet" -c 1 -W 2 "$remote_host" && return 0
    done
    return 1
}
absent_listener() {
    if [ ! -e /proc/net/netfilter/nfnetlink_queue ]; then
        echo 'NFQUEUE listener inventory is missing' >&2
        return 1
    fi
    queue_contents=$(cat /proc/net/netfilter/nfnetlink_queue) || {
        echo 'NFQUEUE listener inventory cannot be read' >&2
        return 1
    }
    [ -z "$queue_contents" ]
}
deny_ping() {
    if ip netns exec "$client" "$bb" "$ping_applet" -c 1 -W 1 "$remote_host"; then return 1; else denied_ping_exit=$?; fi
    [ "$denied_ping_exit" = 1 ]
}
check "$bb" timeout -k 2 5 nft -f "$work/01-default.nft"
check positive_ping
check absent_listener
check "$bb" timeout -k 2 5 nft -f "$work/03-features-ips-closed.nft"
check deny_ping
check "$bb" timeout -k 2 5 nft -f "$work/04-features-ips-bypass.nft"
check positive_ping

cp /tests/selftest.rules "$work/selftest.rules"
awk -v work="$work" -v family="$inspection_family" '
    /^default-log-dir:/ {print "default-log-dir: " work "/log"; logs++; next}
    /^default-rule-path:/ {print "default-rule-path: " work; rules++; next}
    family=="ipv6" && /^    HOME_NET:/ {print "    HOME_NET: \"[fd42:50::/64]\""; homes++; next}
    {print}
    END {if (logs!=1 || rules!=1 || (family=="ipv6" && homes!=1)) exit 1}
' /tests/suricata.yaml >"$work/suricata.yaml" || fail 'unexpected sensor fixture path configuration'
printf '\nunix-command:\n  enabled: no\n' >>"$work/suricata.yaml"
printf 'ordinary allowed page\n' >"$work/www/index.html"
printf 'harmless IDS fixture\n' >"$work/www/aegis-ids-test"
printf 'harmless IPS fixture\n' >"$work/www/aegis-ips-test"
http_args=$(expected_hash "$bb" httpd -f -p "$http_listen" -h "$work/www")
# Bypass the ip() shell function for this asynchronous exec chain: $! must
# identify the eventual HTTP executable, not a shell waiting for its child.
/usr/sbin/ip netns exec "$remote" "$bb" httpd -f -p "$http_listen" -h "$work/www" >"$work/httpd.log" 2>&1 &
http_pid=$!
http_start=$(record_process "$http_pid" "$http_exe" "$http_args") || fail 'HTTP fixture process identity unavailable'
check "$bb" timeout -k 2 20 /usr/bin/suricata -T -c "$work/suricata.yaml" -S "$work/selftest.rules" -l "$work/log" --pidfile "$work/validation.pid"
sensor_args=$(expected_hash /usr/bin/suricata -c "$work/suricata.yaml" -S "$work/selftest.rules" -l "$work/log" -q 0 --pidfile "$work/sensor.pid")
/usr/bin/suricata -c "$work/suricata.yaml" -S "$work/selftest.rules" -l "$work/log" -q 0 --pidfile "$work/sensor.pid" >"$work/sensor.log" 2>&1 &
sensor_pid=$!
sensor_start=$(record_process "$sensor_pid" "$sensor_exe" "$sensor_args") || fail 'sensor fixture process identity unavailable'
queue_ready() {
    for queue_attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        kill -0 "$sensor_pid" 2>/dev/null || return 1
        if awk 'NF {if ($1!=0 || NF<8) bad=1; rows++} END {exit bad || rows!=1}' /proc/net/netfilter/nfnetlink_queue 2>/dev/null; then return 0; fi
        sleep 1
    done
    return 1
}
check queue_ready
check "$bb" timeout -k 2 5 nft -f "$work/03-features-ips-closed.nft"
positive_http() {
    http_name=$1
    for http_attempt in 1 2 3; do
        if ip netns exec "$client" /usr/bin/curl --noproxy '*' --fail --silent --show-error --max-time 4 \
            "$http_origin/$http_name" -o "$work/response" && cmp "$work/response" "$work/www/$http_name"; then return 0; fi
    done
    return 1
}
check positive_http index.html
check positive_http aegis-ids-test
if ip netns exec "$client" /usr/bin/curl --noproxy '*' --fail --silent --show-error --max-time 4 \
    "$http_origin/aegis-ips-test" -o "$work/blocked-response" -w '%{http_code}' >"$work/blocked-code"; then
    fail 'inline IPS marker reached the client'
else
    blocked_exit=$?
fi
case "$blocked_exit" in 28|52|56) ;; *) fail "unexpected negative HTTP exit $blocked_exit" ;; esac
check test "$(cat "$work/blocked-code")" = 000
check positive_http index.html
check stop_owned "$sensor_pid" "$sensor_exe" "$sensor_args" "$sensor_start"
sensor_pid=
eve_marker() {
    awk -v family="$inspection_family" -v signature="$1" -v action="$2" '
        # Suricata can emit expanded, zero-padded IPv6. Compare eight
        # validated hextets, retaining exact endpoints across spellings.
        function ipv6_key(value, gap, left, right, a, b, na, nb, i, part, out) {
            value=tolower(value)
            if (length(value)>39 || value ~ /[^0-9a-f:]/) return ""
            gap=index(value,"::")
            if (gap) {
                left=substr(value,1,gap-1); right=substr(value,gap+2)
                if (index(right,"::")) return ""
                na=(left=="" ? 0 : split(left,a,":"))
                nb=(right=="" ? 0 : split(right,b,":"))
                if (na+nb>=8) return ""
            } else {
                na=split(value,a,":"); nb=0
                if (na!=8) return ""
            }
            out=""
            for (i=1;i<=8;i++) {
                part=(i<=na ? a[i] : (i>8-nb ? b[i-(8-nb)] : "0"))
                if (length(part)<1 || length(part)>4 || part ~ /[^0-9a-f]/) return ""
                sub(/^0+/,"",part)
                if (part=="") part="0"
                out=out (i==1 ? "" : ":") part
            }
            return out
        }
        function ip_field(line, key, pattern, value) {
            pattern="\"" key "\"[[:space:]]*:[[:space:]]*\"[^\"]*\""
            if (!match(line,pattern)) return ""
            value=substr(line,RSTART,RLENGTH)
            sub(/^[^:]*:[[:space:]]*"/,"",value); sub(/"$/,"",value)
            return ipv6_key(value)
        }
        BEGIN {
            sid="\"signature_id\"[[:space:]]*:[[:space:]]*" signature "[,}]"
            verdict="\"action\"[[:space:]]*:[[:space:]]*\"" action "\""
        }
        $0 ~ sid && $0 ~ verdict {
            if (family=="ipv4" ||
                (ip_field($0,"src_ip")=="fd42:50:0:0:0:0:0:100" &&
                 ip_field($0,"dest_ip")=="fd42:0:0:0:0:0:0:2" &&
                 $0 ~ /"proto"[[:space:]]*:[[:space:]]*"TCP"/)) found=1
        }
        END {exit !found}
    ' "$work/log/eve.json"
}
check eve_marker 1000001 allowed
check eve_marker 1000002 blocked
check absent_listener
check deny_ping
check "$bb" timeout -k 2 5 nft -f "$work/01-default.nft"
check positive_http index.html
check stop_owned "$http_pid" "$http_exe" "$http_args" "$http_start"
http_pid=
inspection_complete=1
