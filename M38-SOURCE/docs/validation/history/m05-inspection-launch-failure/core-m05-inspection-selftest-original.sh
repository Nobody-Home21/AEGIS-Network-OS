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
record_process() {
    record_pid=$1; record_exe=$2; record_args=$3
    for record_attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ "$(readlink "/proc/$record_pid/exe" 2>/dev/null || :)" = "$record_exe" ] &&
           [ "$(argv_hash "$record_pid" 2>/dev/null || :)" = "$record_args" ]; then
            record_identity=$(owned_identity "$record_pid") || return 1
            [ "${record_identity#* }" != Z ] || return 1
            printf '%s\n' "${record_identity%% *}"
            return 0
        fi
        kill -0 "$record_pid" 2>/dev/null || return 1
        sleep 0.2
    done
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
    elif [ "$inspection_complete" = 1 ]; then
        echo 'NATIVE_INSPECTION_SCOPE family=ipv4 compiler=shipped_aegis sensor=shipped_suricata topology=isolated_fixture production_supervision=not_tested'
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
ip address add 192.168.50.1/24 dev lan0
ip address add 192.0.2.1/24 dev wan0
ip link set lo up
ip link set lan0 up
ip link set wan0 up
ip netns exec "$client" ip link set lo up
ip netns exec "$client" ip link set client0 up
ip netns exec "$client" ip address add 192.168.50.100/24 dev client0
ip netns exec "$client" ip route add default via 192.168.50.1
ip netns exec "$remote" ip link set lo up
ip netns exec "$remote" ip link set remote0 up
ip netns exec "$remote" ip address add 192.0.2.2/24 dev remote0
ip netns exec "$remote" ip route add 192.168.50.0/24 via 192.0.2.1
sysctl -w net.ipv4.ip_forward=1
positive_ping() {
    for ping_attempt in 1 2 3; do
        ip netns exec "$client" "$bb" ping -c 1 -W 2 192.0.2.2 && return 0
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
    if ip netns exec "$client" "$bb" ping -c 1 -W 1 192.0.2.2; then return 1; else denied_ping_exit=$?; fi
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
awk -v work="$work" '
    /^default-log-dir:/ {print "default-log-dir: " work "/log"; logs++; next}
    /^default-rule-path:/ {print "default-rule-path: " work; rules++; next}
    {print}
    END {if (logs!=1 || rules!=1) exit 1}
' /tests/suricata.yaml >"$work/suricata.yaml" || fail 'unexpected sensor fixture path configuration'
printf '\nunix-command:\n  enabled: no\n' >>"$work/suricata.yaml"
printf 'ordinary allowed page\n' >"$work/www/index.html"
printf 'harmless IDS fixture\n' >"$work/www/aegis-ids-test"
printf 'harmless IPS fixture\n' >"$work/www/aegis-ips-test"
http_args=$(expected_hash "$bb" httpd -f -p 8080 -h "$work/www")
ip netns exec "$remote" "$bb" httpd -f -p 8080 -h "$work/www" >"$work/httpd.log" 2>&1 &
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
            "http://192.0.2.2:8080/$http_name" -o "$work/response" && cmp "$work/response" "$work/www/$http_name"; then return 0; fi
    done
    return 1
}
check positive_http index.html
check positive_http aegis-ids-test
if ip netns exec "$client" /usr/bin/curl --noproxy '*' --fail --silent --show-error --max-time 4 \
    http://192.0.2.2:8080/aegis-ips-test -o "$work/blocked-response" -w '%{http_code}' >"$work/blocked-code"; then
    fail 'inline IPS marker reached the client'
else
    blocked_exit=$?
fi
case "$blocked_exit" in 28|52|56) ;; *) fail "unexpected negative HTTP exit $blocked_exit" ;; esac
check test "$(cat "$work/blocked-code")" = 000
check positive_http index.html
check stop_owned "$sensor_pid" "$sensor_exe" "$sensor_args" "$sensor_start"
sensor_pid=
check awk '/"signature_id"[[:space:]]*:[[:space:]]*1000001[,}]/ && /"action"[[:space:]]*:[[:space:]]*"allowed"/ {found=1} END {exit !found}' "$work/log/eve.json"
check awk '/"signature_id"[[:space:]]*:[[:space:]]*1000002[,}]/ && /"action"[[:space:]]*:[[:space:]]*"blocked"/ {found=1} END {exit !found}' "$work/log/eve.json"
check absent_listener
check deny_ping
check "$bb" timeout -k 2 5 nft -f "$work/01-default.nft"
check positive_http index.html
check stop_owned "$http_pid" "$http_exe" "$http_args" "$http_start"
http_pid=
inspection_complete=1
