#!/bin/sh
# Uploaded and run only after the external VGA driver authenticates at tty1.
# This is a disposable guest test, never a startup service or network endpoint.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ip() { /usr/sbin/ip "$@"; }
# Read-only test observation; compact product BusyBox need not ship stat.
stat() { "${AEGIS_TEST_BUSYBOX:-busybox}" stat "$@"; }
checks=0
check() { "$@"; checks=$((checks+1)); echo "CONSOLE PASS $checks: $*"; }
state=/var/lib/aegis/controller
management=192.168.77.10
shadow_matches() {
    [ "$(awk -F: '$1 == "admin" {print $2}' /etc/shadow)" = "$(cat "$state/console-password.hash")" ]
}
root_locked() {
    awk -F: '$1 == "root" && ($2 == "!" || $2 == "*") {locked=1} END {exit !locked}' /etc/shadow
}
check test "$(tty)" = /dev/tty1
check test "$(id -u)" = 0
check test "$(id -un)" = admin
if grep -q 'ttyS\|console=serial' /proc/cmdline /etc/inittab; then
    echo 'FAIL: serial console configuration remains'; exit 1
fi
checks=$((checks+1)); echo "CONSOLE PASS $checks: no serial kernel console or getty"
check grep -q '^tty1::respawn:.*getty' /etc/inittab
check test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
check test "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 0
check test ! -f /run/aegis/setup-mode
# Source images must not inherit the Buildroot skeleton's public /tmp log alias.
# This gate runs in live mode unless a separate harness attaches an install disk.
check test ! -L /var/log
check test "$(stat -c %u /var/log)" = 0
check test "$(stat -c %a /var/log)" = 755
check test ! -L /var/lib
check test "$(readlink -f /var/lib/aegis)" = /var/lib/aegis
check test "$(stat -c %u /var/lib/aegis)" = 0
check test "$(stat -c %a /var/lib/aegis)" = 755
if awk '$2=="/var/lib/aegis" {found=1} END {exit !found}' /proc/mounts; then
    check awk '$2=="/var/lib/aegis" && $3=="ext4" {found=1} END {exit !found}' /proc/mounts
    echo 'STATE STORAGE: canonical state path is mounted from the installed filesystem.'
else
    check grep -qw 'aegis.ephemeral=1' /proc/cmdline
    echo 'STATE STORAGE: canonical live directory; persistent mounts require the separate installed-disk gate.'
fi
check test -s "$state/network.json"
check grep -Eq '"mode"[[:space:]]*:[[:space:]]*"router"' /run/aegis/startup.json
check test ! -e "$state/admin-default-password"
check test ! -e /run/aegis/console-bootstrap-password
if grep -q 'Initial password:' /run/aegis/console.issue; then
    echo 'FAIL: initial password remains in console banner after login'; exit 1
fi
checks=$((checks+1)); echo "CONSOLE PASS $checks: changed password is not displayed by the login banner"
check test "$(stat -c %a "$state/console-password.hash")" = 600
check test "$(stat -c %a "$state/network.json")" = 600
check test "$(stat -c %a /etc/shadow)" = 600
check shadow_matches
check root_locked
cp "$state/console-password.hash" /run/aegis/verify-console-hash
wan=; lan=
for path in /sys/class/net/*; do
    case "$(cat "$path/address")" in
        52:54:00:12:34:01) wan=${path##*/} ;;
        52:54:00:12:34:02) lan=${path##*/} ;;
    esac
done
check test "$wan" = wan0
check test "$lan" = lan0
ip -o link show "$wan" > /run/verify/wan-before
check grep -q 'state UP' /run/verify/wan-before
check test -s /run/aegis/dnsmasq.pid
check test -s "/run/aegis/udhcpc-$wan.pid"
check test -s "/run/aegis/udhcpc-$lan.pid"
check grep -q '"source":"dhcp"' /run/aegis/leases/lan0.json
check test -s /run/aegis/dnsmasq.conf
if grep -q '^dhcp-range=' /run/aegis/dnsmasq.conf; then
    echo 'FAIL: upstream DHCP LAN must not run a competing DHCP pool'; exit 1
fi
checks=$((checks+1)); echo "CONSOLE PASS $checks: DHCP-acquired LAN has no competing local DHCP pool"
if nft list table inet aegis_boot >/dev/null 2>&1; then
    echo 'FAIL: bootstrap guard remains after validated routing startup'; exit 1
fi
checks=$((checks+1)); echo "CONSOLE PASS $checks: bootstrap guard removed after validated automatic startup"
check nft list table inet aegis_access
ip -4 address show dev lan0 > /run/verify/lan-after
check grep -q "$management/24" /run/verify/lan-after
ip -4 address show dev wan0 > /run/verify/wan-after
check grep -q '10.0.2.' /run/verify/wan-after
ip route show default > /run/verify/route-after
echo 'QEMU WAN route table (restricted user networking):'
ip route show
# The isolated QEMU user network can omit a DHCP default-router option.
# Verify the acquired WAN subnet route here; the packet fixture separately
# exercises actual routing, default routes and NAT through two guest namespaces.
ip route get 10.0.2.2 > /run/verify/wan-route
check grep -q 'dev wan0' /run/verify/wan-route
check nslookup aegis.home.arpa "$management"
check pidof dnsmasq
port=$(cat /run/aegis/https-port)
umask 077
printf 'Authorization: Bearer %s\n' "$(cat "$state/token")" >/run/normal-auth.header
ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if /usr/bin/curl --silent --fail --max-time 1 --cacert "$state/tls/server.crt" "https://$management:$port/healthz" >/dev/null; then ready=1; break; fi
    sleep 1
done
check test "$ready" = 1
check pidof aegis
status=$(/usr/bin/curl --silent --max-time 3 --cacert "$state/tls/server.crt" -o /run/unauthenticated.json -w '%{http_code}' "https://$management:$port/api/status")
check test "$status" = 401
check /usr/bin/curl --silent --fail --max-time 3 --cacert "$state/tls/server.crt" -H @/run/normal-auth.header "https://$management:$port/api/status" -o /run/authenticated.json
check grep -q '"live_enforcement":true' /run/authenticated.json
check grep -q '"execution_mode":"appliance"' /run/authenticated.json
check grep -q '"mode":"router"' /run/authenticated.json
check test "$(stat -c %a "$state")" = 700
check test "$(stat -c %a "$state/token")" = 600
check test "$(stat -c %a "$state/tls/server.key")" = 600
check cmp "$state/console-password.hash" /run/aegis/verify-console-hash
if aegis expire --state-dir "$state" --apply >/run/second-broker.log 2>&1; then
    echo 'FAIL: second broker acquired active state'; exit 1
fi
check grep -q 'lock\|another' /run/second-broker.log
# Actual process and filesystem boundaries, after authenticated startup.
web_pid=$(cat /run/aegis/web.pid)
broker_pid=$(cat /run/aegis/controller.pid)
check grep -Eq '^Uid:[[:space:]]+0[[:space:]]+0[[:space:]]+0[[:space:]]+0$' "/proc/$broker_pid/status"
check grep -Eq '^Uid:[[:space:]]+65531[[:space:]]+65531[[:space:]]+65531[[:space:]]+65531$' "/proc/$web_pid/status"
check grep -Eq '^Gid:[[:space:]]+65531[[:space:]]+65531[[:space:]]+65531[[:space:]]+65531$' "/proc/$web_pid/status"
for field in CapEff CapPrm CapAmb; do check grep -Eq "^$field:[[:space:]]+0+$" "/proc/$web_pid/status"; done
check grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$web_pid/status"
thread_boundaries() {
    for task in "/proc/$web_pid/task/"*; do
        grep -Eq '^Uid:[[:space:]]+65531[[:space:]]+65531[[:space:]]+65531[[:space:]]+65531$' "$task/status" || return 1
        grep -Eq '^NoNewPrivs:[[:space:]]+1$' "$task/status" || return 1
        for field in CapEff CapPrm CapAmb; do grep -Eq "^$field:[[:space:]]+0+$" "$task/status" || return 1; done
    done
}
check thread_boundaries
check test "$(cat /proc/sys/kernel/kptr_restrict)" = 2
check test "$(cat /proc/sys/kernel/dmesg_restrict)" = 1
redirect_hardening() {
    for value in /proc/sys/net/ipv4/conf/*/accept_redirects /proc/sys/net/ipv4/conf/*/send_redirects /proc/sys/net/ipv6/conf/*/accept_redirects; do
        [ "$(cat "$value")" = 0 ] || return 1
    done
}
check redirect_hardening
check test "$(stat -c %a /run/aegis-control)" = 750
check test "$(stat -c %a /run/aegis-control/control.sock)" = 660
if [ -x /run/verify/control-probe ]; then
    check /run/verify/control-probe web
    check /run/verify/control-probe worker
else
    echo 'BOUNDARY PROBE NOT RUN: supply --control-probe to the host VGA gate.'
fi
echo 'FOOTPRINT: automatic routed startup before retained-evidence load, sensor disabled (KiB)'
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
grep -E '^(Name|VmRSS):' "/proc/$(cat /run/aegis/controller.pid)/status"
echo 'CONTROLLER FILE LIMIT: durable state and audit writes are not log-limited'
grep '^Max file size' "/proc/$(cat /run/aegis/controller.pid)/limits"
check awk '/^Max file size/ {if($4=="unlimited" && $5=="unlimited") ok=1} END {exit !ok}' "/proc/$(cat /run/aegis/controller.pid)/limits"
if [ "${1:-normal}" != console ]; then
    # Legitimate retained evidence produces a state snapshot larger than 1 MiB.
    summary=$(awk 'BEGIN {for(i=0;i<4000;i++) printf "x"}')
    timestamp=$(date +%s)
    for batch in 1 2 3 4 5 6 7 8 9; do
        {
            printf '{"events":['
            item=1
            while [ "$item" -le 32 ]; do
                [ "$item" = 1 ] || printf ','
                printf '{"id":"boot-validation-%s-%s","timestamp":%s,"source":"boot_validation","kind":"alert","src_ip":"192.168.77.100","dst_ip":"192.0.2.2","severity":1,"summary":"%s"}' "$batch" "$item" "$timestamp" "$summary"
                item=$((item+1))
            done
            printf ']}\n'
        } >/run/retained-evidence.json
        check /usr/bin/curl --silent --fail --max-time 5 --cacert "$state/tls/server.crt" -H @/run/normal-auth.header -H 'Content-Type: application/json' --data-binary @/run/retained-evidence.json "https://$management:$port/api/evidence" -o /run/evidence-result.json
    done
    check test "$(stat -c %s "$state/state.json")" -gt 1048576
    echo "RETAINED_STATE_BYTES=$(stat -c %s "$state/state.json")"
    echo 'RETAINED_EVIDENCE_RECORDS=288'
    check /usr/bin/curl --silent --fail --max-time 3 --cacert "$state/tls/server.crt" -H @/run/normal-auth.header "https://$management:$port/api/status" -o /run/large-state-status.json
    check grep -q '"evidence_count":288' /run/large-state-status.json
fi
old_broker=$(cat /run/aegis/controller.pid)
check /etc/init.d/S40aegis restart
ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if /usr/bin/curl --silent --fail --max-time 1 --cacert "$state/tls/server.crt" -H @/run/normal-auth.header "https://$management:$port/api/status" -o /run/restarted.json; then ready=1; break; fi
    sleep 1
done
check test "$ready" = 1
check test "$(cat /run/aegis/controller.pid)" != "$old_broker"
check test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
check grep -q '"live_enforcement":true' /run/restarted.json
check cmp "$state/console-password.hash" /run/aegis/verify-console-hash
check test ! -e "$state/admin-default-password"
check shadow_matches
check root_locked
if [ "${1:-normal}" != console ]; then
    check test "$(stat -c %s "$state/state.json")" -gt 1048576
    check grep -q '"evidence_count":288' /run/restarted.json
fi
echo 'FOOTPRINT: restarted appliance with retained state, sensor disabled (KiB)'
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
for pid in $(pidof aegis); do grep -E '^(Name|VmRSS):' "/proc/$pid/status"; done
if [ "${1:-normal}" = selftest ]; then
    check /run/verify/detection-check
    # Existing packet fixtures own lan0/wan0 and their nft rules in a child netns.
    # The live default management plane and physical NICs remain outside it.
    ip netns add packetcheck
    ip netns exec packetcheck ip link set lo up
    ip netns exec packetcheck "${AEGIS_PACKET_SELFTEST:-/usr/sbin/aegis-guest-selftest}"
fi
echo "AEGIS_CONSOLE_GUEST_CHECKS=$checks"
echo AEGIS_CONSOLE_GUEST_PASS
sync
