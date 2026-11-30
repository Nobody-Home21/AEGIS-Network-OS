#!/bin/sh
# Diagnostic media only. Attach one disposable LAN client to the API-created
# bridge; do not change existing addresses, firewall rules, or physical ports.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fail() { echo "PRODUCT_DNS_PEER_FAIL: $*" >&2; exit 1; }
ip() { /usr/sbin/ip "$@"; }
[ "$#" -eq 4 ] || fail 'usage: product-dns-peer.sh NAME EXPECTED_IPV4 TTL PENDING_DEADLINE'
[ "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE ] || fail 'dedicated appliance required'
name=$1
expected=$2
ttl=$3
deadline=$4
case "$deadline" in ''|*[!0-9]*) fail 'numeric pending deadline required' ;; esac
[ "${#deadline}" -le 12 ] || fail 'invalid pending deadline'
[ "$deadline" -gt "$(($(date +%s) + 30))" ] || fail 'insufficient pending time before peer creation'
[ "$(cat /sys/class/net/br-probe/ifalias)" = aegis-managed:bridge-probe ] || fail 'expected managed bridge required'
[ -d /sys/class/net/br-probe/bridge ] || fail 'kernel bridge required'
ip -o -4 address show dev br-probe | grep -F '192.168.77.10/24' >/dev/null || fail 'expected LAN address is absent'
probe=${AEGIS_DNS_QUERY_PROBE:-/run/m04-media/dns-query-probe}
[ -x "$probe" ] || fail 'bounded DNS query helper is unavailable'
peer=m04-dns-$$
link=m04dp$$
created_namespace=0
created_link=0
passed=0
finish() {
    result=$1
    trap - EXIT HUP INT TERM
    # Remove the pair while its namespace still exists. Namespace teardown
    # otherwise races the separate root-link observation and delete below.
    if [ "$created_link" = 1 ] && ip link show dev "$link" >/dev/null 2>&1; then
        ip link del "$link" || result=1
    fi
    if [ "$created_namespace" = 1 ]; then
        ip netns del "$peer" || result=1
    fi
    if ip link show dev "$link" >/dev/null 2>&1; then result=1; fi
    if [ "$result" = 0 ] && [ "$passed" = 1 ]; then
        echo PRODUCT_DNS_PEER_CLEANUP_OK
        echo AEGIS_PRODUCT_DNS_PEER_PASS
    else
        echo 'PRODUCT_DNS_PEER_FAIL: peer setup/query or cleanup did not complete' >&2
    fi
    exit "$result"
}
trap 'finish $?' EXIT
trap 'exit 130' HUP INT TERM
if ip link show dev "$link" >/dev/null 2>&1 || ip link show dev dnspeer0 >/dev/null 2>&1; then
    fail 'temporary link name is already in use'
fi
ip netns add "$peer"
created_namespace=1
ip link add name "$link" type veth peer name dnspeer0
created_link=1
ip link set dnspeer0 netns "$peer"
ip link set "$link" master br-probe
ip link set "$link" up
ip netns exec "$peer" ip link set lo up
ip netns exec "$peer" ip address add 192.168.77.250/24 dev dnspeer0
ip netns exec "$peer" ip link set dnspeer0 up
ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    [ "$deadline" -gt "$(($(date +%s) + 15))" ] || fail 'confirmation time is nearly exhausted'
    if [ "$(cat "/sys/class/net/$link/brport/state")" = 3 ]; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ] || fail 'temporary LAN bridge port did not reach forwarding within fifteen seconds'
echo "PRODUCT_DNS_PEER_PATH: namespace=$peer bridge=br-probe port=$link source=192.168.77.250 server=192.168.77.10 forwarding=3"
peer_reply=$(ip netns exec "$peer" "$probe" 192.168.77.10 "$name" "$expected" "$ttl")
printf '%s\n' "$peer_reply"
printf '%s\n' "$peer_reply" | grep -F 'DNS_UDP_QUERY_PASS source=192.168.77.250 server=192.168.77.10 ' >/dev/null || fail 'DNS helper did not observe the expected LAN source and server'
# Measure the exact shipped applet only inside this disposable client. Its
# own .250 announcement cannot repair the appliance's .10 neighbor mapping.
peer_mac=$(ip netns exec "$peer" ip -o link show dev dnspeer0 | awk '{for(i=1;i<NF;i++) if($i=="link/ether") print $(i+1)}')
product_busybox_sha=$(sha256sum /bin/busybox | cut -d ' ' -f 1)
arp_started=$(awk '{print $1}' /proc/uptime)
if ip netns exec "$peer" /bin/busybox arping -q -U -c 1 -w 1 -I dnspeer0 -s 192.168.77.250 192.168.77.250; then
    arp_result=0
else
    arp_result=$?
fi
arp_finished=$(awk '{print $1}' /proc/uptime)
arp_elapsed=$(awk -v start="$arp_started" -v finish="$arp_finished" 'BEGIN {printf "%.2f",finish-start}')
printf 'PRODUCT_ARPING_C1_PROOF source=192.168.77.250 source_mac=%s binary_sha256=%s exit=%s elapsed_seconds=%s requested_count=1 deadline_seconds=1\n' "$peer_mac" "$product_busybox_sha" "$arp_result" "$arp_elapsed"
[ "$arp_result" = 0 ] || fail 'shipped BusyBox one-frame announcement failed in the disposable peer'
passed=1
