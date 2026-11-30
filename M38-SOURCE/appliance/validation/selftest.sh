#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ip() { /usr/sbin/ip "$@"; }
pass=0
check() { "$@"; pass=$((pass+1)); echo "PASS $pass: $*"; }
deny_ping() {
    if /usr/sbin/ip netns exec client ping -c 1 -W 1 "$1"; then
        echo "FAIL: expected deny to $1"; exit 1
    fi
    pass=$((pass+1)); echo "PASS $pass: $2"
}
check nft --version
echo 'FOOTPRINT: initialized guest before packet tests (KiB)'
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
check dnsmasq --test --conf-file=/tests/policy-fixtures/default-dnsmasq.conf
for fixture in /tests/policy-fixtures/*.nft; do
    check nft -c -f "$fixture"
    check nft -f "$fixture"
    check nft -f "$fixture"
done
# Full packet test across network namespaces inside this guest only.
ip netns add client
ip netns add remote
ip link add lan0 type veth peer name client0
ip link add wan0 type veth peer name remote0
ip link set client0 netns client
ip link set remote0 netns remote
ip address add 192.168.50.1/24 dev lan0
ip address add 192.0.2.1/24 dev wan0
ip link set lan0 up
ip link set wan0 up
ip netns exec client ip link set lo up
ip netns exec client ip link set client0 up
ip netns exec client ip address add 192.168.50.100/24 dev client0
ip netns exec client ip route add default via 192.168.50.1
ip netns exec remote ip link set lo up
ip netns exec remote ip link set remote0 up
ip netns exec remote ip address add 192.0.2.2/24 dev remote0
ip netns exec remote ip route add 192.168.50.0/24 via 192.0.2.1
check nft -f /tests/policy-fixtures/01-default.nft
sysctl -w net.ipv4.ip_forward=1
check /usr/sbin/ip netns exec client ping -c 1 -W 2 192.0.2.2
if ip netns exec remote ping -c 1 -W 1 192.168.50.100; then
    echo 'FAIL: unsolicited WAN-to-LAN traffic passed'; exit 1
fi
pass=$((pass+1)); echo "PASS $pass: unsolicited WAN-to-LAN denied"
# Exercise the documented absent-listener behavior instead of inferring it from text.
check nft -f /tests/policy-fixtures/03-features-ips-closed.nft
deny_ping 192.0.2.2 'NFQUEUE without listener fails closed'
check nft -f /tests/policy-fixtures/04-features-ips-bypass.nft
check /usr/sbin/ip netns exec client ping -c 1 -W 2 192.0.2.2
check nft -f /tests/policy-fixtures/02-containment-dualstack.nft
ip netns exec client ip address flush dev client0 scope global
ip netns exec client ip address add 192.168.50.101/24 dev client0
ip netns exec client ip route add default via 192.168.50.1
deny_ping 192.0.2.2 'scoped host containment blocks routed traffic'
nft -f - <<'EOF'
flush set inet aegis ai_block_host_lan_4
add element inet aegis ai_block_host_lan_4 { 192.168.50.101 timeout 2s }
EOF
deny_ping 192.0.2.2 'kernel set timeout initially enforces containment'
sleep 2
check /usr/sbin/ip netns exec client ping -c 1 -W 2 192.0.2.2
check nft -f /tests/policy-fixtures/01-default.nft
# Real DNS query and DHCP acquisition inside the guest's client namespace.
mkdir -p /var/lib/aegis-dhcp
chown nobody:nogroup /var/lib/aegis-dhcp
dnsmasq --conf-file=/tests/policy-fixtures/default-dnsmasq.conf --pid-file=/run/test-dnsmasq.pid \
  --user=nobody --group=nogroup --dhcp-leasefile=/var/lib/aegis-dhcp/leases
check /usr/sbin/ip netns exec client nslookup aegis.home.arpa 192.168.50.1
ip netns exec client ip address flush dev client0 scope global
cat > /run/dhcp-check <<'EOF'
#!/bin/sh
case "$1" in bound|renew) echo "$ip" >/run/dhcp-acquired;; esac
EOF
chmod +x /run/dhcp-check
check /usr/sbin/ip netns exec client udhcpc -f -q -n -t 3 -T 2 -i client0 -s /run/dhcp-check
check test -s /run/dhcp-acquired
echo "DHCP_ADDRESS=$(cat /run/dhcp-acquired)"
kill "$(cat /run/test-dnsmasq.pid)"
ip netns exec client ip address add 192.168.50.100/24 dev client0
ip netns exec client ip route add default via 192.168.50.1
if [ -x /usr/bin/suricata ]; then
    # A real inline sensor, not just a rule syntax or absent-listener test.
    mkdir -p /var/log/suricata /run/www
    printf 'ordinary allowed page\n' >/run/www/index.html
    printf 'harmless IDS fixture\n' >/run/www/aegis-ids-test
    printf 'harmless IPS fixture\n' >/run/www/aegis-ips-test
    ip netns exec remote "${AEGIS_TEST_BUSYBOX:-busybox}" httpd -f -p 8080 -h /run/www >/run/httpd.log 2>&1 &
    http_pid=$!
    check suricata -T -c /tests/suricata.yaml
    suricata -c /tests/suricata.yaml -q 0 --pidfile /run/suricata.pid >/run/suricata.log 2>&1 &
    sensor_pid=$!
    ready=0
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if grep -q '[0-9]' /proc/net/netfilter/nfnetlink_queue 2>/dev/null; then ready=1; break; fi
        sleep 1
    done
    if [ "$ready" != 1 ]; then cat /run/suricata.log; echo 'FAIL: no Suricata queue listener'; exit 1; fi
    echo 'FOOTPRINT: active inline sensor before HTTP fixture traffic (KiB)'
    grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
    grep -E '^(Name|VmRSS):' "/proc/$sensor_pid/status"
    check nft -f /tests/policy-fixtures/03-features-ips-closed.nft
    check /usr/sbin/ip netns exec client /usr/bin/curl --fail --silent --max-time 4 http://192.0.2.2:8080/index.html
    check /usr/sbin/ip netns exec client /usr/bin/curl --fail --silent --max-time 4 http://192.0.2.2:8080/aegis-ids-test
    if ip netns exec client /usr/bin/curl --fail --silent --max-time 4 http://192.0.2.2:8080/aegis-ips-test; then
        echo 'FAIL: inline IPS marker reached client'; exit 1
    fi
    pass=$((pass+1)); echo "PASS $pass: Suricata drops harmless IPS marker in real forwarded HTTP flow"
    kill -TERM "$sensor_pid"
    wait "$sensor_pid"
    check grep -q '"signature_id":1000001' /var/log/suricata/eve.json
    check grep -q '"signature_id":1000002' /var/log/suricata/eve.json
    kill "$http_pid"
    check nft -f /tests/policy-fixtures/01-default.nft
fi
if [ -x /usr/bin/aegis ]; then
    check aegis init --state-dir /run/controller-check
    check aegis check --config /run/controller-check/policy.json
    check aegis compile --state-dir /run/controller-check --output /run/controller.nft
    check nft -c -f /run/controller.nft
    check aegis expire --state-dir /run/controller-check --apply
    if [ -s /var/log/suricata/eve.json ]; then
        check aegis ingest-eve --state-dir /run/controller-check --file /var/log/suricata/eve.json
        check "${AEGIS_WORKER_SELFTEST:-/usr/sbin/aegis-worker-selftest}"
    fi
fi
check nft list table inet aegis
check nft list table ip aegis_nat
echo "AEGIS_KERNEL_CHECKS=$pass"
