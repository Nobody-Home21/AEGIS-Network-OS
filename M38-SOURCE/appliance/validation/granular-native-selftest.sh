#!/bin/sh
# Explicit diagnostic medium only; never add a hooked table to the appliance.
set -eu
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test -f "$fixture/granular.nft"
if [ "${AEGIS_GRANULAR_CHILD:-0}" != 1 ]; then
    test "$(cat /proc/sys/net/netfilter/nf_conntrack_acct)" = 1
    printf '%s\n' 'PASS: appliance conntrack accounting is enabled before inspection'
    export AEGIS_GRANULAR_CHILD=1
    exec /bin/busybox unshare -n /bin/sh "$0"
fi
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
# A new namespace has independent accounting defaults. Enable it explicitly for
# the isolated diagnostic after verifying the actual appliance baseline above.
sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null
test "$(cat /proc/sys/net/netfilter/nf_conntrack_acct)" = 1
nft=/usr/sbin/nft
if "$nft" list table inet aegis_granular_qa >/dev/null 2>&1; then
    echo 'Unexpected preexisting diagnostic table' >&2
    exit 1
fi
trap '"$nft" delete table inet aegis_granular_qa >/dev/null 2>&1 || true' EXIT HUP INT TERM
"$nft" --check --file "$fixture/granular.nft"
printf '%s\n' 'PASS: actual compiled granular fixture passes native nft validation'
"$nft" --file "$fixture/granular.nft"
"$nft" --json list table inet aegis_granular_qa >/run/aegis-granular-native.json
"$nft" list table inet aegis_granular_qa >/run/aegis-granular-native.txt
tr -d '[:space:]' </run/aegis-granular-native.json >/run/aegis-granular-native.compact
compact=/run/aegis-granular-native.compact
# libnftables also emits nested "set" action expressions. Count only native
# declaration objects, whose first member is the address family.
chain_count=$(grep -o '"chain":{"family":' "$compact" | wc -l)
set_count=$(grep -o '"set":{"family":' "$compact" | wc -l)
rule_count=$(grep -o '"rule":{"family":' "$compact" | wc -l)
printf 'NATIVE_READBACK chains=%s sets=%s rules=%s\n' "$chain_count" "$set_count" "$rule_count"
printf 'AEGIS_GRANULAR_JSON_SHA256='
sha256sum /run/aegis-granular-native.json | cut -d ' ' -f 1
printf 'AEGIS_GRANULAR_JSON_GZIP_BASE64='
gzip -c /run/aegis-granular-native.json | openssl base64 -A
printf '\n'
test "$chain_count" = 13
test "$set_count" = 2
test "$rule_count" = 34
! grep -q '"hook":' "$compact"
for identifier in complex ipv6 source_rate source_conn global_conn byte_rate reject0 reject1 reject2 reject3; do
    test "$(grep -o '"comment":"granular:'"$identifier"'"' "$compact" | wc -l)" = 1
    test "$(grep -o '"comment":"granular-match:'"$identifier"'"' "$compact" | wc -l)" = 1
done
grep -q 'ct count' /run/aegis-granular-native.txt
for expression in '"limit":' '"mangle":' 'nftrace' '"log":'; do
    grep -q "$expression" "$compact"
done
printf '%s\n' 'PASS: readback has 13 chains, 2 bounded sets, 34 rules, all 20 expected comments and no hook'
printf '%s\n' 'PASS: native readback includes connection counts, rates, mangles, trace and logs'
"$nft" delete table inet aegis_granular_qa
if "$nft" list table inet aegis_granular_qa >/dev/null 2>&1; then
    echo 'Diagnostic table was not removed' >&2
    exit 1
fi
printf '%s\n' 'PASS: diagnostic table removed; appliance network namespace remained untouched'

