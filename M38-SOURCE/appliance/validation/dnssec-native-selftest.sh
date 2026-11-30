#!/bin/sh
# Diagnostic peer tools and ephemeral trust anchor never enter the product root.
set -eu
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
fixture=/run/aegis-native-fixture
test -x "$fixture/native-dnssec"
test -x "$fixture/dnssec-engines/usr/sbin/named"
export AEGIS_NATIVE_DNSSEC_GUEST=1
export AEGIS_DNSSEC_PEER_ROOT="$fixture/dnssec-engines"
exec /bin/busybox unshare -n "$fixture/native-dnssec" \
    guest_dnssec_valid_and_bogus_answers --exact --ignored --nocapture --test-threads=1
