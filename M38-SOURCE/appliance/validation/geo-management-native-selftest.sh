#!/bin/sh
set -eu
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
[ ! -e /run/netns/aegis-mgmt-qa ]
/usr/sbin/ip netns add aegis-mgmt-qa
trap '/usr/sbin/ip netns del aegis-mgmt-qa 2>/dev/null || true' EXIT INT TERM HUP
AEGIS_NATIVE_GEO_MANAGEMENT=1 /usr/sbin/ip netns exec aegis-mgmt-qa /run/aegis-native-fixture/native-geo-management --ignored --nocapture --test-threads=1
