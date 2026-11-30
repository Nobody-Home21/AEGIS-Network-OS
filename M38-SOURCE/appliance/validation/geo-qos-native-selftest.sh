#!/bin/sh
set -eu
[ "$(id -u)" = 0 ]
[ -f /etc/aegis/appliance ]
[ ! -e /run/netns/aegis-qa-main ]
/usr/sbin/ip netns add aegis-qa-main
trap '/usr/sbin/ip netns del aegis-qa-main' EXIT HUP INT TERM
test -f /run/aegis-native-fixture/native-advanced-alias.sh
test ! -L /run/aegis-native-fixture/native-advanced-alias.sh
AEGIS_NATIVE_GUEST=1 /usr/sbin/ip netns exec aegis-qa-main \
    /bin/sh /run/aegis-native-fixture/native-advanced-alias.sh
AEGIS_NATIVE_GUEST=1 /usr/sbin/ip netns exec aegis-qa-main /run/aegis-native-fixture/native-geo-qos-advanced --ignored --nocapture --test-threads=1
