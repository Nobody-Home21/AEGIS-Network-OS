#!/bin/sh
# Two independent child namespaces: kernel alias preflight, then full CSV use.
set -eu
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test ! -e /run/netns/aegis-alias-qa
fixture=/run/aegis-native-fixture
test -f "$fixture/native-advanced-alias.sh"
test ! -L "$fixture/native-advanced-alias.sh"
/usr/sbin/ip netns add aegis-alias-qa
trap '/usr/sbin/ip netns del aegis-alias-qa' EXIT HUP INT TERM
AEGIS_NATIVE_GUEST=1 /usr/sbin/ip netns exec aegis-alias-qa \
    /bin/sh "$fixture/native-advanced-alias.sh"
/usr/sbin/ip netns del aegis-alias-qa
trap - EXIT HUP INT TERM
/bin/sh "$fixture/capacity.sh"
