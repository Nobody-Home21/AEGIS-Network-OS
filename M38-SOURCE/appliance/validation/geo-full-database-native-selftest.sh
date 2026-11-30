#!/bin/sh
# The supplied country database belongs only to read-only diagnostic media.
set -eu
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test ! -e /run/netns/aegis-full-geo-qa
fixture=/run/aegis-native-fixture
test -f "$fixture/country-db.csv"
test -f "$fixture/native-geo-full-database.sh"
test ! -L "$fixture/native-geo-full-database.sh"
/usr/sbin/ip netns add aegis-full-geo-qa
trap '/usr/sbin/ip netns del aegis-full-geo-qa' EXIT HUP INT TERM
AEGIS_NATIVE_GEO_FULL_DATABASE=1 AEGIS_NATIVE_GEO_CSV="$fixture/country-db.csv" \
    /usr/sbin/ip netns exec aegis-full-geo-qa \
    /bin/sh "$fixture/native-geo-full-database.sh"
