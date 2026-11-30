#!/bin/sh
# Separate current-data profile; never relabel it as the historical CSV test.
set -eu
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
grep -qw aegis.ephemeral=1 /proc/cmdline
for name in bound-country-dataset.csv native-geo-full-database-current-dataset.sh expected-controller.sha256; do
    test -f "$fixture/$name" && test ! -L "$fixture/$name"
done
expected=$(cat "$fixture/expected-controller.sha256")
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$'
test "$(sha256sum /usr/bin/aegis | cut -d ' ' -f 1)" = "$expected"
printf '%s\n' 'AEGIS_CURRENT_DATASET_CAPACITY original_dataset_reproduced=false'
export AEGIS_NATIVE_GEO_FULL_DATABASE=1
export AEGIS_NATIVE_GEO_CSV="$fixture/bound-country-dataset.csv"
exec /bin/busybox unshare -n /bin/sh "$fixture/native-geo-full-database-current-dataset.sh"
