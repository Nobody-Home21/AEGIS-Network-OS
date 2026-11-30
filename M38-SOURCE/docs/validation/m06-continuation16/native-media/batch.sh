#!/bin/sh
# One disposable VM; each unchanged component retains its own native isolation.
set -eu
umask 077
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
grep -qw aegis.ephemeral=1 /proc/cmdline
work=$(mktemp -d /run/aegis-native-batch.XXXXXX)
for entry in control.sh granular.sh granular-packets.sh geo-qos.sh geo-management.sh dnssec.sh; do
    test -f "$fixture/$entry" && test ! -L "$fixture/$entry"
    name=${entry%.sh}
    started=$(date +%s)
    printf '\nAEGIS_BATCH_COMPONENT_BEGIN name=%s\n' "$name"
    if /bin/sh "$fixture/$entry" >"$work/$name.log" 2>&1; then result=0; else result=$?; fi
    finished=$(date +%s)
    bytes=$(wc -c <"$work/$name.log")
    digest=$(sha256sum "$work/$name.log" | cut -d ' ' -f 1)
    printf 'AEGIS_BATCH_COMPONENT_RESULT name=%s exit=%s seconds=%s bytes=%s sha256=%s\n' \
        "$name" "$result" "$((finished-started))" "$bytes" "$digest"
    if [ "$bytes" -gt 180224 ]; then
        printf 'FAIL component log exceeds its bound\n'
        exit 1
    fi
    cat "$work/$name.log"
    printf '\nAEGIS_BATCH_COMPONENT_END name=%s\n' "$name"
    test "$result" = 0 || exit "$result"
done
printf '\nAEGIS_BATCH_ALL_COMPONENTS_PASSED\n'
