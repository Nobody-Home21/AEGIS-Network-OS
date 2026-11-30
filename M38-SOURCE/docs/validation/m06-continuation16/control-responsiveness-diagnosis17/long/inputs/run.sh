#!/bin/sh
# Explicit disposable lab transport diagnosis. Not a release qualification case.
set -eu
umask 077
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
grep -qw aegis.ephemeral=1 /proc/cmdline
for name in reproduce reproduce.rs BINDINGS.json expected-reproducer.sha256 expected-controller.sha256 expected-root.sha256; do
    test -f "$fixture/$name" && test ! -L "$fixture/$name"
done
for name in reproducer controller root; do
    value=$(cat "$fixture/expected-$name.sha256")
    printf '%s\n' "$value" | grep -Eq '^[0-9a-f]{64}$'
done
test "$(sha256sum "$fixture/reproduce" | cut -d ' ' -f 1)" = "$(cat "$fixture/expected-reproducer.sha256")"
test "$(sha256sum /usr/bin/aegis | cut -d ' ' -f 1)" = "$(cat "$fixture/expected-controller.sha256")"
test "$(cat /run/aegis/rootfs.sha256)" = "$(cat "$fixture/expected-root.sha256")"
work=$(mktemp -d /run/aegis-control-repro.XXXXXX)
mkdir -m 0700 "$work/tmp"
printf '%s\n' 'AEGIS_CONTROL_REPRO_DIAGNOSTIC_BEGIN registered_qualification_case=false product_runtime_pass=false live_apply=false'
printf '%s\n' 'AEGIS_LONG_PROFILE hold_seconds=170 holder_watchdog_seconds=210 process_watchdog_seconds=450 probe_deadline_seconds=2 cadence_seconds=5 confirmation_attempts=1'
if /bin/busybox timeout 450 /bin/busybox unshare -n /bin/busybox env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin TMPDIR="$work/tmp" \
    "$fixture/reproduce" "$work/REPRODUCTION.json"; then result=0; else result=$?; fi
printf 'AEGIS_CONTROL_REPRO_PROCESS_EXIT value=%s\n' "$result"
if [ -f "$work/REPRODUCTION.json" ]; then
    bytes=$(wc -c <"$work/REPRODUCTION.json")
    test "$bytes" -le 196608
    printf 'AEGIS_CONTROL_REPRO_JSON_BEGIN bytes=%s sha256=%s\n' "$bytes" "$(sha256sum "$work/REPRODUCTION.json" | cut -d ' ' -f 1)"
    cat "$work/REPRODUCTION.json"
    printf '\nAEGIS_CONTROL_REPRO_JSON_END\n'
else
    for casefile in "$work"/CASE-*.json; do
        test -f "$casefile" || continue
        bytes=$(wc -c <"$casefile")
        test "$bytes" -le 65536
        printf 'AEGIS_CONTROL_REPRO_PARTIAL_CASE_BEGIN sha256=%s\n' "$(sha256sum "$casefile" | cut -d ' ' -f 1)"
        cat "$casefile"
        printf '\nAEGIS_CONTROL_REPRO_PARTIAL_CASE_END\n'
    done
fi
printf '%s\n' 'AEGIS_CONTROL_REPRO_DIAGNOSTIC_END registered_qualification_case=false product_runtime_pass=false'
exit "$result"
