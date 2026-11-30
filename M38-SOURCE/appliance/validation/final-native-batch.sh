#!/bin/sh
# Explicit diagnostic media only. Existing component entrypoints each create
# their own fresh child namespace (or private lab IPC state). Product API
# topology/restart, Advanced peers, SSH, UTM and disk lifecycles are separate.
set -eu
umask 077
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test -f "$fixture/expected-controller.sha256"
test ! -L "$fixture/expected-controller.sha256"
expected=$(cat "$fixture/expected-controller.sha256")
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$'
actual=$(sha256sum /usr/bin/aegis | cut -d ' ' -f 1)
test "$actual" = "$expected"
controller=$(cat /run/aegis/controller.pid)
case "$controller" in ''|0*|1|*[!0-9]*) exit 1 ;; esac
/usr/bin/aegis actuator-ready --socket /run/aegis-control/control.sock --expected-pid "$controller"
printf 'AEGIS_FINAL_NATIVE_IDENTITY controller_sha256=%s kernel=' "$actual"
uname -r
printf 'AEGIS_FINAL_NATIVE_ROOT_SHA256='
cat /run/aegis/rootfs.sha256
work=/run/aegis-final-native-batch-$$
test ! -e "$work"
mkdir -m 0700 "$work"
completed=0
emitted_bytes=0
run_case() {
    name=$1
    marker=$2
    shift 2
    log=$work/$name.log
    started=$(awk '{print $1}' /proc/uptime)
    if "$@" >"$log" 2>&1; then result=0; else result=$?; fi
    finished=$(awk '{print $1}' /proc/uptime)
    bytes=$(wc -c <"$log")
    digest=$(sha256sum "$log" | cut -d ' ' -f 1)
    elapsed=$(awk -v start="$started" -v finish="$finished" 'BEGIN {printf "%.2f",finish-start}')
    printf 'AEGIS_FINAL_NATIVE_CASE name=%s exit=%s seconds=%s bytes=%s sha256=%s\n' \
        "$name" "$result" "$elapsed" "$bytes" "$digest"
    # Preserve complete normal logs within the existing authenticated console
    # export bound. Oversized output is a failed diagnostic, never a pass.
    emitted_bytes=$((emitted_bytes + bytes))
    if [ "$emitted_bytes" -gt 196608 ]; then
        echo 'AEGIS_FINAL_NATIVE_FAIL: combined diagnostic log bound exceeded'
        tail -c 8192 "$log"
        exit 1
    fi
    printf 'AEGIS_FINAL_NATIVE_LOG_BEGIN name=%s\n' "$name"
    cat "$log"
    printf 'AEGIS_FINAL_NATIVE_LOG_END name=%s\n' "$name"
    if [ "$result" -ne 0 ] || ! grep -F "$marker" "$log" >/dev/null; then
        printf 'AEGIS_FINAL_NATIVE_FAIL name=%s\n' "$name"
        exit 1
    fi
    completed=$((completed + 1))
}

run_case control 'AEGIS_CONTROL_BOUNDARY_NATIVE_RESULT={"result":"PASS"' \
    /bin/sh "$fixture/control.sh"
run_case granular-readback 'PASS: diagnostic table removed; appliance network namespace remained untouched' \
    /bin/sh "$fixture/granular.sh"
run_case granular-packets 'PASS actual kernel packet copy-full-width' \
    env AEGIS_NATIVE_GUEST=1 /bin/busybox unshare -n "$fixture/native-utm" \
    guest_granular_mark_copy_gate --exact --ignored --nocapture --test-threads=1
run_case geo-qos-links AEGIS_NATIVE_GEO_QOS_ADVANCED_PASS \
    /bin/sh "$fixture/geo-qos.sh"
run_case geo-management AEGIS_NATIVE_GEO_MANAGEMENT_PASS \
    /bin/sh "$fixture/geo-management.sh"
run_case dnssec 'AEGIS_DNSSEC_NATIVE_RESULT=' \
    /bin/sh "$fixture/dnssec.sh"
run_case supplied-country-database AEGIS_NATIVE_GEO_FULL_DATABASE_PASS \
    /bin/sh "$fixture/capacity.sh"

test "$(cat /run/aegis/controller.pid)" = "$controller"
/usr/bin/aegis actuator-ready --socket /run/aegis-control/control.sock --expected-pid "$controller"
test "$(sha256sum /usr/bin/aegis | cut -d ' ' -f 1)" = "$expected"
test "$completed" = 7
printf 'AEGIS_FINAL_NATIVE_BATCH_PASS cases=%s controller_unchanged=1 exact_pid_ready=1\n' "$completed"
