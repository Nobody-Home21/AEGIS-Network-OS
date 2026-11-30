#!/bin/sh
# Diagnostic medium only; real proxy/scanner plus bounded native adaptive action.
set -eu
umask 077
bb=/bin/busybox
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE

case "${1:-}" in
    '')
        AEGIS_COEX_OUTER_MOUNT=$(readlink /proc/self/ns/mnt)
        AEGIS_COEX_OUTER_NETWORK=$(readlink /proc/self/ns/net)
        export AEGIS_COEX_OUTER_MOUNT AEGIS_COEX_OUTER_NETWORK
        exec "$bb" unshare -m -n /bin/sh "$0" --private
        ;;
    --private)
        test "$#" = 1
        test -n "${AEGIS_COEX_OUTER_MOUNT:-}"
        test -n "${AEGIS_COEX_OUTER_NETWORK:-}"
        test "$(readlink /proc/self/ns/mnt)" != "$AEGIS_COEX_OUTER_MOUNT"
        test "$(readlink /proc/self/ns/net)" != "$AEGIS_COEX_OUTER_NETWORK"
        test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
        ;;
    *) exit 1 ;;
esac

# This is a private mount namespace before any mount is changed. The exact
# shipped BusyBox parser recognizes make-rprivate and handles this one-operand
# propagation operation before consulting fstab.
"$bb" mount -o make-rprivate /
awk '
    NF < 10 { invalid = 1; next }
    {
        separator = 0
        for (field = 7; field <= NF; field++) {
            if ($field == "-") { separator = field; break }
            if ($field ~ /^(shared:|master:|propagate_from:)/ || $field == "unbindable") invalid = 1
        }
        if (separator < 7 || NF < separator + 3) invalid = 1
        if ($5 == "/") root = 1
    }
    END { exit (invalid || !root) }
' /proc/self/mountinfo
test -d "$fixture" && test ! -L "$fixture"
awk -v target="$fixture" '$2 == target {
    split($4, flags, ","); for (key in flags) if (flags[key] == "ro") valid = 1
} END { exit !valid }' /proc/mounts
for input in native-coexistence expected-coexistence.sha256 expected-controller.sha256 \
    signatures/daily.cvd signatures/main.cvd signatures/bytecode.cvd; do
    test -f "$fixture/$input" && test ! -L "$fixture/$input"
done
expected=$(cat "$fixture/expected-controller.sha256")
expected_fixture=$(cat "$fixture/expected-coexistence.sha256")
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$'
printf '%s\n' "$expected_fixture" | grep -Eq '^[0-9a-f]{64}$'
test "$(sha256sum /usr/bin/aegis | cut -d ' ' -f 1)" = "$expected"
test "$(sha256sum "$fixture/native-coexistence" | cut -d ' ' -f 1)" = "$expected_fixture"

# The Rust fixture isolates /run and /var/lib/aegis. Retain the already read-only
# diagnostic medium at a unique /tmp mount so executable and complete CVDs stay
# accessible. Only this alias is unmounted; the original medium is untouched.
media=$(mktemp -d /tmp/aegis-coexistence-media.XXXXXX)
mounted=0
cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ "$mounted" = 1 ]; then
        "$bb" umount "$media" || result=1
    fi
    rmdir "$media" || result=1
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
"$bb" mount -o bind "$fixture" "$media"
mounted=1
"$bb" mount -o remount,bind,ro,nodev,nosuid "$fixture" "$media"
awk -v target="$media" '$2 == target {
    split($4, options, ","); for (key in options) flags[options[key]] = 1
    if (flags["ro"] && flags["nodev"] && flags["nosuid"]) valid = 1
} END { exit !valid }' /proc/mounts
printf 'PASS coexistence private mount/network namespace, read-only diagnostic alias, exact controller=%s fixture=%s\n' \
    "$expected" "$expected_fixture"

export AEGIS_NATIVE_GUEST=1
export AEGIS_NATIVE_COEXISTENCE=1
export AEGIS_EXPECTED_CONTROLLER_SHA256="$expected"
export AEGIS_UTM_SIGNATURES="$media/signatures"
log=$(mktemp /tmp/aegis-coexistence-wrapper.XXXXXX)
if "$media/native-coexistence" guest_adaptive_utm_geo_qos_ips_coexistence \
    --exact --ignored --nocapture --test-threads=1 >"$log" 2>&1; then
    result=0
else
    result=$?
fi
bytes=$(wc -c <"$log")
digest=$(sha256sum "$log" | cut -d ' ' -f 1)
printf 'AEGIS_COEXISTENCE_NATIVE_LOG exit=%s bytes=%s sha256=%s\n' "$result" "$bytes" "$digest"
# Reserve 64KiB for the structured receipt and 16KiB for wrapper/harness labels
# inside the native runner's 256KiB authenticated uncompressed export bound.
if [ "$bytes" -gt 180224 ]; then
    echo 'FAIL coexistence diagnostic log bound exceeded'
    tail -c 8192 "$log"
    exit 1
fi
cat "$log"
test "$result" = 0 || exit "$result"
test "$(grep -c '^NATIVE_COEXISTENCE_GATE ' "$log")" = 1
receipt=$(sed -n 's/^NATIVE_COEXISTENCE_GATE .*"receipt":"\([^"]*\)".*/\1/p' "$log")
case "$receipt" in /tmp/aegis-coexistence-*/qualification.json) ;; *) exit 1 ;; esac
identity=${receipt#/tmp/aegis-coexistence-}
identity=${identity%/qualification.json}
case "$identity" in ''|*[!0-9]*) exit 1 ;; esac
test -f "$receipt" && test ! -L "$receipt"
test "$(stat -c '%u:%g' "$receipt")" = 0:0
test "$(wc -c <"$receipt")" -le 65536
printf 'AEGIS_COEXISTENCE_NATIVE_RECEIPT sha256=%s\n' "$(sha256sum "$receipt" | cut -d ' ' -f 1)"
cat "$receipt"
printf '\nAEGIS_COEXISTENCE_NATIVE_PASS\n'
