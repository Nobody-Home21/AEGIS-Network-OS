#!/bin/sh
# Diagnostic entrypoint: the exact ignored Rust case enforces its child namespace.
set -eu
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
grep -qw aegis.ephemeral=1 /proc/cmdline
test -x /run/aegis-native-fixture/native-utm
export AEGIS_NATIVE_GUEST=1
exec /bin/busybox unshare -n /run/aegis-native-fixture/native-utm \
    guest_granular_mark_copy_gate --exact --ignored --nocapture --test-threads=1
