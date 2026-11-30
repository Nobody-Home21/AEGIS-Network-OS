#!/bin/sh
# Complete signed databases, diagnostic allowance only; production timeouts are unchanged.
set -eu
fixture=/run/aegis-native-fixture
[ "$(id -u)" = 0 ]
[ "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE ]
grep -qw aegis.ephemeral=1 /proc/cmdline
[ -x "$fixture/native-utm" ]
[ -f "$fixture/signatures/main.cvd" ]
[ -f "$fixture/signatures/daily.cvd" ]
[ -f "$fixture/signatures/bytecode.cvd" ]
export AEGIS_NATIVE_GUEST=1
export AEGIS_UTM_SIGNATURES="$fixture/signatures"
exec /bin/busybox unshare -n "$fixture/native-utm" guest_clamd_cold_load_profile --exact --ignored --nocapture --test-threads=1
