#!/bin/sh
# Dedicated ephemeral VM only; the runner supplies two isolated guest NICs.
set -eu
fixture=/run/aegis-native-fixture
[ "$(id -u)" = 0 ]
[ "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE ]
grep -qw aegis.ephemeral=1 /proc/cmdline
[ -x "$fixture/native-utm" ]
[ -f "$fixture/signatures/daily.cvd" ]
[ -d /dev/shm ] && [ ! -L /dev/shm ]
[ "$(stat -c '%u:%g:%a' /dev/shm)" = 0:0:1777 ]
awk '$2 == "/dev/shm" && $3 == "tmpfs" {
  split($4, options, ","); for (key in options) present[options[key]] = 1
  if (present["rw"] && present["nosuid"] && present["nodev"] && present["noexec"]) valid = 1
} END { exit !valid }' /proc/mounts
printf '%s\n' 'PASS OS-owned /dev/shm tmpfs: root:root1777, rw,nosuid,nodev,noexec'
export AEGIS_NATIVE_GUEST=1
export AEGIS_UTM_PRODUCT_GATE=1
export AEGIS_UTM_SIGNATURES="$fixture/signatures"
exec "$fixture/native-utm" guest_utm_product_supervisor_gate --exact --ignored --nocapture --test-threads=1
