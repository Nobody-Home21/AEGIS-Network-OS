#!/bin/sh
# Explicit diagnostic medium only. Product binaries remain those in the image.
set -eu
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test -f "$fixture/native-utm"
test -f "$fixture/signatures/daily.cvd"
test -d /dev/shm && test ! -L /dev/shm
test "$(stat -c '%u:%g:%a' /dev/shm)" = 0:0:1777
awk '$2 == "/dev/shm" && $3 == "tmpfs" {
  split($4, options, ","); for (key in options) present[options[key]] = 1
  if (present["rw"] && present["nosuid"] && present["nodev"] && present["noexec"]) valid = 1
} END { exit !valid }' /proc/mounts
printf '%s\n' 'PASS OS-owned /dev/shm tmpfs: root:root1777, rw,nosuid,nodev,noexec'
export AEGIS_NATIVE_GUEST=1
export AEGIS_UTM_SIGNATURES="$fixture/signatures"
set +e
/bin/busybox unshare -n "$fixture/native-utm" \
  guest_utm_tls_antivirus_redis_gate --exact --ignored --nocapture --test-threads=1
result=$?
set -e
if [ "$result" -ne 0 ]; then
  # Rust Result errors run destructors before the test harness reports failure.
  # Preserve bounded native diagnostics even when this is not a Rust panic.
  # Strip sensitive complete lines before selecting a tail so a cut through an
  # authentication line cannot expose its suffix.
  for runtime in /run/aegis-utm-native-[0-9]*; do
    test -d "$runtime" || continue
    for relative in proxy/cache.log clamd/clamd.log clamd/freshclam.log; do
      log="$runtime/$relative"
      test -f "$log" && test ! -L "$log" || continue
      printf '\nFAILURE native_log=%s\n' "$relative"
      awk '
        /-----BEGIN.*PRIVATE KEY-----/ { private = 1 }
        private { if ($0 ~ /-----END.*PRIVATE KEY-----/) private = 0; next }
        index(tolower($0), "x-aegis-auth") { print "[REDACTED ICAP authentication directive]"; next }
        { print }
      ' "$log" | tail -c 6144
      printf '\n'
    done
  done
fi
exit "$result"
