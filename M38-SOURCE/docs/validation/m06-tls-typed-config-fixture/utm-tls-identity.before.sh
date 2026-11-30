#!/bin/sh
# TLS identity diagnostic only; full antivirus/Geo/QoS has a separate gate.
set -eu
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test -f "$fixture/native-utm"
test -d /dev/shm && test ! -L /dev/shm
test "$(stat -c '%u:%g:%a' /dev/shm)" = 0:0:1777
awk '$2 == "/dev/shm" && $3 == "tmpfs" {
  split($4, options, ","); for (key in options) present[options[key]] = 1
  if (present["rw"] && present["nosuid"] && present["nodev"] && present["noexec"]) valid = 1
} END { exit !valid }' /proc/mounts
printf '%s\n' 'PASS OS-owned /dev/shm tmpfs: root:root1777, rw,nosuid,nodev,noexec'
export AEGIS_NATIVE_GUEST=1
set +e
/bin/busybox unshare -n "$fixture/native-utm" \
  guest_utm_tls_identity_gate --exact --ignored --nocapture --test-threads=1
result=$?
set -e
if [ "$result" -ne 0 ]; then
  for runtime in /run/aegis-utm-tls-identity-[0-9]*; do
    log="$runtime/proxy/cache.log"
    test -f "$log" && test ! -L "$log" || continue
    printf '\nFAILURE bounded Squid TLS identity diagnostic\n'
    awk '
      /-----BEGIN.*PRIVATE KEY-----/ { private = 1 }
      private { if ($0 ~ /-----END.*PRIVATE KEY-----/) private = 0; next }
      index(tolower($0), "x-aegis-auth") { print "[REDACTED ICAP authentication directive]"; next }
      { print }
    ' "$log" | tail -c 12288
    printf '\n'
  done
fi
exit "$result"
