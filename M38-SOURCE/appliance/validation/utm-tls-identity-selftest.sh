#!/bin/sh
# TLS identity diagnostic only; full antivirus/Geo/QoS has a separate gate.
set -eu
umask 077
bb=/bin/busybox
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test -f "$fixture/native-utm"
case "${1:-}" in
  '')
    test "$#" = 0
    AEGIS_TLS_OUTER_MOUNT=$(readlink /proc/self/ns/mnt)
    AEGIS_TLS_OUTER_NETWORK=$(readlink /proc/self/ns/net)
    export AEGIS_TLS_OUTER_MOUNT AEGIS_TLS_OUTER_NETWORK
    exec "$bb" unshare -m -n /bin/sh "$0" --private
    ;;
  --private)
    test "$#" = 1
    test -n "${AEGIS_TLS_OUTER_MOUNT:-}"
    test -n "${AEGIS_TLS_OUTER_NETWORK:-}"
    test "$(readlink /proc/self/ns/mnt)" != "$AEGIS_TLS_OUTER_MOUNT"
    test "$(readlink /proc/self/ns/net)" != "$AEGIS_TLS_OUTER_NETWORK"
    test "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
    test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
    ;;
  *) exit 1 ;;
esac

# The shipped BusyBox recognizes make-rprivate. This branch is reached only
# after both namespaces have changed; no mount in the original guest is edited.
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
test -d /dev/shm && test ! -L /dev/shm
test "$(stat -c '%u:%g:%a' /dev/shm)" = 0:0:1777
awk '$2 == "/dev/shm" && $3 == "tmpfs" {
  split($4, options, ","); for (key in options) present[options[key]] = 1
  if (present["rw"] && present["nosuid"] && present["nodev"] && present["noexec"]) valid = 1
} END { exit !valid }' /proc/mounts
printf '%s\n' 'PASS OS-owned /dev/shm tmpfs: root:root1777, rw,nosuid,nodev,noexec'

# Squid reads its compiled default /etc/hosts before startup. Supply only fixed
# public diagnostic names through a read-only bind, leaving squid.conf exactly
# as produced by the typed product compiler.
test -d /etc && test ! -L /etc
test -f /etc/hosts && test ! -L /etc/hosts
original_hosts=$(sha256sum /etc/hosts | cut -d ' ' -f 1)
environment=$(mktemp -d /run/aegis-tls-environment.XXXXXX)
hosts="$environment/hosts"
mounted=0
cleanup() {
  result=$?
  failed=0
  trap - EXIT HUP INT TERM
  if [ "$mounted" = 1 ]; then
    "$bb" umount /etc/hosts || failed=1
  fi
  test "$(sha256sum /etc/hosts | cut -d ' ' -f 1)" = "$original_hosts" || failed=1
  rm -f "$hosts" || failed=1
  rmdir "$environment" || failed=1
  if [ "$result" = 0 ] && [ "$failed" != 0 ]; then result=1; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cat >"$hosts" <<'HOSTS'
127.0.0.1 localhost aegis
::1 localhost
192.0.2.44 valid.utm.invalid one.wild.utm.invalid two.one.wild.utm.invalid wild.utm.invalid cn.utm.invalid part1.utm.invalid
HOSTS
chmod 0444 "$hosts"
test "$(stat -c '%u:%g:%a' "$hosts")" = 0:0:444
"$bb" mount -o bind "$hosts" /etc/hosts
mounted=1
"$bb" mount -o remount,bind,ro,nodev,nosuid,noexec "$hosts" /etc/hosts
awk '$2 == "/etc/hosts" {
  count++
  split($4, options, ","); for (key in options) present[options[key]] = 1
  if (present["ro"] && present["nosuid"] && present["nodev"] && present["noexec"]) valid = 1
} END { exit !(count == 1 && valid) }' /proc/mounts
cmp "$hosts" /etc/hosts
printf '%s\n' 'PASS private mount/network namespace and read-only default hosts; product Squid configuration unchanged'
export AEGIS_NATIVE_GUEST=1
set +e
"$fixture/native-utm" \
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
