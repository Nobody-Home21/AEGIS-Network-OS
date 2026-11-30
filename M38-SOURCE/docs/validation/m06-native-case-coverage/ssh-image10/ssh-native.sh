#!/bin/sh
# Disposable guest only: rotates the shared test credential, starts only owned
# managed SSH scopes in a child network namespace, and tests encrypted restore.
set -eu
fixture=/run/aegis-native-fixture
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
test -f "$fixture/native-ssh"
test -d /sys/fs/cgroup/aegis-ssh && test ! -L /sys/fs/cgroup/aegis-ssh
test "$(stat -c '%u:%g:%a' /sys/fs/cgroup/aegis-ssh)" = 0:0:700
test -f /sys/fs/cgroup/aegis-ssh/cgroup.kill
test "$(stat -c '%u:%g:%a' /run/sshd)" = 0:0:755
awk '$2 == "/sys/fs/cgroup" && $3 == "cgroup2" {
 split($4, options, ","); for (key in options) present[options[key]] = 1
 if (present["rw"] && present["nosuid"] && present["nodev"] && present["noexec"]) valid = 1
} END { exit !valid }' /proc/mounts
printf '%s\n' 'PASS OS-owned unified cgroup mount, root-private SSH parent and privsep directory'
export AEGIS_NATIVE_SSH_GUEST=1
exec /bin/busybox unshare -n "$fixture/native-ssh" \
 guest_managed_ssh_authentication_scope_and_restore --exact --ignored --nocapture --test-threads=1
