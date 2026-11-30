#!/bin/sh
# Run actual local IPC checks against the controller installed in this guest.
# Every daemon uses disposable lab state; no host or guest firewall is changed.
set -eu
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
fixture=/run/aegis-native-fixture
test -x "$fixture/native-control"
test -x /usr/bin/aegis
export AEGIS_BINARY=/usr/bin/aegis
for check in \
    readiness_probe_rejects_a_different_live_actuator_pid \
    actual_unix_transport_requires_peer_identity_and_a_separate_session \
    socket_substitution_and_oversized_frames_do_not_mutate_state \
    frontend_keeps_origin_and_body_limits_before_crossing_the_boundary \
    administrative_lock_does_not_starve_control_health
do
    "$fixture/native-control" "$check" --exact --ignored --nocapture --test-threads=1
done
# UID0 is an intentional recovery principal, so prove peer rejection under the
# actual unprivileged account rather than counting the root test's early return.
/bin/busybox su -s /bin/sh nobody -c \
    'AEGIS_BINARY=/usr/bin/aegis /run/aegis-native-fixture/native-control unknown_unix_peer_is_disconnected_before_parsing_a_request --exact --ignored --nocapture --test-threads=1'
printf '%s\n' 'AEGIS_CONTROL_BOUNDARY_NATIVE_RESULT={"result":"PASS","checks":6,"controller":"/usr/bin/aegis","unknown_peer_exercised_as":"nobody"}'
