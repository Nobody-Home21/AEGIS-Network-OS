#!/bin/sh
set -eu
test "$(id -u)" = 0
test "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE
# Named diagnostic entrypoints select one independently reported protocol
# case. The default entrypoint retains the complete ordered peer suite.
case "${0##*/}" in
    nts.sh|routing.sh|dhcp.sh|pd.sh|ha.sh|audit.sh)
        AEGIS_NATIVE_SERVICES_CASE=${0##*/}
        AEGIS_NATIVE_SERVICES_CASE=${AEGIS_NATIVE_SERVICES_CASE%.sh}
        export AEGIS_NATIVE_SERVICES_CASE
        ;;
    *) ;;
esac
test ! -e /run/netns/aegis-services-qa
/usr/sbin/ip netns add aegis-services-qa
trap '/usr/sbin/ip netns del aegis-services-qa' EXIT HUP INT TERM
printf '%s\n' 'AEGIS_NATIVE_PRISTINE_LINKS_BEGIN'
/usr/sbin/ip netns exec aegis-services-qa /usr/sbin/ip -d -o link show
printf '%s\n' 'AEGIS_NATIVE_PRISTINE_LINKS_END'
AEGIS_NATIVE_SERVICES_GUEST=1 AEGIS_KEA_ROOT=/run/aegis-native-fixture/kea /usr/sbin/ip netns exec aegis-services-qa /run/aegis-native-fixture/native-advanced-services --ignored --nocapture --test-threads=1
