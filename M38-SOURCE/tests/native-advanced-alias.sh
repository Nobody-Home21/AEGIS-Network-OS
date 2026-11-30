#!/bin/sh
# Disposable appliance child-netns preflight; never run in the initial namespace.
# Keep this separate from the unchanged v8 binary so the patched kernel can be
# qualified without linking another Rust executable on a space-limited builder.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
[ "${AEGIS_NATIVE_GUEST:-}" = 1 ] || { echo 'explicit guest opt-in required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'root fixture required' >&2; exit 1; }
[ -f /etc/aegis/appliance ] && [ ! -L /etc/aegis/appliance ] || exit 1
[ "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE ] || exit 1
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ] || {
    echo 'initial network namespace is forbidden' >&2
    exit 1
}
IP=/usr/sbin/ip
fixture_dir=$(mktemp -d /run/aegis-alias-check.XXXXXX)
trap 'rm -rf "$fixture_dir"' EXIT HUP INT TERM
alias_value=aegis:advanced:v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:aealias0
for interface in aealias0 aealiasbad; do
    if "$IP" link show dev "$interface" >/dev/null 2>&1; then
        echo 'refusing preexisting diagnostic interface' >&2
        exit 1
    fi
done

/bin/busybox timeout 10 "$IP" link add aealias0 alias "$alias_value" type dummy
before=$(/bin/busybox timeout 10 "$IP" -d -j link show dev aealias0)
compact=$(printf '%s' "$before" | tr -d ' \n\r\t')
case "$compact" in
    *'"ifalias":"'"$alias_value"'"'*) ;;
    *) printf 'create-time alias was not installed: %s\n' "$before" >&2; exit 1 ;;
esac
printf 'PASS atomic RTM_NEWLINK alias readback: %s\n' "$before"

# EXCL creation must not relabel or replace an existing device.
code=0
/bin/busybox timeout 10 "$IP" link add aealias0 alias different-owner type dummy >"$fixture_dir/duplicate.log" 2>&1 || code=$?
[ "$code" = 2 ] || { cat "$fixture_dir/duplicate.log" >&2; printf 'duplicate creation did not produce an iproute2 RTNETLINK rejection: status=%s\n' "$code" >&2; exit 1; }
after=$(/bin/busybox timeout 10 "$IP" -d -j link show dev aealias0)
[ "$before" = "$after" ] || { echo 'duplicate creation changed the existing identity' >&2; exit 1; }

# The shipped iproute2 rejects a 256-byte alias before making the netlink
# request. Prove that exact bounded frontend rejection and no residual device;
# do not label this as a kernel oversized-NLA or allocation-failure test.
oversized_alias=$(printf '%0256d' 0)
code=0
/bin/busybox timeout 10 "$IP" link add aealiasbad alias "$oversized_alias" type dummy >"$fixture_dir/oversize.log" 2>&1 || code=$?
# Pinned iproute2 6.15.0-1 invarg() calls exit(-1), observed by the shell as255.
# Accept the conventional status1 parse rejection too, only with this exact
# diagnostic; timeout, signal, executable and unrelated parser errors fail.
printf 'Observed oversized-alias child status=%s\n' "$code"
{ [ "$code" = 1 ] || [ "$code" = 255 ]; } && grep -Fq 'is wrong: alias too long' "$fixture_dir/oversize.log" || {
    cat "$fixture_dir/oversize.log" >&2
    printf 'oversized alias did not produce the expected iproute2 length rejection: status=%s\n' "$code" >&2
    exit 1
}
if "$IP" link show dev aealiasbad >/dev/null 2>&1; then
    echo 'invalid creation left a residual interface' >&2
    exit 1
fi
printf 'PASS iproute2 oversized alias rejected before netlink, status=%s, with no residual device: ' "$code"
cat "$fixture_dir/oversize.log"

# Only the exact successfully created diagnostic identity is withdrawn.
current=$(/bin/busybox timeout 10 "$IP" -d -j link show dev aealias0)
[ "$before" = "$current" ] || { echo 'diagnostic identity changed before cleanup' >&2; exit 1; }
/bin/busybox timeout 10 "$IP" link delete dev aealias0
printf '%s\n' 'AEGIS_NATIVE_ATOMIC_ALIAS_PASS create_readback=1 duplicate_preservation=1 iproute2_oversized_rejection=1 kernel_oversized_nla_tested=0 no_residual=1'
