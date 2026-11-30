#!/bin/sh
# Disposable QEMU guest fault fixture. Never installed in a product image.
# The caller must authenticate at the VGA console and authorize this exact run.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
export LC_ALL=C
umask 077
bb=/mnt/resilience/busybox
data=/var/lib/aegis
state=$data/controller
run=/run/aegis-resilience
fill=$data/.resilience-space-fill
probe=$state/.resilience-space-probe
fail() { printf 'AEGIS_RESILIENCE_FAIL: %s\n' "$*"; exit 1; }
[ -x "$bb" ] || fail 'diagnostic BusyBox is unavailable'
[ "$("$bb" id -u)" = 0 ] || fail 'authenticated guest administrator is required'
[ -f /run/aegis-resilience-authorized ] || fail 'disposable guest authorization is absent'
[ "$("$bb" cat /run/aegis-resilience-authorized)" = disposable-qemu-only ] || fail 'invalid fixture authorization'
[ -s "$state/state.json" ] && [ -s "$state/network.json" ] || fail 'installed state is missing'
device=$("$bb" awk -v target="$data" '$2 == target && $3 == "ext4" { print $1 }' /proc/mounts)
[ "$device" = /dev/vda4 ] && [ -b "$device" ] || fail 'expected disposable virtio ext4 state volume is not mounted'
"$bb" mkdir -p "$run"

case "${1:-}" in
  prepare)
    [ ! -e "$fill" ] && [ ! -e "$probe" ] && [ ! -e "$data/.resilience-initial-boot-id" ] || fail 'fixture files already exist'
    "$bb" sha256sum "$state/state.json" "$state/network.json" >"$run/saved-state.sha256"
    nft -s list table inet aegis >"$run/kernel-before.nft"
    "$bb" cat /proc/sys/kernel/random/boot_id >"$data/.resilience-initial-boot-id"
    "$bb" sync
    printf 'AEGIS_RESILIENCE_%s\n' PREPARED
    ;;
  fill)
    [ -s "$run/saved-state.sha256" ] && [ ! -e "$fill" ] || fail 'fixture preparation is incomplete'
    # A fresh 1 GiB disk has less than 1 GiB of state space. This command is
    # bounded even if a future layout is unexpected. It consumes root-reserved
    # ext4 blocks too, so a root controller really receives ENOSPC.
    if "$bb" dd if=/dev/zero of="$fill" bs=1048576 count=1024 2>"$run/fill-error"; then
        fail 'bounded fill did not exhaust the state filesystem'
    fi
    "$bb" grep -q 'No space left on device' "$run/fill-error" || fail 'fill failed for a reason other than ENOSPC'
    if "$bb" dd if=/dev/zero of="$probe" bs=4096 count=1 2>"$run/probe-error"; then
        fail 'controller directory still accepted a block write'
    fi
    "$bb" grep -q 'No space left on device' "$run/probe-error" || fail 'controller write did not report ENOSPC'
    available=$("$bb" df -Pk "$data" | "$bb" awk 'NR == 2 { print $4 }')
    [ "$available" = 0 ] || fail 'state filesystem is not full'
    bytes=$("$bb" wc -c <"$fill")
    printf 'AEGIS_RESILIENCE_FULL_BYTES=%s\n' "$bytes"
    printf 'AEGIS_RESILIENCE_FREE_KIB=%s\n' "$available"
    printf 'AEGIS_RESILIENCE_%s\n' SPACE_EXHAUSTED
    ;;
  unchanged)
    "$bb" sha256sum -c "$run/saved-state.sha256" >/dev/null || fail 'saved state changed after rejected mutations'
    nft -s list table inet aegis >"$run/kernel-after.nft"
    "$bb" cmp "$run/kernel-before.nft" "$run/kernel-after.nft" || fail 'live kernel policy changed after rejected mutations'
    printf 'AEGIS_RESILIENCE_%s\n' UNCHANGED
    ;;
  release)
    [ -f "$fill" ] || fail 'space fixture is not present'
    "$bb" rm -f "$fill" "$probe"
    "$bb" sync
    available=$("$bb" df -Pk "$data" | "$bb" awk 'NR == 2 { print $4 }')
    [ "$available" -gt 1024 ] || fail 'removing only fixture files did not restore space'
    printf 'AEGIS_RESILIENCE_%s\n' RELEASED
    ;;
  boot-changed)
    [ -s "$data/.resilience-initial-boot-id" ] || fail 'initial boot identity is missing'
    old=$("$bb" cat "$data/.resilience-initial-boot-id")
    new=$("$bb" cat /proc/sys/kernel/random/boot_id)
    [ -n "$old" ] && [ -n "$new" ] && [ "$old" != "$new" ] || fail 'guest boot identity did not change'
    [ ! -e "$fill" ] && [ ! -e "$probe" ] || fail 'space fixture survived cleanup'
    "$bb" rm "$data/.resilience-initial-boot-id"
    printf 'AEGIS_RESILIENCE_%s\n' BOOT_CHANGED
    ;;
  *) fail 'expected prepare, fill, unchanged, release, or boot-changed' ;;
esac
