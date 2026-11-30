#!/bin/sh
# Unattended BIOS/UEFI installation, executed before networking and authentication.
# A data-bearing target requires explicit selection and matching console consent.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
boot_flag() (
    set -f
    for flag in $(cat /proc/cmdline); do
        [ "$flag" != "$1" ] || exit 0
    done
    exit 1
)
umask 077
mkdir -p /run/aegis /run/aegis-install /var/lib/aegis
chmod 0700 /run/aegis /run/aegis-install
exec 9>/run/aegis/install.lock
/usr/bin/flock -n 9 || exit 0
status_file=/run/aegis/install-status.json
media=/run/aegis-install/media
boot=/run/aegis/boot
efi=/run/aegis-install/efi
state=/var/lib/aegis
mkdir -p "$media" "$boot" "$efi"
storage() { /usr/bin/python3 -I -B /usr/share/aegis-installer/iso-storage.py "$@"; }
state_mounted=0
device=''
eligible=0
count=0
mount_boot_rw() {
    selected=$1
    if awk -v p="$boot" '$2==p {found=1} END {exit !found}' /proc/mounts; then
        # The immutable-root boot stage already holds this selected volume.
        # Adopt only that exact, verified mount; never cover an unknown mount.
        [ -s /run/aegis/root-boot-device ] \
          && [ "$(cat /run/aegis/root-boot-device)" = "$selected" ] \
          && [ -s /run/aegis/root-integrity.json ] \
          && awk -v p="$boot" -v d="$selected" '$1==d && $2==p && $3=="ext4" {n++} END {exit n!=1}' /proc/mounts \
          || return 1
        mount -o remount,rw,nodev,nosuid,noexec "$boot"
    else
        mount -t ext4 -o nodev,nosuid,noexec "$selected" "$boot"
    fi
}
status() {
    # Every value is an internal literal or a separately validated device name.
    # Do not serialize an unusual block-device alias as executable JSON syntax.
    shown_device=$device
    printf '%s\n' "$shown_device" | grep -Eq '^(/dev/[a-zA-Z0-9_./-]+)?$' || shown_device=''
    printf '{"status":"%s","message":"%s","device":"%s","phase":"%s","progress_percent":%s,"eligible_disks":%s,"blank_disks":%s,"checked_at":%s}\n' \
        "$1" "$2" "$shown_device" "${3:-$1}" "${4:-null}" "$eligible" "$count" "$(date +%s)" > "$status_file.new"
    chmod 0600 "$status_file.new"
    mv "$status_file.new" "$status_file"
    printf 'AEGIS installation: %s\n' "$2" >/dev/console
}
cleanup() {
    result=$?
    if [ "$result" -ne 0 ] && grep -q '"status":"installing"' "$status_file" 2>/dev/null; then
        status error 'Installation failed after disk initialization. The incomplete installation is preserved for recovery.'
    fi
    if [ "$result" -ne 0 ] && [ "$state_mounted" = 1 ]; then umount "$state" 2>/dev/null || true; fi
    if [ "$result" -ne 0 ] && awk -v p="$boot" '$2==p {found=1} END {exit !found}' /proc/mounts; then umount "$boot" 2>/dev/null || true; fi
    if awk -v p="$efi" '$2==p {found=1} END {exit !found}' /proc/mounts; then umount "$efi" 2>/dev/null || true; fi
    if [ "$media" != /run/aegis-root-media ] && awk -v p="$media" '$2==p {found=1} END {exit !found}' /proc/mounts; then umount "$media" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
status checking 'Checking existing installation and storage before services start.' discovery 0

# The interactive ISO entry is distinct from unattended blank-disk deployment.
interactive=0
if boot_flag 'aegis.confirmwipe=1' && boot_flag 'aegis.autoinstall=1' &&
   boot_flag 'aegis.ephemeral=1' && ! boot_flag 'aegis.installed=1'; then
    interactive=1
    # Until installation succeeds the service must use RAM, even if an older
    # AEGIS_STATE label is still attached. This also survives a service restart.
    : > /run/aegis/install-live-only
fi
# Optical sessions can read saved settings only through a volatile view. A
# restart of the service must never rediscover and mount the underlying disk.
live_disk=''
start_live() {
    fallback=$1
    : > /run/aegis/install-live-only
    set --
    [ -z "$live_disk" ] || set -- "$live_disk"
    if storage live "$@"; then
        : > /run/aegis/live-overlay
        status live_saved 'Live session loaded saved AEGIS settings. Changes last until reboot.' complete 100
    else
        live_rc=$?
        if [ "$live_rc" = 3 ]; then
            status "$fallback" 'Live session started with defaults. No readable AEGIS configuration was found.'
        else
            status live_incompatible_installation 'Saved settings could not be selected or validated. Live session uses defaults in RAM.'
        fi
    fi
}

installed=0
boot_flag 'aegis.installed=1' && installed=1
if [ "$installed" = 0 ] && [ "$interactive" = 0 ]; then
    if ! boot_flag 'aegis.autoinstall=1'; then
        start_live live
        exit 0
    fi
    : > /run/aegis/install-live-only
fi
existing=$(/usr/sbin/blkid -t LABEL=AEGIS_STATE -o device 2>/dev/null || true)
if [ "$installed" = 0 ]; then set --; else set -- $existing; fi
if [ "$#" -gt 1 ]; then
    status ambiguous_state 'Multiple AEGIS state volumes are attached; automatic installation is skipped.'
    exit 0
fi
if [ "$#" -eq 1 ]; then
    device=$1
    # Inspect boot identity before mounting state. A newer optical boot must
    # not serialize new fields into a disk that still boots an older controller.
    boot_devices=$(/usr/sbin/blkid -t LABEL=AEGIS_BOOT -o device 2>/dev/null || true)
    set -- $boot_devices
    if [ "$#" -ne 1 ]; then
        status state_error 'Existing installation has missing or ambiguous boot storage; remote management remains closed.'
        exit 1
    fi
    boot_device=$1
    state_parent=$(dirname "$(readlink -f "/sys/class/block/${device##*/}")")
    boot_parent=$(dirname "$(readlink -f "/sys/class/block/${boot_device##*/}")")
    if [ "$state_parent" != "$boot_parent" ]; then
        status state_error 'Existing boot storage does not match the saved state.'
        exit 1
    fi
    if ! mount_boot_rw "$boot_device"; then
        status state_error 'Existing boot storage could not be mounted.'
        exit 1
    fi
    if mount -t ext4 -o nodev,nosuid,noexec "$device" "$state"; then
        if [ -s "$state/installation.json" ] && grep -q '"complete":true' "$state/installation.json"; then
            status existing 'Existing AEGIS installation reused; no disk was reformatted.' complete 100
        else
            status existing_state 'Existing AEGIS state reused; no disk was reformatted. Boot installation may be incomplete.'
        fi
        exit 0
    fi
    status state_error 'Existing AEGIS state could not be mounted; no disk was reformatted.'
    exit 1
fi
if [ "$installed" = 1 ]; then
    status state_error 'Installed boot could not find its AEGIS state volume.'
    exit 1
fi

# Match whole local disks only. Optical media, partitions, device-mapper, RAID,
# loop devices, removable media and read-only devices are never candidates.
count=0
candidate=''
candidate_sectors=''
candidate_sequence=''
eligible=0
choices=/run/aegis-install/candidates
: > "$choices"
wipe=0
# Read every relevant mount and holder relation successfully before allowing a write.
disk_idle() {
    disk_sys=$1
    [ -r /proc/self/mountinfo ] && [ -r "$disk_sys/dev" ] || return 1
    for item in "$disk_sys" "$disk_sys"/*; do
        [ "$item" = "$disk_sys" ] || [ -f "$item/partition" ] || continue
        number=$(cat "$item/dev") || return 1
        holders=$(ls -A "$item/holders") || return 1
        [ -z "$holders" ] || return 1
        awk -v dev="$number" '$3==dev {busy=1} END {exit busy ? 1 : 0}' /proc/self/mountinfo || return 1
        if [ -e /proc/swaps ]; then
            swap_paths=$(awk 'NR>1 {print $1}' /proc/swaps) || return 1
            for swap_path in $swap_paths; do
                resolved=$(readlink -f "$swap_path") || return 1
                [ "$resolved" != "/dev/${item##*/}" ] || return 1
            done
        fi
    done
}
for path in /sys/class/block/*; do
    name=${path##*/}
    printf '%s\n' "$name" | grep -Eq '^(vd[a-z]+|sd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)$' || continue
    [ ! -e "$path/partition" ] || continue
    [ "$(cat "$path/ro")" = 0 ] || continue
    [ "$(cat "$path/removable")" = 0 ] || continue
    [ "$(cat "$path/queue/logical_block_size")" = 512 ] || continue
    [ -b "/dev/$name" ] || continue
    sectors=$(cat "$path/size")
    case "$sectors" in ''|*[!0-9]*) continue;; esac
    # 0.6 reserves room for two immutable roots and durable inspection data.
    [ "$sectors" -ge 8388608 ] && [ "$sectors" -le 4294967295 ] || continue
    # The whole device and every child must be unmounted and have no holders.
    disk_idle "$path" || continue
    sequence=$(cat "$path/diskseq") || continue
    case "$sequence" in ''|*[!0-9]*) continue;; esac
    eligible=$((eligible+1))
    used=0
    if /usr/sbin/blkid -p "/dev/$name" >/dev/null 2>&1; then
        used=1
    else
        probe_rc=$?
        [ "$probe_rc" = 2 ] || continue
    fi
    if [ "$used" = 1 ]; then
        printf '%s %s %s used\n' "$name" "$sectors" "$sequence" >>"$choices"
        continue
    fi
    if [ "$interactive" = 1 ]; then
        # The operator must explicitly select and confirm ERASE. Scanning the
        # entire disk to prove all-zero contents is unnecessary and very slow.
        # Do not falsely label a no-signature disk as completely blank.
        printf '%s %s %s unrecognized\n' "$name" "$sectors" "$sequence" >>"$choices"
        continue
    fi
    # Unattended installation is still permitted ONLY after a full-disk zero
    # proof on exactly one idle, eligible device. Never relax that boundary.
    bytes=$((sectors*512))
    offset=0
    blank=1
    previous_progress=-1
    device="/dev/$name"
    status checking 'Verifying every byte of the candidate disk before automatic installation.' verifying_blank 0
    while [ "$offset" -lt "$bytes" ]; do
        length=$((bytes-offset))
        [ "$length" -le 67108864 ] || length=67108864
        # Compare the entire device, not only its partition-table sectors.
        # A read error or even one nonzero byte makes the disk ineligible.
        if /usr/bin/cmp -s -n "$length" "/dev/$name" /dev/zero "$offset" 0; then :
        else cmp_rc=$?; if [ "$cmp_rc" = 1 ]; then blank=0; else blank=error; fi; break; fi
        offset=$((offset+length))
        progress=$((offset*10/bytes))
        if [ "$progress" -ne "$previous_progress" ]; then
            status checking 'Verifying every byte of the candidate disk before automatic installation.' verifying_blank "$((progress*10))"
            printf 'AEGIS installation: blank-disk verification %s %s%%.\n' "$name" "$((progress*10))" >/dev/console
            previous_progress=$progress
        fi
    done
    case "$blank" in
        error) continue;;
        0) printf '%s %s %s used\n' "$name" "$sectors" "$sequence" >>"$choices"; continue;;
        1) printf '%s %s %s blank\n' "$name" "$sectors" "$sequence" >>"$choices";;
    esac
    [ "$(cat "$path/diskseq")" = "$sequence" ] || continue
    count=$((count+1))
    candidate="/dev/$name"
    candidate_sectors=$sectors
    candidate_sequence=$sequence
done
device=''
# Reads only from the local VGA terminal. A timeout or invalid input leaves
# the installer pending; only LIVE cancels and no remote input grants consent.
# The highlighted disk is not authorization to erase any media.
console_line() {
    /bin/busybox timeout 90 /bin/sh -c 'IFS= read -r answer && printf "%s" "$answer"' </dev/tty1
}
# A nonempty invalid response is never interpreted as consent to leave the
# installer. Only an explicit LIVE command exits; no disk is ever erased without
# confirming the currently selected target on the local VGA console.
select_install_disk() {
    [ -s "$choices" ] && [ -c /dev/tty1 ] || return 1
    chvt 1 2>/dev/null || true
    while :; do
        printf '\n\n=== AEGIS NETWORK OS | INSTALLATION ===\n' >/dev/tty1
        printf 'Select the destination disk. The first disk is selected by default.\n' >/dev/tty1
        printf 'WARNING: Clean installation removes partitions and makes existing data inaccessible.\n' >/dev/tty1
        printf 'Quick format does NOT securely erase or sanitize underlying data.\n\n' >/dev/tty1
        ordinal=0
        default_disk=''
        while read -r disk sectors seq state_kind; do
            ordinal=$((ordinal+1))
            if [ "$ordinal" -eq 1 ]; then marker='>'; default_disk=$disk; else marker=' '; fi
            printf '%s [%s] /dev/%s | %s MiB | %s\n' "$marker" "$ordinal" "$disk" "$((sectors / 2048))" "$state_kind" >/dev/tty1
        done <"$choices"
        printf '\nEnter = highlighted first disk | number / device name = select | LIVE = live session\nSelection: ' >/dev/tty1
        selected=$(console_line) || { printf '\nNo input received. Enter LIVE to boot without installation.\n' >/dev/tty1; continue; }
        [ "$selected" != LIVE ] || return 1
        [ -n "$selected" ] || selected=$default_disk
        ordinal=0
        matched=''
        while read -r disk sectors seq state_kind; do
            ordinal=$((ordinal+1))
            if [ "$selected" = "$disk" ] || [ "$selected" = "/dev/$disk" ] || [ "$selected" = "$ordinal" ]; then
                matched=$disk
                candidate="/dev/$disk"
                candidate_sectors=$sectors
                candidate_sequence=$seq
                selected_state=$state_kind
                break
            fi
        done <"$choices"
        if [ -z "$matched" ]; then
            printf 'Unknown disk selection. Try again; nothing was changed.\n' >/dev/tty1
            continue
        fi
        live_disk=$matched
        proposal=''
        if [ "$selected_state" = used ]; then
            proposal=$(storage inspect "$matched" "$candidate_sequence" 2>/run/aegis-install/inspect.log) || proposal=''
        fi
        if [ -n "$proposal" ]; then
            read -r operation old_version new_version proof <<PROPOSAL
$proposal
PROPOSAL
            printf '\nVerified installation %s found. ISO version %s.\n' "$old_version" "$new_version" >/dev/tty1
            printf 'To preserve configuration and data, type %s %s.\n' "$operation" "$matched" >/dev/tty1
        else
            printf '\nNo verified preservation option for %s.\n' "$candidate" >/dev/tty1
        fi
        printf 'TARGET: %s | %s MiB | %s\n' "$candidate" "$((candidate_sectors / 2048))" "$selected_state" >/dev/tty1
        printf 'Type ERASE to QUICK-FORMAT this SELECTED disk (existing data becomes inaccessible).\n' >/dev/tty1
        printf 'BACK = choose another disk | LIVE = boot without installing.\n' >/dev/tty1
        printf 'The legacy exact confirmation ERASE %s also works.\nChoice: ' "$matched" >/dev/tty1
        while :; do
            answer=$(console_line) || { printf '\nInput timed out; type BACK, LIVE or the confirmation.\nChoice: ' >/dev/tty1; continue; }
            case "$answer" in
                BACK) break;;
                LIVE) return 1;;
                ERASE) wipe=1; return 0;;
                *)
                    if [ "$answer" = "ERASE $matched" ]; then wipe=1; return 0; fi
                    if [ -n "$proposal" ] && [ "$answer" = "$operation $matched" ]; then preserve_proof=$proof; return 0; fi
                    printf 'Not confirmed. No write has occurred. Type ERASE, BACK or LIVE.\nChoice: ' >/dev/tty1
                    ;;
            esac
        done
    done
}
preserve_proof=''
if [ "$interactive" = 1 ]; then
    status checking 'Awaiting local disk selection and installation choice.' confirm_disk 0
    if ! select_install_disk; then
        start_live live_data_preserved
        exit 0
    fi
elif [ "$count" -eq 0 ]; then
    if [ "$eligible" -eq 0 ]; then start_live live_no_disk; else start_live live_data_preserved; fi
    exit 0
elif [ "$count" -ne 1 ] || [ "$eligible" -ne 1 ]; then
    start_live live_ambiguous
    exit 0
fi
device=$candidate
status checking 'Verifying installation media before writing to the selected disk.' verifying_media 0

# Verify the immutable boot payload before the first write to the blank disk.
found=0
if [ "$(cat /etc/aegis/root-layout 2>/dev/null || true)" = squashfs-v1 ]; then
    media=/run/aegis-root-media
    if awk -v p="$media" '$2==p && $3=="iso9660" && $4 ~ /(^|,)ro(,|$)/ {n++} END {exit n!=1}' /proc/mounts; then found=1; fi
else
for medium in /dev/sr[0-9]*; do
    [ -b "$medium" ] || continue
    if mount -t iso9660 -o ro,nodev,nosuid,noexec "$medium" "$media" 2>/dev/null; then
        if [ -s "$media/boot/vmlinuz" ] && [ -s "$media/boot/initramfs.gz" ] && [ -s "$media/boot/SHA256SUMS" ]; then found=1; break; fi
        umount "$media"
    fi
done
fi
if [ "$found" != 1 ]; then
    status media_error 'Installation media could not be read; the selected disk was not modified.'
    exit 1
fi
root_layout=$(cat /etc/aegis/root-layout 2>/dev/null || true)
if [ "$root_layout" = squashfs-v1 ]; then
    # A split-root image must never install only its bootstrap initramfs.
    if [ ! -s "$media/boot/rootfs.squashfs" ] || [ -L "$media/boot/rootfs.squashfs" ] \
       || [ ! -s /run/aegis/rootfs.sha256 ]; then
        status media_error 'The immutable root payload or its verified boot identity is missing; the selected disk was not modified.'
        exit 1
    fi
    if ! storage verify-media "$media/boot" "$(cat /run/aegis/rootfs.sha256)"; then
        status media_error 'ISO payload inventory is invalid. The selected disk was preserved.'
        exit 1
    fi
elif ! (cd "$media/boot" && sha256sum -c SHA256SUMS >/dev/null); then
    status media_error 'Installation payload verification failed; the selected disk was not modified.'
    exit 1
fi
name=${device#/dev/}
if [ "$installed" = 0 ]; then
    for label in AEGIS_STATE AEGIS_BOOT; do
        if others=$(/usr/sbin/blkid -c /dev/null -t "LABEL=$label" -o device 2>/dev/null); then :
        else probe_rc=$?; [ "$probe_rc" = 2 ] || { status live_ambiguous 'Disk labels could not be verified. Continuing live.'; exit 0; }; fi
        for other in $others; do
            diskpath=$(readlink -f "/sys/class/block/$name")
            otherpath=$(readlink -f "/sys/class/block/${other##*/}")
            case "$otherpath" in "$diskpath"|"$diskpath"/*) :;;
                *) start_live live_ambiguous; printf 'Another disk has an AEGIS label; installation skipped.\n' >/dev/console; exit 0;;
            esac
        done
    done
fi
verify_target_idle() {
[ -b "$device" ] && [ "$(cat "/sys/class/block/$name/ro")" = 0 ] \
    && [ "$(cat "/sys/class/block/$name/removable")" = 0 ] \
    && [ "$(cat "/sys/class/block/$name/queue/logical_block_size")" = 512 ] \
    && [ "$(cat "/sys/class/block/$name/size")" = "$candidate_sectors" ] \
    && [ "$(cat "/sys/class/block/$name/diskseq")" = "$candidate_sequence" ] || {
        status device_changed 'Installation disk identity changed after verification; no disk was initialized.'
        exit 1
    }
# Recheck every mount, swap and holder immediately before the first write. A
# long blank scan must not turn a disk that became busy into an install target.
if ! disk_idle "/sys/class/block/$name"; then
    status device_changed 'Installation disk became busy or could not be verified; no disk was initialized.'
    exit 1
fi
}
verify_target_idle
if [ -n "$preserve_proof" ]; then
    status updating 'Writing and verifying the inactive OS slot. The existing state partition is read-only.' copying_payload 50
    if ! storage preserve "$name" "$candidate_sequence" "$preserve_proof"; then
        status error 'OS replacement did not finish. Inspect the disk boot selector before retrying.'
        exit 1
    fi
    start_live live_data_preserved
    if [ -f /run/aegis/live-overlay ]; then
        session='This Live session loaded saved settings into a volatile view.'
    else
        session='This Live session uses default settings in RAM.'
    fi
    status os_replaced "OS replacement completed. Remove the ISO and boot the disk. $session" complete 100
    exit 0
fi
for required_tool in /usr/sbin/sfdisk /usr/sbin/mkfs.vfat /usr/sbin/mke2fs /usr/bin/grub-editenv /usr/sbin/grub-install; do
    if [ ! -x "$required_tool" ]; then
        status media_error 'A required installation tool is missing from the ISO. The selected disk was preserved.'
        exit 1
    fi
done
if [ ! -s /usr/share/aegis-installer/grub-ab.cfg ] || [ ! -s /usr/share/aegis-installer/bootx64.efi ] ||
   [ ! -d /usr/lib/grub/x86_64-efi ] || [ ! -d /usr/lib/grub/i386-pc ]; then
    status media_error 'The ISO bootloader files are incomplete. The selected disk was preserved.'
    exit 1
fi
if [ "$wipe" = 1 ]; then
    status installing 'Quick-clearing disk metadata (not overwriting the entire disk).' metadata 5
    if ! storage quick-clean "$name" "$candidate_sequence" "$candidate_sectors"; then
        status error 'Quick clean failed. Disk partition metadata may be incomplete; no filesystem was created.'
        exit 1
    fi
    verify_target_idle
    status installing 'Creating GPT partitions and removing old filesystem signatures.' partitioning 10
    set -- --wipe always --wipe-partitions always
else
    status installing 'Installing automatically to the single verified blank disk.' partitioning 10
    set -- --wipe never
fi
if ! /usr/sbin/sfdisk "$@" "$device" >/run/aegis-install/partition.log 2>&1 <<'EOF'
label: gpt
unit: sectors

start=2048, size=131072, type=U, name="AEGIS EFI"
start=133120, size=4096, type=21686148-6449-6E6F-744E-656564454649, name="AEGIS BIOS"
start=137216, size=2097152, type=L, name="AEGIS BOOT"
start=2234368, type=L, name="AEGIS STATE"
EOF
then status error 'Partition creation failed. The incomplete installation is preserved for recovery.'; exit 1; fi
case "$name" in *[0-9]) efidev=${device}p1; bootdev=${device}p3; statedev=${device}p4;; *) efidev=${device}1; bootdev=${device}3; statedev=${device}4;; esac
# Existing device nodes can survive a table rewrite until the kernel publishes
# the replacement geometry. Wait for all three filesystems' target partitions.
partitions_ready() {
    [ "$(cat "/sys/class/block/$name/diskseq")" = "$candidate_sequence" ] || return 1
    target_path=$(readlink -f "/sys/class/block/$name") || return 1
    for spec in "$efidev:2048:131072" "$bootdev:137216:2097152" "$statedev:2234368:rest"; do
        entry=${spec%%:*}; geometry=${spec#*:}; start=${geometry%:*}; size=${geometry#*:}
        sys="/sys/class/block/${entry##*/}"
        [ -b "$entry" ] && [ "$(dirname "$(readlink -f "$sys")")" = "$target_path" ] &&
            [ "$(cat "$sys/start")" = "$start" ] || return 1
        actual=$(cat "$sys/size") || return 1
        case "$actual" in ''|*[!0-9]*) return 1;; esac
        if [ "$size" = rest ]; then
            tail_sectors=$((candidate_sectors-start-actual))
            [ "$actual" -gt 0 ] && [ "$tail_sectors" -ge 33 ] && [ "$tail_sectors" -le 4096 ] || return 1
        else
            [ "$actual" = "$size" ] || return 1
        fi
    done
}
for attempt in 1 2 3 4 5; do partitions_ready && break; sleep 1; done
partitions_ready && disk_idle "/sys/class/block/$name" || {
    status error 'The new partition devices, geometry or disk availability could not be verified.'
    exit 1
}
status installing 'Creating boot and persistent-state filesystems.' filesystems 25
set --
[ "$wipe" = 0 ] || set -- -F
if ! /usr/sbin/mkfs.vfat -F 32 -n AEGIS_EFI "$efidev"; then
    status error 'EFI filesystem creation failed; automatic installation stopped.'; exit 1
fi
if ! /usr/sbin/mke2fs "$@" -q -t ext2 -b 4096 -I 256 -O '^64bit,^metadata_csum' -L AEGIS_BOOT "$bootdev"; then
    status error 'Boot filesystem creation failed; automatic installation stopped.'; exit 1
fi
# Explicitly request lazy inode/journal initialization for fast ext4 creation.
# This is quick formatting, not an encryption wipe or data sanitization.
if ! /usr/sbin/mke2fs "$@" -q -t ext4 -E lazy_itable_init=1,lazy_journal_init=1 -L AEGIS_STATE "$statedev"; then
    status error 'State filesystem creation failed; automatic installation stopped.'; exit 1
fi
mount -t ext4 -o nodev,nosuid,noexec "$bootdev" "$boot"
mount -t vfat -o nodev,nosuid,noexec "$efidev" "$efi"
mkdir -p "$boot/slots/a" "$boot/slots/b" "$boot/grub" "$efi/EFI/BOOT"
status installing 'Copying and checking the installed kernel and appliance root.' copying_payload 50
cp "$media/boot/vmlinuz" "$boot/slots/a/vmlinuz"
cp "$media/boot/initramfs.gz" "$boot/slots/a/initramfs.gz"
if [ "$root_layout" = squashfs-v1 ]; then cp "$media/boot/rootfs.squashfs" "$boot/slots/a/rootfs.squashfs"; fi
cp "$media/boot/SHA256SUMS" "$boot/slots/a/SHA256SUMS"
if [ -s /etc/aegis/release.json ]; then cp /etc/aegis/release.json "$boot/slots/a/release.json"; fi
(cd "$boot/slots/a" && sha256sum -c SHA256SUMS >/dev/null)
cp /usr/share/aegis-installer/grub-ab.cfg "$boot/grub/grub.cfg"
cp -R /usr/lib/grub/x86_64-efi "$boot/grub/x86_64-efi"
cp /usr/share/aegis-installer/bootx64.efi "$efi/EFI/BOOT/BOOTX64.EFI"
/usr/bin/grub-editenv "$boot/grub/good.env" create
/usr/bin/grub-editenv "$boot/grub/good.env" set aegis_good=a
/usr/bin/grub-editenv "$boot/grub/trial.env" create
/usr/bin/grub-editenv "$boot/grub/trial.env" set aegis_pending= aegis_tries=0
status installing 'Installing BIOS and UEFI boot support.' bootloader 75
# Both boot paths are installed regardless of which firmware started the ISO.
# --no-nvram preserves the firmware's existing boot order; the standard removable
# EFI path permits boot on a new VM without an enrollment wizard.
/usr/sbin/grub-install --target=i386-pc --boot-directory="$boot" --modules='part_gpt ext2 normal configfile search search_label loadenv test linux' --recheck "$device" >/run/aegis-install/bootloader.log 2>&1
# grub-install uses $boot/grub and preserves our deterministic configuration.
sync
umount "$efi"
mount -t ext4 -o nodev,nosuid,noexec "$statedev" "$state"
state_mounted=1
status installing 'Committing the installation and mounted persistent state.' committing 95
boot_hash=$(sha256sum "$media/boot/initramfs.gz" | awk '{print $1}')
boot_layout=grub-bios-uefi-ab-initramfs
[ "$root_layout" != squashfs-v1 ] || boot_layout=grub-bios-uefi-ab-squashfs
printf '{"format":2,"complete":true,"boot":"%s","compatibility":"aegis-x86_64-grub-v1","initial_slot":"a","initramfs_sha256":"%s"}\n' "$boot_layout" "$boot_hash" > "$state/installation.json.new"
chmod 0600 "$state/installation.json.new"
mv "$state/installation.json.new" "$state/installation.json"
sync
rm -f /run/aegis/install-live-only
status installed 'Installation complete. Persistent state is active; the next boot can run from disk without the ISO.' complete 100
