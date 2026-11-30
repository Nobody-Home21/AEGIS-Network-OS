#!/bin/sh
# Unattended BIOS/UEFI installation, executed before networking and authentication.
# Only a single fully zero-filled eligible disk is eligible for initialization.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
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
    if [ "$result" -ne 0 ] && awk -v p="$boot" '$2==p {found=1} END {exit !found}' /proc/mounts; then umount "$boot" 2>/dev/null || true; fi
    if awk -v p="$efi" '$2==p {found=1} END {exit !found}' /proc/mounts; then umount "$efi" 2>/dev/null || true; fi
    if awk -v p="$media" '$2==p {found=1} END {exit !found}' /proc/mounts; then umount "$media" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
status checking 'Checking existing installation and storage before services start.' discovery 0

# An installed state volume always takes precedence over blank-disk discovery.
# A failed/interrupted old attempt is not silently reformatted or overwritten.
existing=$(/usr/sbin/blkid -t LABEL=AEGIS_STATE -o device 2>/dev/null || true)
set -- $existing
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
    if ! grep -qw 'aegis.installed=1' /proc/cmdline; then
        # noload prevents journal replay while making a decision about media
        # compatibility. No existing controller/configuration files are loaded.
        if ! mount -t ext4 -o ro,noload,nodev,nosuid,noexec "$boot_device" "$boot"; then
            status state_error 'Existing boot storage could not be inspected without writes.'
            exit 1
        fi
        if ! /usr/bin/aegis installation-compatibility > /run/aegis/media-compatibility.json.new; then
            mv /run/aegis/media-compatibility.json.new /run/aegis/media-compatibility.json
            if ! umount "$boot"; then
                status state_error 'Incompatible installed storage could not be detached safely.'
                exit 1
            fi
            status live_incompatible_installation 'Installed settings were preserved and not loaded because this media differs from the installed release. This session uses fresh RAM settings and changes will not persist.' compatibility 100
            exit 0
        fi
        mv /run/aegis/media-compatibility.json.new /run/aegis/media-compatibility.json
        umount "$boot"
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
if ! grep -qw 'aegis.autoinstall=1' /proc/cmdline; then
    if grep -qw 'aegis.installed=1' /proc/cmdline; then
        status state_error 'Installed boot could not find its AEGIS state volume.'
        exit 1
    fi
    status live 'Live startup; automatic disk installation is not selected.'
    exit 0
fi

# Match whole local disks only. Optical media, partitions, device-mapper, RAID,
# loop devices, removable media and read-only devices are never candidates.
count=0
candidate=''
candidate_sectors=''
candidate_sequence=''
eligible=0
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
    busy=0
    for part in "$path" "$path"/*; do
        [ -f "$part/dev" ] || continue
        part_name=${part##*/}
        [ -z "$(ls -A "$part/holders" 2>/dev/null)" ] || busy=1
        number=$(cat "$part/dev")
        if awk -v dev="$number" '$3==dev {found=1} END {exit !found}' /proc/self/mountinfo; then busy=1; fi
        if awk -v dev="/dev/$part_name" '$1==dev {found=1} END {exit !found}' /proc/swaps; then busy=1; fi
    done
    [ "$busy" = 0 ] || continue
    eligible=$((eligible+1))
    # Signatures/partition tables identify used disks without a full read.
    if /usr/sbin/blkid -p "/dev/$name" >/dev/null 2>&1; then
        printf 'AEGIS installation: preserving nonblank %s.\n' "$name" >/dev/console
        continue
    fi
    bytes=$((sectors*512))
    sequence=$(cat "$path/diskseq")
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
        if ! /usr/bin/cmp -s -n "$length" "/dev/$name" /dev/zero "$offset" 0; then blank=0; break; fi
        offset=$((offset+length))
        progress=$((offset*10/bytes))
        if [ "$progress" -ne "$previous_progress" ]; then
            status checking 'Verifying every byte of the candidate disk before automatic installation.' verifying_blank "$((progress*10))"
            printf 'AEGIS installation: blank-disk verification %s %s%%.\n' "$name" "$((progress*10))" >/dev/console
            previous_progress=$progress
        fi
    done
    [ "$blank" = 1 ] || continue
    [ "$(cat "$path/diskseq")" = "$sequence" ] || continue
    count=$((count+1))
    candidate="/dev/$name"
    candidate_sectors=$sectors
    candidate_sequence=$sequence
done
device=''
if [ "$count" -eq 0 ]; then
    if [ "$eligible" -eq 0 ]; then status live_no_disk 'No eligible blank installation disk; live management will start automatically.'
    else status live_data_preserved 'No entirely blank disk found; existing disks are preserved and live management will start.'; fi
    exit 0
fi
if [ "$count" -ne 1 ]; then
    status live_ambiguous 'Multiple blank disks are attached; all are preserved and live management will start.'
    exit 0
fi
device=$candidate
status checking 'Verifying installation media before writing to the blank disk.' verifying_media 0

# Verify the immutable boot payload before the first write to the blank disk.
found=0
for medium in /dev/sr[0-9]*; do
    [ -b "$medium" ] || continue
    if mount -t iso9660 -o ro,nodev,nosuid,noexec "$medium" "$media" 2>/dev/null; then
        if [ -s "$media/boot/vmlinuz" ] && [ -s "$media/boot/initramfs.gz" ] && [ -s "$media/boot/SHA256SUMS" ]; then found=1; break; fi
        umount "$media"
    fi
done
if [ "$found" != 1 ]; then
    status media_error 'Installation media could not be read; the blank disk was not modified.'
    exit 1
fi
if ! (cd "$media/boot" && sha256sum -c SHA256SUMS >/dev/null); then
    status media_error 'Installation payload verification failed; the blank disk was not modified.'
    exit 1
fi
root_layout=$(cat /etc/aegis/root-layout 2>/dev/null || true)
if [ "$root_layout" = squashfs-v1 ]; then
    # A split-root image must never install only its bootstrap initramfs.
    if [ ! -s "$media/boot/rootfs.squashfs" ] || [ -L "$media/boot/rootfs.squashfs" ] \
       || [ ! -s /run/aegis/rootfs.sha256 ]; then
        status media_error 'The immutable root payload or its verified boot identity is missing; the blank disk was not modified.'
        exit 1
    fi
    root_hash=$(sha256sum "$media/boot/rootfs.squashfs" | awk '{print $1}')
    if [ "$root_hash" != "$(cat /run/aegis/rootfs.sha256)" ] \
       || ! grep -Eq "^$root_hash  rootfs[.]squashfs$" "$media/boot/SHA256SUMS"; then
        status media_error 'The immutable root differs from the running verified image; the blank disk was not modified.'
        exit 1
    fi
fi
name=${device#/dev/}
[ -b "$device" ] && [ "$(cat "/sys/class/block/$name/ro")" = 0 ] \
    && [ "$(cat "/sys/class/block/$name/size")" = "$candidate_sectors" ] \
    && [ "$(cat "/sys/class/block/$name/diskseq")" = "$candidate_sequence" ] || {
        status device_changed 'Installation disk identity changed after verification; no disk was initialized.'
        exit 1
    }
# Recheck every mount, swap and holder immediately before the first write. A
# long blank scan must not turn a disk that became busy into an install target.
for part in "/sys/class/block/$name" "/sys/class/block/$name"/*; do
    [ -f "$part/dev" ] || continue
    part_name=${part##*/}
    number=$(cat "$part/dev")
    if [ -n "$(ls -A "$part/holders" 2>/dev/null)" ] || \
       awk -v dev="$number" '$3==dev {found=1} END {exit !found}' /proc/self/mountinfo || \
       awk -v dev="/dev/$part_name" '$1==dev {found=1} END {exit !found}' /proc/swaps; then
        status device_changed 'Installation disk became busy after verification; no disk was initialized.'
        exit 1
    fi
done
status installing 'Installing automatically to the single verified blank disk.' partitioning 10
if ! /usr/sbin/sfdisk --wipe never "$device" >/run/aegis-install/partition.log 2>&1 <<'EOF'
label: gpt
unit: sectors

start=2048, size=131072, type=U, name="AEGIS EFI"
start=133120, size=4096, type=21686148-6449-6E6F-744E-656564454649, name="AEGIS BIOS"
start=137216, size=2097152, type=L, name="AEGIS BOOT"
start=2234368, type=L, name="AEGIS STATE"
EOF
then status error 'Partition creation failed. The incomplete installation is preserved for recovery.'; exit 1; fi
case "$name" in *[0-9]) efidev=${device}p1; bootdev=${device}p3; statedev=${device}p4;; *) efidev=${device}1; bootdev=${device}3; statedev=${device}4;; esac
for attempt in 1 2 3 4 5; do
    [ ! -b "$efidev" ] || [ ! -b "$bootdev" ] || [ ! -b "$statedev" ] || break
    sleep 1
done
[ -b "$efidev" ] && [ -b "$bootdev" ] && [ -b "$statedev" ] || { status error 'New partition devices did not appear; automatic installation stopped.'; exit 1; }
status installing 'Creating boot and persistent-state filesystems.' filesystems 25
if ! /usr/sbin/mkfs.vfat -F 32 -n AEGIS_EFI "$efidev"; then
    status error 'EFI filesystem creation failed; automatic installation stopped.'; exit 1
fi
if ! /usr/sbin/mke2fs -q -t ext2 -b 4096 -I 256 -O '^64bit,^metadata_csum' -L AEGIS_BOOT "$bootdev"; then
    status error 'Boot filesystem creation failed; automatic installation stopped.'; exit 1
fi
if ! /usr/sbin/mke2fs -q -t ext4 -L AEGIS_STATE "$statedev"; then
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
status installing 'Committing the installation and mounted persistent state.' committing 95
boot_hash=$(sha256sum "$media/boot/initramfs.gz" | awk '{print $1}')
boot_layout=grub-bios-uefi-ab-initramfs
[ "$root_layout" != squashfs-v1 ] || boot_layout=grub-bios-uefi-ab-squashfs
printf '{"format":2,"complete":true,"boot":"%s","compatibility":"aegis-x86_64-grub-v1","initial_slot":"a","initramfs_sha256":"%s"}\n' "$boot_layout" "$boot_hash" > "$state/installation.json.new"
chmod 0600 "$state/installation.json.new"
mv "$state/installation.json.new" "$state/installation.json"
sync
status installed 'Installation complete. Persistent state is active; the next boot can run from disk without the ISO.' complete 100
