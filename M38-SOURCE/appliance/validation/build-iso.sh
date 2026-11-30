#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 2 ]; then echo "Usage: $0 DEBIAN_TOOL_ROOT VALIDATION_OUTPUT_DIR" >&2; exit 2; fi
tools_root=$(cd "$1" && pwd)
output=$(cd "$2" && pwd)
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
mkdir -p "$tree/isolinux" "$tree/boot/grub" "$tree/EFI/BOOT"
cp "$tools_root/usr/lib/ISOLINUX/isolinux.bin" "$tree/isolinux/"
cp "$tools_root/usr/lib/syslinux/modules/bios/ldlinux.c32" "$tree/isolinux/"
cp "$output/vmlinuz" "$tree/boot/vmlinuz"
cp "$output/aegis-validation-initramfs.cpio.gz" "$tree/boot/initramfs.gz"
[ -s "$output/rootfs.squashfs" ] || { echo 'The immutable root payload is required.' >&2; exit 1; }
cp "$output/rootfs.squashfs" "$tree/boot/rootfs.squashfs"
(cd "$tree/boot" && sha256sum vmlinuz initramfs.gz rootfs.squashfs > SHA256SUMS)
cat >"$tree/isolinux/isolinux.cfg" <<'CFG'
CONSOLE 1
# Only ldlinux/isolinux are needed for the low-footprint BIOS text menu.
# The install label must be discoverable without requiring menu.c32.
PROMPT 1
TIMEOUT 150
DISPLAY /isolinux/bootmsg.txt
DEFAULT live
LABEL live
  MENU LABEL AEGIS live session (no disk installation)
  LINUX /boot/vmlinuz
  INITRD /boot/initramfs.gz
  APPEND console=tty0 quiet net.ifnames=0 aegis.ephemeral=1
LABEL install
  MENU LABEL Install AEGIS (upgrade, reinstall, or clean install)
  LINUX /boot/vmlinuz
  INITRD /boot/initramfs.gz
  APPEND console=tty0 quiet net.ifnames=0 aegis.ephemeral=1 aegis.autoinstall=1 aegis.confirmwipe=1
LABEL selftest
  LINUX /boot/vmlinuz
  INITRD /boot/initramfs.gz
  APPEND console=tty0 quiet panic=3 aegis.selftest=1
CFG
cat >"$tree/isolinux/bootmsg.txt" <<'CFG'
AEGIS Network OS - BIOS Boot
  Press Enter: LIVE session, no disk installation
  Type install: Install AEGIS (upgrade, reinstall, or clean install)
  Existing and ambiguous disks are NEVER erased; no eligible disk = live boot
CFG
cat >"$tree/boot/grub/grub.cfg" <<'CFG'
terminal_input console
terminal_output console
set timeout=5
set default=0
menuentry 'AEGIS live session (no disk installation)' {
    linux /boot/vmlinuz console=tty0 quiet net.ifnames=0 aegis.ephemeral=1
    initrd /boot/initramfs.gz
}
menuentry 'Install AEGIS (upgrade, reinstall, or clean install)' {
    linux /boot/vmlinuz console=tty0 quiet net.ifnames=0 aegis.ephemeral=1 aegis.autoinstall=1 aegis.confirmwipe=1
    initrd /boot/initramfs.gz
}
CFG
cat >"$tree/efi-embedded.cfg" <<'CFG'
search --no-floppy --label AEGIS_VALIDATION --set=root
set prefix=($root)/boot/grub
configfile /boot/grub/grub.cfg
CFG
export LD_LIBRARY_PATH="$tools_root/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
"$tools_root/usr/bin/grub-mkstandalone" -O x86_64-efi \
    -d "$tools_root/usr/lib/grub/x86_64-efi" --locales='' --fonts='' \
    --modules='part_gpt part_msdos fat iso9660 normal configfile search search_label linux' \
    -o "$tree/EFI/BOOT/BOOTX64.EFI" "boot/grub/grub.cfg=$tree/efi-embedded.cfg"
# El Torito EFI media may use FAT16; installed disks receive a FAT32 ESP.
truncate -s 16M "$tree/EFI/efiboot.img"
"$tools_root/usr/sbin/mkfs.vfat" -F 16 -n AEGIS_EFI "$tree/EFI/efiboot.img" >/dev/null
"$tools_root/usr/bin/mmd" -i "$tree/EFI/efiboot.img" ::/EFI ::/EFI/BOOT
"$tools_root/usr/bin/mcopy" -i "$tree/EFI/efiboot.img" "$tree/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
rm "$tree/efi-embedded.cfg"
"$tools_root/usr/bin/xorriso" -as mkisofs -quiet -V AEGIS_VALIDATION \
    -o "$output/aegis-validation-x86_64-bios.iso" \
    -b isolinux/isolinux.bin -c isolinux/boot.cat -no-emul-boot \
    -boot-load-size 4 -boot-info-table \
    -eltorito-alt-boot -e EFI/efiboot.img -no-emul-boot "$tree"
sha256sum "$output/aegis-validation-x86_64-bios.iso"
echo 'Created BIOS/UEFI engineering ISO with explicit live and guarded blank-disk installation entries; installed disks retain A/B boot slots.'
