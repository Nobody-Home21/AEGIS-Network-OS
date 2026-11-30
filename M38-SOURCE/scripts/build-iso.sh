#!/usr/bin/env bash
# Package completed source-built kernel/rootfs with BIOS and UEFI boot entries.
set -euo pipefail
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
images=${1:-"$project/output/buildroot/build/images"}
dest=${2:-"$images/aegis-x86_64.iso"}
host=${AEGIS_HOST_TOOLS:-"$(dirname "$images")/host"}
target=${AEGIS_TARGET_ROOT:-"$(dirname "$images")/target"}
for tool in grub-mkimage grub-mkstandalone xorriso mformat mmd mcopy; do
    [ -x "$host/bin/$tool" ] || { echo "Missing source-built host utility: $host/bin/$tool" >&2; exit 1; }
done
[ -f "$images/bzImage" ] && [ -f "$images/rootfs.cpio.gz" ] && [ -f "$images/rootfs.squashfs" ] || { echo 'Completed kernel, immutable root and bootstrap initramfs required.' >&2; exit 1; }
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
mkdir -p "$tree/boot/grub" "$tree/EFI/BOOT"
cp "$images/bzImage" "$tree/boot/vmlinuz"
cp "$images/rootfs.cpio.gz" "$tree/boot/initramfs.gz"
cp "$images/rootfs.squashfs" "$tree/boot/rootfs.squashfs"
(cd "$tree/boot" && sha256sum vmlinuz initramfs.gz rootfs.squashfs > SHA256SUMS)
cat > "$tree/boot/grub/grub.cfg" <<'CFG'
terminal_input console
terminal_output console
set default=0
set timeout=10
menuentry 'AEGIS Live - no disk installation' {
    linux /boot/vmlinuz console=tty0 quiet net.ifnames=0 aegis.ephemeral=1
    initrd /boot/initramfs.gz
}
menuentry 'Install AEGIS (upgrade, reinstall, or clean install)' {
    linux /boot/vmlinuz console=tty0 quiet net.ifnames=0 aegis.ephemeral=1 aegis.autoinstall=1 aegis.confirmwipe=1
    initrd /boot/initramfs.gz
}
CFG
cat > "$tree/embedded.cfg" <<'CFG'
search --no-floppy --label AEGIS_SOURCE --set=root
set prefix=($root)/boot/grub
configfile /boot/grub/grub.cfg
CFG
modules='part_gpt part_msdos fat iso9660 normal configfile search search_label linux boot echo'
"$host/bin/grub-mkimage" -O i386-pc-eltorito -d "$target/usr/lib/grub/i386-pc" \
    -p /boot/grub -c "$tree/embedded.cfg" -o "$tree/boot/grub/eltorito.img" biosdisk $modules
"$host/bin/grub-mkstandalone" -O x86_64-efi -d "$target/usr/lib/grub/x86_64-efi" \
    --locales='' --fonts='' --modules="$modules" -o "$tree/EFI/BOOT/BOOTX64.EFI" \
    "boot/grub/grub.cfg=$tree/embedded.cfg"
# M37: avoid the old hard-coded 16 MiB FAT image. Start at a conservative
# 8 MiB, sized for the actual EFI loader; grow only when formatting/copying
# proves the candidate too small. The El Torito EFI boot catalog is preserved.
# Keep the external fallback BOOTX64.EFI for firmware/USB compatibility.
efi_bytes=$(python3 "$project/scripts/efi-image-size.py" \
    --efi "$tree/EFI/BOOT/BOOTX64.EFI" --min-mib "${AEGIS_EFI_MIN_MIB:-8}")
while :; do
    [ "$efi_bytes" -le 67108864 ] || { echo 'UEFI FAT payload cannot fit within bounded 64 MiB' >&2;exit 1; }
    rm -f "$tree/EFI/efiboot.img"
    truncate -s "$efi_bytes" "$tree/EFI/efiboot.img"
    if "$host/bin/mformat" -i "$tree/EFI/efiboot.img" :: \
        && "$host/bin/mmd" -i "$tree/EFI/efiboot.img" ::/EFI ::/EFI/BOOT \
        && "$host/bin/mcopy" -i "$tree/EFI/efiboot.img" "$tree/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI; then
        echo "EFI FAT boot payload: $efi_bytes bytes"
        break
    fi
    efi_bytes=$((efi_bytes * 2))
    echo "FAT copy failed; trying ${efi_bytes} bytes" >&2
done
rm "$tree/embedded.cfg"
"$host/bin/xorriso" -as mkisofs -quiet -V AEGIS_SOURCE -o "$dest" \
    -b boot/grub/eltorito.img -c boot/grub/boot.cat -no-emul-boot -boot-load-size 4 -boot-info-table \
    -eltorito-alt-boot -e EFI/efiboot.img -no-emul-boot "$tree"
sha256sum "$dest"
echo 'Created source-built BIOS/UEFI ISO with live default and explicit guarded install choice.'
