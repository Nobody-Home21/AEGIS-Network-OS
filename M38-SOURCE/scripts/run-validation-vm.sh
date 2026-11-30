#!/usr/bin/env bash
set -euo pipefail
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
iso=${1:-"$project/../aegis-0.5.0-validation-x86_64.iso"}
disk=${2:-"$project/output/aegis-0.5.0-validation-disk.raw"}
qemu=${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}
vcpus=${AEGIS_VCPUS:-1}
case "$vcpus" in
    1|2|4|8) ;;
    *) echo 'AEGIS_VCPUS must be 1, 2, 4 or 8.' >&2; exit 1 ;;
esac
acceleration=tcg
[ "$vcpus" != 1 ] || acceleration=tcg,thread=single
[ -f "$iso" ] || { echo "Usage: $0 /path/aegis-0.5.0-validation-x86_64.iso [/path/disposable-vm-disk.raw]" >&2; exit 1; }
command -v "$qemu" >/dev/null || { echo 'Install qemu-system-x86_64, or set QEMU_SYSTEM_X86_64 to its path.' >&2; exit 1; }
drives=()
boot_order=d
if [ "${AEGIS_LIVE:-0}" != 1 ]; then
    boot_order=cd
    if [ ! -e "$disk" ]; then
        mkdir -p -- "$(dirname -- "$disk")"
        # Exclusive creation prevents replacing a preexisting disk. Sparse file;
        # only this explicitly named VM disk is ever attached to the installer.
        python3 - "$disk" <<'PY'
import os, sys
fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
try: os.ftruncate(fd,1024*1024*1024)
finally: os.close(fd)
PY
    else
        echo "Reusing the selected VM disk without replacing it: $disk"
        echo 'An installed disk boots before the ISO and keeps its installed release; this launcher does not upgrade its slots.'
    fi
    [ -f "$disk" ] && [ ! -L "$disk" ] || { echo 'The VM disk must be a regular non-symlink file.' >&2; exit 1; }
    drives=(-drive "file=$disk,format=raw,if=virtio")
    echo "Unattended installation uses the attached VM disk: $disk"
else
    echo 'AEGIS_LIVE=1: no disk is attached; configuration is lost on cold reboot.'
fi
echo 'The VGA display boots to a login prompt. Fresh console and web credentials: admin / aegis.'
echo 'NIC0 is WAN; NIC1 is LAN. LAN negotiates DHCP, or uses 192.168.0.1 when no lease is offered.'
echo 'Management forward: https://127.0.0.1:18443 (LAN DHCP address 192.168.0.100).'
echo 'Run aegis-console-info after login to inspect addressing and the bootstrap certificate fingerprint.'
echo "Software-emulation profile: $vcpus virtual CPU(s), 768 MiB RAM."
exec "$qemu" -machine pc -accel "$acceleration" -cpu max -m 768 -smp "$vcpus" -vga std -serial none -monitor none \
  -boot "order=$boot_order" -cdrom "$iso" "${drives[@]}" \
  -netdev user,id=wan,restrict=on \
  -device virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01 \
  -netdev user,id=lan,restrict=on,net=192.168.0.0/24,host=192.168.0.254,dhcpstart=192.168.0.100,hostfwd=tcp:127.0.0.1:18443-192.168.0.100:8443 \
  -device virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02
