#!/usr/bin/env python3
"""M36 independent target+Kconfig exclusion gate. Never deletes needed binaries.

Run after Buildroot has resolved all selected dependencies but *before* ISO
assembly. Unexpected autostart services are a build failure, not silently
stopped, and source-level requests cannot override resolved Kconfig evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

DISALLOWED_KERNEL = (
    'SOUND SND MEDIA_SUPPORT USB_PRINTER PRINTER WIRELESS WLAN BT NFC PCMCIA '
    'FIREWIRE ISDN HAMRADIO INPUT_JOYSTICK INPUT_TABLET INPUT_TOUCHSCREEN USB_GADGET '
    'DRM_AMDGPU DRM_NOUVEAU DRM_I915 DRM_XE DRM_RADEON KVM'
).split()
REQUIRED_KERNEL = (
    'USB USB_XHCI_HCD USB_EHCI_HCD USB_HID HID_GENERIC USB_STORAGE USB_UAS '
    'SERIAL_8250 SERIAL_8250_CONSOLE SATA_AHCI BLK_DEV_NVME SCSI BLK_DEV_SD '
    'EXT4_FS VFAT_FS VIRTIO_NET VIRTIO_BLK E1000E IGB IGC IXGBE I40E ICE '
    'TIGON3 BNX2 R8169 MLX5_CORE BONDING VLAN_8021Q NETFILTER NF_TABLES '
    'NF_CONNTRACK NFT_NAT IPV6 WIREGUARD TUN DRM_SIMPLEDRM FRAMEBUFFER_CONSOLE'
).split()
DISALLOWED_PACKAGES = (
    'CUPS SANE_BACKENDS ALSA_UTILS PULSEAUDIO BLUEZ5_UTILS FFMPEG '
    'GSTREAMER1 LIBCAMERA MESA3D'
).split()
REQUIRED_PACKAGES = (
    'AEGIS BUSYBOX NFTABLES DNSMASQ IPROUTE2 WIREGUARD_TOOLS OPENSSL '
    'CA_CERTIFICATES UTIL_LINUX PYTHON3 OPENSSH SQUID CLAMAV'
).split()
# Buildroot base skeleton may ship the protected syslog/entropy/mdev helpers.
# All other startup processes must be exclusively owned by AEGIS. Intentionally
# do not include a generic wildcard such as S*.
ALLOWED_INIT = {
    'S00mount', 'S00urandom', 'S01syslogd', 'S02klogd', 'S10mdev',
    'S20urandom', 'S40aegis', 'S41aegis-console',
    'S42aegis-network-monitor', 'S43aegis-ai-operator',
}
FORBIDDEN_PROGRAMS = (
    'usr/bin/scanimage usr/bin/sane-find-scanner usr/sbin/cupsd usr/bin/lp '
    'usr/bin/lpr usr/bin/arecord usr/bin/aplay usr/bin/ffmpeg '
    'usr/sbin/bluetoothd usr/bin/cheese'
).split()
FORBIDDEN_MODULE_PARTS = (
    '/sound/', '/media/', '/bluetooth/', '/wireless/', '/drivers/usb/class/usblp.'
)


def config(path: Path) -> dict[str, str]:
    data = {}
    for line in path.read_text().splitlines():
        if matched := re.fullmatch(r'(CONFIG_[A-Z0-9_]+|BR2_[A-Z0-9_]+)=(.*)', line):
            data[matched[1]] = matched[2]
        elif matched := re.fullmatch(r'# ((?:CONFIG|BR2)_[A-Z0-9_]+) is not set', line):
            data[matched[1]] = 'n'
    return data


def startup_failures(init_dir):
    failures = []
    if not init_dir.is_dir():
        failures.append('missing init.d directory')
    else:
        for service in init_dir.iterdir():
            if re.fullmatch(r'S[0-9][0-9].+', service.name) and service.name not in ALLOWED_INIT:
                failures.append(f'unreviewed startup service: {service.name}')
        for mandatory in ['S40aegis', 'S41aegis-console', 'S42aegis-network-monitor', 'S43aegis-ai-operator']:
            path = init_dir / mandatory
            if path.is_symlink() or not path.is_file() or not path.stat().st_mode & 0o111:
                failures.append(f'missing or non-executable AEGIS startup service: {mandatory}')
    return failures


def verify(kernel: dict, buildroot: dict, target: Path):
    failures = []
    for symbol in REQUIRED_KERNEL:
        got = kernel.get('CONFIG_' + symbol, 'absent')
        if got != 'y':
            failures.append(f'kernel CONFIG_{symbol} must be built in, got {got}')
    for symbol in DISALLOWED_KERNEL:
        got = kernel.get('CONFIG_' + symbol, 'absent')
        if got not in ('n', 'absent'):
            failures.append(f'forbidden kernel CONFIG_{symbol}={got}')
    for symbol in REQUIRED_PACKAGES:
        got = buildroot.get('BR2_PACKAGE_' + symbol, 'absent')
        if got != 'y':
            failures.append(f'essential Buildroot BR2_PACKAGE_{symbol} is {got}')
    for symbol in DISALLOWED_PACKAGES:
        got = buildroot.get('BR2_PACKAGE_' + symbol, 'absent')
        if got != 'n' and got != 'absent':
            failures.append(f'forbidden Buildroot BR2_PACKAGE_{symbol}={got}')
    failures.extend(startup_failures(target / 'etc/init.d'))
    for path in FORBIDDEN_PROGRAMS:
        if (target / path).exists() or (target / path).is_symlink():
            failures.append('unnecessary application in target: ' + path)
    for path in (target / 'lib/modules', target / 'usr/lib/modules'):
        if not path.is_dir():
            continue
        for module in path.rglob('*.ko*'):
            if any(part in '/' + module.relative_to(path).as_posix().lower() for part in FORBIDDEN_MODULE_PARTS):
                failures.append('forbidden driver module: ' + module.relative_to(target).as_posix())
    return failures


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build-dir', type=Path, required=True)
    p.add_argument('--target', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    candidates = list(args.build_dir.glob('linux-*/.config'))
    if len(candidates) != 1:
        p.error('exactly one resolved kernel .config is required')
    kernel_path = candidates[0]
    buildroot_path = args.build_dir.parent / '.config'
    if not buildroot_path.is_file():
        p.error('resolved Buildroot .config is required')
    if not args.target.is_dir():
        p.error('target rootfs directory is required')
    failures = verify(config(kernel_path), config(buildroot_path), args.target)
    result = {
        'schema_version': 1,
        'profile': 'wired-utm',
        'kernel_config_sha256': hashlib.sha256(kernel_path.read_bytes()).hexdigest(),
        'buildroot_config_sha256': hashlib.sha256(buildroot_path.read_bytes()).hexdigest(),
        'kernel_required_count': len(REQUIRED_KERNEL),
        'kernel_exclusion_count': len(DISALLOWED_KERNEL),
        'package_required_count': len(REQUIRED_PACKAGES),
        'package_exclusion_count': len(DISALLOWED_PACKAGES),
        'allowed_boot_services': sorted(ALLOWED_INIT),
        'failures': failures,
        'result': 'FAIL' if failures else 'PASS',
        'limitations': 'Kconfig and target checks only. Hardware PCI coverage and live services require boot tests.',
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    for reason in failures:
        print('FAIL:', reason)
    if failures:
        raise SystemExit(1)
    print('PASS: minimal wired-UTM kernel, package and startup-service image checks')

if __name__ == '__main__':
    main()
