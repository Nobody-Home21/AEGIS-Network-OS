#!/usr/bin/env python3
"""Reject a source image whose resolved kernel cannot run this appliance.

Keep the required set independent from linux.fragment: deleting or renaming a
requested symbol must not silently remove a packet, boot, or security control.
This checks compiled configuration, not runtime or hardware qualification.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re


REQUIRED_GROUPS = {
    'early_boot_and_console': '''
        DEVTMPFS DEVTMPFS_MOUNT PROC_FS SYSFS TMPFS TMPFS_XATTR OVERLAY_FS FILE_LOCKING BINFMT_ELF
        BINFMT_SCRIPT VT VT_CONSOLE VGA_CONSOLE INPUT_KEYBOARD
        KEYBOARD_ATKBD SERIO_I8042 BLK_DEV_INITRD RD_GZIP
        SQUASHFS SQUASHFS_ZLIB SQUASHFS_XZ XZ_DEC XZ_DEC_X86
        EXT4_FS VFAT_FS ISO9660_FS EFI_PARTITION EFI EFI_STUB
        DRM DRM_SIMPLEDRM DRM_FBDEV_EMULATION SYSFB_SIMPLEFB FB
        FRAMEBUFFER_CONSOLE FB_EFI NLS_CODEPAGE_437 NLS_ASCII NLS_ISO8859_1
    ''',
    'packet_rules_and_inspection': '''
        UNIX INET PACKET IPV6 IP_ADVANCED_ROUTER IP_MULTIPLE_TABLES IPV6_MULTIPLE_TABLES
        NETFILTER NETFILTER_ADVANCED NF_CONNTRACK NF_CONNTRACK_MARK
        NF_CONNTRACK_PROCFS NF_CONNTRACK_FTP NF_CONNTRACK_TFTP NF_CONNTRACK_SIP
        NF_NAT NF_NAT_FTP NF_NAT_TFTP NF_NAT_SIP
        NF_TABLES NF_TABLES_INET NF_TABLES_NETDEV NFT_CT NFT_LOG NF_LOG_SYSLOG
        NFT_LIMIT NFT_REJECT NFT_REJECT_INET NFT_NAT NFT_MASQ NFT_REDIR
        NETFILTER_NETLINK_QUEUE NETFILTER_NETLINK_LOG NFT_QUEUE
        NFT_FIB NFT_FIB_IPV4 NFT_FIB_IPV6 NFT_FIB_INET
        BRIDGE BRIDGE_VLAN_FILTERING VLAN_8021Q NF_TABLES_BRIDGE NFT_BRIDGE_META
    ''',
    'namespace_and_resource_controls': '''
        NAMESPACES NET_NS VETH CGROUPS CGROUP_PIDS UNIX98_PTYS MEMCG SECCOMP SECCOMP_FILTER
        EPOLL EVENTFD TIMERFD FUTEX
    ''',
    'selected_kernel_hardening': '''
        SECURITY SECURITY_YAMA STACKPROTECTOR_STRONG STRICT_KERNEL_RWX
        STRICT_MODULE_RWX RANDOMIZE_BASE FORTIFY_SOURCE HARDENED_USERCOPY
        INIT_ON_ALLOC_DEFAULT_ON BPF_SYSCALL
    ''',
    'selected_network_and_storage_drivers': '''
        ATA ATA_PIIX SATA_AHCI SCSI BLK_DEV_SD BLK_DEV_SR
        VIRTIO VIRTIO_PCI VIRTIO_NET VIRTIO_BLK SCSI_VIRTIO VMWARE_PVSCSI
        FUSION FUSION_SPI FUSION_SAS SCSI_MPT3SAS BLK_DEV_NVME
        VMXNET3 E1000 E1000E IGB IGC
    ''',
}
REQUIRED_VALUES = {'CONFIG_BPF_SYSCALL': 'n'}


def configuration(path):
    values = {}
    for line in path.read_text().splitlines():
        if re.fullmatch(r'CONFIG_[A-Z0-9_]+=.*', line):
            key, value = line.split('=', 1)
            values[key] = value
        elif match := re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set', line):
            values[match[1]] = 'n'
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', required=True, type=Path)
    parser.add_argument('--fragment', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    candidates = list(args.build_dir.glob('linux-*/.config'))
    if len(candidates) != 1:
        parser.error('exactly one resolved Linux .config is required')
    path = candidates[0]
    actual = configuration(path)
    groups = {}
    failures = []
    for group, names in REQUIRED_GROUPS.items():
        groups[group] = {}
        for name in names.split():
            symbol = 'CONFIG_' + name
            expected = REQUIRED_VALUES.get(symbol, 'y')
            value = actual.get(symbol, 'absent')
            groups[group][symbol] = value
            if value != expected:
                failures.append({'symbol': symbol, 'required': expected, 'actual': value,
                                 'group': group})
    requested = configuration(args.fragment)
    differences = [{'symbol': symbol, 'requested': expected,
                    'actual': actual.get(symbol, 'absent')}
                   for symbol, expected in requested.items()
                   if actual.get(symbol, 'absent') != expected]
    report = {'schema_version': 1, 'kernel_build_directory': path.parent.name,
              'configuration_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
              'required_symbols': groups, 'required_symbol_count': sum(map(len, groups.values())),
              'failures': failures, 'requested_fragment_differences': differences,
              'result': 'FAIL' if failures else 'PASS',
              'scope': 'Resolved built-in kernel configuration; runtime, firmware and hardware tests remain separate'}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    if failures:
        for failure in failures:
            print(f"Missing required kernel control: {failure['symbol']}={failure['required']} "
                  f"(resolved {failure['actual']})")
        raise SystemExit(1)
    print(f"Required kernel configuration: {report['required_symbol_count']} controls PASS")


if __name__ == '__main__':
    main()
