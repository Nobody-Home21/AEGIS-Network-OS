#!/usr/bin/env python3
"""Choose the smallest tested power-of-two FAT container for the GRUB EFI image.

A fixed 16 MiB FAT image adds zeros to every ISO even if GRUB occupies little
space. This script selects an 8..64 MiB power-of-two candidate; build-iso.sh
then actually formats and copies the EFI loader, growing on any failure.
UEFI runtime/firmware compatibility still requires a real firmware boot test.
"""
import argparse
from pathlib import Path

MIB = 1024 * 1024
ALLOWED = (8, 16, 32, 64)


def choose(efi_bytes, floor_mib=8):
    if not isinstance(efi_bytes, int) or efi_bytes <= 0:
        raise ValueError('EFI loader must be nonempty')
    if floor_mib not in ALLOWED:
        raise ValueError('EFI minimum must be one of 8,16,32,64 MiB')
    # Reserve at least 2 MiB for FAT, clusters, directory entries and growth.
    required = max(efi_bytes + 2 * MIB, (efi_bytes * 5 + 3) // 4 + MIB)
    for count in ALLOWED:
        if count >= floor_mib and count * MIB >= required:
            return count * MIB
    raise ValueError('EFI loader exceeds the bounded 64 MiB boot-image limit')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--efi', required=True, type=Path)
    parser.add_argument('--min-mib', type=int, choices=ALLOWED, default=8)
    args = parser.parse_args()
    if args.efi.is_symlink() or not args.efi.is_file():
        parser.error('EFI loader must be a regular file')
    print(choose(args.efi.stat().st_size, args.min_mib))


if __name__ == '__main__':
    main()
