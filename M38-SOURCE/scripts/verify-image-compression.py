#!/usr/bin/env python3
"""Fail closed if the built immutable root uses an unsupported compression.

Reads the real SquashFS v4 superblock (not tool logs) and completely inflates
and CRC-checks the early-boot gzip cpio within a bounded byte budget. The
resolved *built kernel* must support every selected decompression algorithm.
No host mounts, root privileges or network access are required.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import stat
import runpy

MAX_BOOT_BYTES = 512 * 1024 * 1024
PROFILE = {
    'smallest': ('xz', 4, 1048576),
    'balanced': ('xz', 4, 262144),
    'legacy': ('gzip', 1, 131072),
}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def resolved_kernel(path):
    options = {}
    for line in path.read_text().splitlines():
        if re.fullmatch(r'CONFIG_[A-Z0-9_]+=[ymn]', line):
            k, v = line.split('=')
            options[k] = v
        elif match := re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set', line):
            options[match[1]] = 'n'
    return options


def inspect(root, bootstrap, kernel_config, profile):
    if profile not in PROFILE:
        raise ValueError('Unsupported compression profile')
    for path in (root, bootstrap, kernel_config):
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError('An exact, nonempty regular image input is required: ' + str(path))
    codec, expected_id, block = PROFILE[profile]
    if root.stat().st_size < 96:
        raise ValueError('Truncated SquashFS superblock')
    with root.open('rb') as stream:
        data = stream.read(96)
    if data[:4] != b'hsqs':
        raise ValueError('Incorrect SquashFS magic')
    block_size = struct.unpack_from('<I', data, 12)[0]
    compression = struct.unpack_from('<H', data, 20)[0]
    block_log = struct.unpack_from('<H', data, 22)[0]
    major, minor = struct.unpack_from('<HH', data, 28)
    used = struct.unpack_from('<Q', data, 40)[0]
    if (major, minor) != (4, 0) or compression != expected_id or block_size != block:
        raise ValueError(f'SquashFS format mismatch: v{major}.{minor}, codec {compression}, block {block_size}')
    if block_log != block_size.bit_length() - 1:
        raise ValueError('SquashFS block log inconsistent with block bytes')
    if used < 96 or used > root.stat().st_size or root.stat().st_size - used >= 4096:
        raise ValueError('SquashFS size/used-bytes disagreement')
    length = root.stat().st_size
    if length != (used + 4095) // 4096 * 4096:
        raise ValueError('SquashFS must be padded to a 4 KiB boundary for loop mounting')
    with root.open('rb') as stream:
        stream.seek(used)
        if any(stream.read(length - used)):
            raise ValueError('Invalid SquashFS trailing padding')
    kernel = resolved_kernel(kernel_config)
    needs = ['CONFIG_SQUASHFS', 'CONFIG_BLK_DEV_LOOP', 'CONFIG_BLK_DEV_INITRD', 'CONFIG_RD_GZIP']
    if codec == 'xz':
        needs += ['CONFIG_SQUASHFS_XZ', 'CONFIG_XZ_DEC', 'CONFIG_XZ_DEC_X86']
    else:
        needs += ['CONFIG_SQUASHFS_ZLIB']
    missing = [n for n in needs if kernel.get(n) != 'y']
    if missing:
        raise ValueError('Compiled kernel lacks boot decompressor(s): ' + ','.join(missing))
    root_hash = digest(root)
    with gzip.open(bootstrap, 'rb') as stream:
        archive = stream.read(MAX_BOOT_BYTES + 1)
    if len(archive) > MAX_BOOT_BYTES:
        raise ValueError('Bootstrap decompression exceeds bounded maximum')
    records = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                 'appliance/validation/repack-profile.py'))['records']
    required = {'init', 'etc/aegis/rootfs.sha256'}
    seen = set()
    for entry in records(archive):
        name = entry['name']
        if name in seen or name != Path(name).as_posix() or Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('Duplicate or invalid bootstrap path')
        seen.add(name)
        if name in required:
            mode = entry['fields'][1]
            if not stat.S_ISREG(mode) or not entry['data']:
                raise ValueError('Invalid bootstrap member: ' + name)
            if name == 'init' and not mode & 0o111:
                raise ValueError('Bootstrap init is not executable')
            if name.endswith('rootfs.sha256') and entry['data'] != (root_hash + '\n').encode():
                raise ValueError('Bootstrap root hash does not match SquashFS')
    if not required <= seen:
        raise ValueError('Missing required bootstrap member')
    total = len(archive)
    return {
        'schema_version': 1, 'result': 'PASS', 'scope': 'Source-built compression, root superblock and bootstrap CRC; not firmware boot qualification',
        'compression': {'profile': profile, 'codec': codec, 'squashfs_compression_id': expected_id,
                        'block_bytes': block, 'kernel_decoder_built_in': True,
                        'compatible_legacy_gzip': kernel.get('CONFIG_SQUASHFS_ZLIB') == 'y'},
        'rootfs': {'bytes': root.stat().st_size, 'bytes_used': used, 'sha256': root_hash},
        'bootstrap': {'bytes': bootstrap.stat().st_size, 'expanded_bytes': total, 'sha256': digest(bootstrap)},
        'kernel_config_sha256': digest(kernel_config), 'kernel_required_symbols': needs,
        'booted_under_bios': False, 'booted_under_uefi': False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--bootstrap', type=Path, required=True)
    parser.add_argument('--kernel-config', type=Path, required=True)
    parser.add_argument('--profile', choices=tuple(PROFILE), required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error('Refusing to overwrite existing compression evidence')
    evidence = inspect(args.root, args.bootstrap, args.kernel_config, args.profile)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, sort_keys=True, indent=2) + '\n')
    print('PASS: real SquashFS compression matches kernel decoder and bootstrap CRC')


if __name__ == '__main__':
    main()
