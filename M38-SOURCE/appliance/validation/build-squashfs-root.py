#!/usr/bin/env python3
"""Convert a hash-bound full AEGIS initramfs into a real immutable root image.

No root, mount, loop device or host network change is needed. Newc records become
a tar stream consumed by mksquashfs, preserving target owners, links and devices
without materializing privileged filesystem objects on the host. The small
bootstrap archive contains only boot helpers, libraries and storage modules.
Runtime/firmware qualification is explicitly a separate operation.
"""
import argparse
import contextlib
import sys
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
MAX_ARCHIVE = 768 * 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_records(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Input initramfs must be a regular non-symlink file')
    raw = path.read_bytes()
    if sha(raw) != expected:
        raise ValueError('Input initramfs differs from its explicit digest')
    spec = importlib.util.spec_from_file_location('aegis_squashfs_newc', HERE / 'repack-profile.py')
    parser = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parser)
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        expanded = stream.read(MAX_ARCHIVE + 1)
    if len(expanded) > MAX_ARCHIVE:
        raise ValueError('Input archive exceeds the decompression bound')
    rows = {}
    for entry in parser.records(expanded):
        name = entry['name'].removeprefix('./')
        if name in ('.', 'TRAILER!!!'):
            continue
        if (name.startswith('/') or any(p in ('', '.', '..') for p in name.split('/'))
                or any(ord(c) < 32 for c in name) or name in rows):
            raise ValueError('Unsafe or duplicate archive path')
        entry = {'name': name, 'fields': list(entry['fields']), 'data': entry['data']}
        rows[name] = entry
    if not rows or len(rows) > 30000:
        raise ValueError('Unexpected archive entry count')
    return rows


def new_record(name, mode, data=b'', uid=0, gid=0):
    fields = [0, mode, uid, gid, 1, 0, len(data), 0, 0, 0, 0, len(name.encode()) + 1, 0]
    return {'name': name, 'fields': fields, 'data': data}


def resolve(rows, name):
    """Resolve only archive-internal symlinks, including merged-/usr parents."""
    followed = []
    for _ in range(40):
        parts = name.split('/')
        for index in range(1, len(parts) + 1):
            prefix = '/'.join(parts[:index])
            entry = rows.get(prefix)
            if entry and stat.S_ISLNK(entry['fields'][1]):
                followed.append(prefix)
                link = entry['data'].decode('utf-8')
                target = (link.lstrip('/') if link.startswith('/')
                          else posixpath.join(posixpath.dirname(prefix), link))
                name = posixpath.normpath(posixpath.join(target, *parts[index:]))
                if name == '..' or name.startswith('../') or name.startswith('/'):
                    raise ValueError('Archive symlink escapes the target root')
                break
        else:
            if name not in rows:
                raise ValueError('Missing required boot helper: ' + name)
            return name, followed
    raise ValueError('Archive symlink cycle or excessive link depth')


def ensure_directory(rows, name, mode=0o755):
    if name in rows:
        if not stat.S_ISDIR(rows[name]['fields'][1]):
            raise ValueError('Expected a real mount-point directory: ' + name)
        return
    parent = posixpath.dirname(name)
    if parent:
        ensure_directory(rows, parent)
    rows[name] = new_record(name, stat.S_IFDIR | mode)


def put(rows, name, data, mode=0o644):
    if name in rows and not stat.S_ISREG(rows[name]['fields'][1]):
        raise ValueError('Refusing to replace a non-regular target: ' + name)
    parent = posixpath.dirname(name)
    if parent:
        ensure_directory(rows, parent)
    rows[name] = new_record(name, stat.S_IFREG | mode, data)


def group_contents(rows):
    groups = {}
    for name, entry in rows.items():
        fields = entry['fields']
        if stat.S_ISREG(fields[1]) and fields[4] > 1:
            key = (fields[7], fields[8], fields[0])
            groups.setdefault(key, []).append(entry)
    result = {}
    for key, group in groups.items():
        contents = {entry['data'] for entry in group if entry['data']}
        if len(contents) > 1:
            raise ValueError('Conflicting hard-link contents')
        result[key] = next(iter(contents), b'')
    return result


def tar_stream(rows, destination):
    contents = group_contents(rows)
    links = {}
    with tarfile.open(fileobj=destination, mode='w|', format=tarfile.PAX_FORMAT) as archive:
        for name, entry in sorted(rows.items()):
            fields, data = entry['fields'], entry['data']
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid, info.mtime = stat.S_IMODE(fields[1]), fields[2], fields[3], 0
            if stat.S_ISREG(fields[1]):
                key = (fields[7], fields[8], fields[0])
                if fields[4] > 1 and key in links:
                    info.type, info.linkname = tarfile.LNKTYPE, links[key]
                    archive.addfile(info)
                    continue
                if fields[4] > 1:
                    links[key] = name
                    data = contents[key]
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            elif stat.S_ISDIR(fields[1]):
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif stat.S_ISLNK(fields[1]):
                info.type, info.linkname = tarfile.SYMTYPE, data.decode('utf-8')
                archive.addfile(info)
            elif stat.S_ISCHR(fields[1]) or stat.S_ISBLK(fields[1]):
                info.type = tarfile.CHRTYPE if stat.S_ISCHR(fields[1]) else tarfile.BLKTYPE
                info.devmajor, info.devminor = fields[9:11]
                archive.addfile(info)
            elif stat.S_ISFIFO(fields[1]):
                info.type = tarfile.FIFOTYPE
                archive.addfile(info)
            else:
                raise ValueError('Unsupported target filesystem object: ' + name)


def bootstrap_rows(rows, root_digest):
    chosen = {}
    contents = group_contents(rows)

    def include(name):
        if name in chosen:
            return
        entry = rows[name]
        chosen[name] = {'name': name, 'fields': list(entry['fields']), 'data': entry['data']}
        if stat.S_ISREG(entry['fields'][1]) and entry['fields'][4] > 1:
            key = (entry['fields'][7], entry['fields'][8], entry['fields'][0])
            chosen[name]['data'] = contents[key]
            chosen[name]['fields'][4] = 1
        parent = posixpath.dirname(name)
        if parent:
            include(parent)

    pending = ['bin/busybox', 'bin/sh', 'usr/sbin/blkid']
    examined = set()
    # Inspect target ELF metadata without ever executing the target binaries.
    # Pull only the early-boot helper closure: scanner/proxy libraries belong
    # exclusively in SquashFS, not in the RAM-resident bootstrap archive.
    while pending:
        path = pending.pop()
        resolved, followed = resolve(rows, path)
        for link in followed:
            include(link)
        include(resolved)
        if resolved in examined:
            continue
        examined.add(resolved)
        data = chosen[resolved]['data']
        if not data.startswith(b'\x7fELF'):
            raise ValueError('Required bootstrap helper is not ELF: ' + resolved)
        with tempfile.TemporaryDirectory(prefix='aegis-bootstrap-elf-') as directory:
            target = Path(directory) / 'helper'
            target.write_bytes(data)
            result = subprocess.run(['readelf', '--wide', '--program-headers', '--dynamic', str(target)],
                                    text=True, capture_output=True, timeout=15, check=True)
        for interpreter in re.findall(r'\[Requesting program interpreter: (/[^\]]+)\]', result.stdout):
            pending.append(interpreter.lstrip('/'))
        for name in re.findall(r'\(NEEDED\).*Shared library: \[([^\]]+)\]', result.stdout):
            if '/' in name or name in ('', '.', '..'):
                raise ValueError('Unsafe bootstrap ELF dependency')
            locations = ['lib/x86_64-linux-gnu', 'usr/lib/x86_64-linux-gnu',
                         'lib64', 'lib', 'usr/lib64', 'usr/lib']
            candidates = []
            for location in locations:
                candidate = location + '/' + name
                try:
                    resolve(rows, candidate)
                except ValueError:
                    continue
                candidates.append(candidate)
            if not candidates:
                raise ValueError('Missing bootstrap ELF dependency: ' + name)
            pending.append(candidates[0])
    for name, entry in rows.items():
        module = '/modules/' in name and name.startswith(('lib/', 'usr/lib/'))
        if module:
            include(name)
    for name in ['lib', 'lib64', 'usr/lib', 'usr/lib64']:
        if name in rows:
            include(name)
    for name in ['dev', 'proc', 'sys', 'run', 'newroot', 'etc', 'etc/aegis']:
        ensure_directory(chosen, name)
    chosen['dev/console'] = new_record('dev/console', stat.S_IFCHR | 0o600)
    chosen['dev/console']['fields'][9:11] = [5, 1]
    chosen['dev/null'] = new_record('dev/null', stat.S_IFCHR | 0o666)
    chosen['dev/null']['fields'][9:11] = [1, 3]
    put(chosen, 'init', (HERE / 'init-squashfs').read_bytes(), 0o755)
    put(chosen, 'etc/aegis/rootfs.sha256', (root_digest + '\n').encode())
    return chosen


def write_newc(rows, destination):
    with destination.open('xb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0, compresslevel=9) as stream:
        for inode, entry in enumerate([*map(rows.get, sorted(rows)), new_record('TRAILER!!!', 0)], 1):
            name, data, fields = entry['name'], entry['data'], list(entry['fields'])
            encoded = name.encode() + b'\0'
            fields[0], fields[5], fields[6], fields[11] = inode, 0, len(data), len(encoded)
            header = b'070701' + b''.join(f'{v:08x}'.encode() for v in fields)
            stream.write(header + encoded + b'\0' * (-(len(header) + len(encoded)) % 4))
            stream.write(data + b'\0' * (-len(data) % 4))


def normalize_authority_path(rows):
    """Give privileged callbacks a root-owned, non-writable ancestry."""
    for name in ['usr', 'usr/bin', 'usr/bin/aegis']:
        entry = rows.get(name)
        if entry is None or not (stat.S_ISREG(entry['fields'][1]) if name.endswith('/aegis')
                                 else stat.S_ISDIR(entry['fields'][1])):
            raise ValueError('Missing ordinary controller authority path: ' + name)
        entry['fields'][1] = stat.S_IFMT(entry['fields'][1]) | 0o755
        entry['fields'][2:4] = [0, 0]


# Only codecs built into the M37 kernel are selectable. XZ with x86 BCJ
# examines filtered and unfiltered blocks, keeping whichever is smaller.
COMPRESSION_PROFILES = {
    'smallest': {'codec': 'xz', 'block_bytes': 1048576, 'options': ['-Xbcj', 'x86']},
    'balanced': {'codec': 'xz', 'block_bytes': 262144, 'options': ['-Xbcj', 'x86']},
    'legacy': {'codec': 'gzip', 'block_bytes': 131072, 'options': ['-Xcompression-level', '9']},
}


def root_image_command(mksquashfs, root_image, profile='smallest'):
    if profile not in COMPRESSION_PROFILES:
        raise ValueError('Unknown, unqualified root compression profile')
    spec = COMPRESSION_PROFILES[profile]
    return [str(mksquashfs), '-', str(root_image), '-tar', '-noappend',
            '-comp', spec['codec'], '-b', str(spec['block_bytes']),
            *spec['options'], '-processors', '1', '-mem', '128M',
            '-mkfs-time', '0', '-all-time', '0',
            '-root-mode', '755', '-root-uid', '0', '-root-gid', '0',
            '-no-xattrs', '-no-progress']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-initramfs', type=Path, required=True)
    parser.add_argument('--expected-input-sha256', required=True)
    parser.add_argument('--mksquashfs', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--compression-profile', choices=tuple(COMPRESSION_PROFILES), default='smallest')
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{64}', args.expected_input_sha256):
        parser.error('An explicit SHA-256 input identity is required')
    if args.output_dir.exists() or args.output_dir.is_symlink():
        parser.error('Output directory must be new; preserve existing artifacts')
    if args.mksquashfs.is_symlink() or not args.mksquashfs.is_file():
        parser.error('mksquashfs must be an explicit regular executable')
    rows = load_records(args.input_initramfs, args.expected_input_sha256)
    for name in ['dev', 'proc', 'sys', 'run', 'tmp', 'var', 'root', 'etc/netns']:
        ensure_directory(rows, name, 0o700 if name == 'root' else 0o755)
    put(rows, 'init', (HERE / 'init').read_bytes(), 0o755)
    put(rows, 'usr/sbin/aegis-auto-install', (HERE / 'install.sh').read_bytes(), 0o755)
    put(rows, 'usr/share/aegis-installer/iso-storage.py', (HERE / 'iso-storage.py').read_bytes(), 0o644)
    put(rows, 'etc/aegis/root-layout', b'squashfs-v1\n')
    # Notification helpers deliberately require every ancestor and executable
    # to be root-owned and not writable by another identity. Do not inherit
    # compiler umask or staging-host owners for this authority-bearing path.
    normalize_authority_path(rows)
    args.output_dir.mkdir(parents=True, mode=0o700)
    root_image = args.output_dir / 'rootfs.squashfs'
    # tar_stream already uses tarfile's sequential pipe format. Feed it
    # directly so a full uncompressed root does not consume output-volume
    # space during compression. Bound native caches independently of host RAM.
    command = root_image_command(args.mksquashfs, root_image, args.compression_profile)
    environment = os.environ.copy()
    environment.pop('SOURCE_DATE_EPOCH', None)  # explicit timestamps are already in the command
    with (args.output_dir / 'mksquashfs.log').open('w+b') as log:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, env=environment)
        try:
            tar_stream(rows, process.stdin)
            process.stdin.close()
            code = process.wait(timeout=300)
            if code:
                raise subprocess.CalledProcessError(code, command)
        except BaseException:
            if process.poll() is None:
                process.kill()
            with contextlib.suppress(BrokenPipeError):
                process.stdin.close()
            process.wait()
            log.seek(max(0, log.seek(0, os.SEEK_END) - 4096))
            print(log.read().decode(errors='replace'), file=sys.stderr)
            raise
    root_digest = sha(root_image.read_bytes())
    bootstrap = bootstrap_rows(rows, root_digest)
    initramfs = args.output_dir / 'initramfs.gz'
    write_newc(bootstrap, initramfs)
    if sha(args.input_initramfs.read_bytes()) != args.expected_input_sha256:
        raise ValueError('Input initramfs changed during image construction')
    report = {'schema_version': 1, 'kind': 'aegis-squashfs-root', 'layout': 'squashfs-v1',
              'input_initramfs_sha256': args.expected_input_sha256,
              'builder_sha256': sha(Path(__file__).read_bytes()),
              'mksquashfs_sha256': sha(args.mksquashfs.read_bytes()),
              'root_records': len(rows), 'bootstrap_records': len(bootstrap),
              'compression': {'profile': args.compression_profile,
                              'codec': COMPRESSION_PROFILES[args.compression_profile]['codec'],
                              'block_bytes': COMPRESSION_PROFILES[args.compression_profile]['block_bytes'],
                              'options': COMPRESSION_PROFILES[args.compression_profile]['options'],
                              'bootstrap_codec': 'gzip', 'bootstrap_level': 9},
              'files': {p.name: {'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())}
                        for p in [root_image, initramfs]},
              'root_read_only_by_format': True, 'persistent_os_overlay': False,
              'root_directory': {'uid': 0, 'gid': 0, 'mode': '0755'},
              'controller_authority_path': {'paths': ['/', '/usr', '/usr/bin', '/usr/bin/aegis'],
                                            'uid': 0, 'gid': 0, 'mode': '0755'},
              'runtime_qualified': False, 'secure_boot_verified': False}
    (args.output_dir / 'BUILD-MANIFEST.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
