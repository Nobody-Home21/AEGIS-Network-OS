#!/usr/bin/env python3
"""Repack a reviewed 0.3 ISO with the 0.3.1 controller and release metadata.

No build, signing-key generation, host mounting, or VM launch is performed.
The kernel, userland, public trust, configuration and ISO bootloader payloads
must remain byte-identical. Engineering has no image-kind record, so it keeps
that absence; the source image's existing label is updated. The ISO operation
maps only /boot/initramfs.gz and /boot/SHA256SUMS and replays its boot layout.
This is an incremental engineering artifact, not a fresh Buildroot build.
"""
import argparse
import datetime
import gzip
import hashlib
import importlib.util
import itertools
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import subprocess


BASE_SHA256 = {
    'engineering': 'd3935ac0292613a2ff64b691ef698950af290c3343e46e41a9e3464f55d2229b',
    'source': '8d1830709992f22d2a36cc1ce454034e46ba84a1ccf0d3411fb026b8934b2f4c',
}
SOURCE_CONTROLLER_SHA256 = '35a7dffdd63b57c1d3a199a5ce7a14ef84fe9593b219311ac625389814b39d37'
TARGETS = {'usr/bin/aegis': 0o100755, 'etc/aegis/release.json': 0o100644,
           'etc/aegis/image-kind': 0o100644}
MAX_UNCOMPRESSED = 512 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def ordinary_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected a regular, non-symlink file: ' + str(path))
    return path


def load_parser():
    path = Path(__file__).with_name('repack-profile.py')
    spec = importlib.util.spec_from_file_location('aegis_newc_hotfix', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, path


def canonical(name):
    value = name.removeprefix('./')
    if value == '.':
        return value
    if (value.startswith('/') or any(part in ('', '.', '..') for part in value.split('/'))
            or any(ord(character) < 32 for character in value)):
        raise ValueError('Unsafe or ambiguous newc path')
    return value


def release_transition(before, after):
    old, new = json.loads(before), json.loads(after)
    required = {'schema_version', 'product', 'architecture', 'compatibility',
                'version', 'sequence', 'state_schema'}
    if set(old) != required or set(new) != required:
        raise ValueError('Release identity fields changed')
    if old['version'] != '0.3.0' or old['sequence'] != 300:
        raise ValueError('Expected the reviewed 0.3.0 sequence 300 base')
    if (new['version'] != '0.3.1' or type(new['sequence']) is not int
            or new['sequence'] != 301):
        raise ValueError('Expected the 0.3.1 sequence 301 hotfix identity')
    for key in required - {'version', 'sequence'}:
        if old[key] != new[key] or type(old[key]) is not type(new[key]):
            raise ValueError('Hotfix changes compatibility or state identity: ' + key)
    return old, new


def repack_records(cpio, raw, controller, release, profile):
    targets, seen = {}, set()
    count = 0
    for entry in cpio.records(raw):
        name = canonical(entry['name'])
        if name in seen:
            raise ValueError('Duplicate newc path: ' + name)
        seen.add(name)
        count += 1
        if name in TARGETS:
            if entry['fields'][1:5] != [TARGETS[name], 0, 0, 1]:
                raise ValueError('Hotfix target has unexpected type, mode, owner or links: ' + name)
            targets[name] = entry
    expected = {'usr/bin/aegis', 'etc/aegis/release.json'}
    if profile == 'source':
        expected.add('etc/aegis/image-kind')
    if set(targets) != expected:
        raise ValueError('The selected profile has unexpected hotfix target records')
    if digest(targets['usr/bin/aegis']['data']) != SOURCE_CONTROLLER_SHA256:
        raise ValueError('Base controller differs from the verified 0.3 release')
    old_release, new_release = release_transition(targets['etc/aegis/release.json']['data'], release)
    replacements = {'usr/bin/aegis': controller, 'etc/aegis/release.json': release}
    if profile == 'source':
        replacements['etc/aegis/image-kind'] = (
            b'AEGIS Buildroot-base appliance; controller hotfix 0.3.1; '
            b'verified 0.3 kernel and userland retained.\n')
    if any(targets[name]['data'] == data for name, data in replacements.items()):
        raise ValueError('Every enumerated replacement must change its content')
    rebuilt = bytearray()
    changes = []
    for entry in cpio.records(raw):
        name = canonical(entry['name'])
        if name not in replacements:
            rebuilt.extend(entry['raw'])
            continue
        data = replacements[name]
        fields = list(entry['fields'])
        fields[6] = len(data)
        rebuilt.extend(b'070701' + b''.join(f'{value:08x}'.encode() for value in fields))
        rebuilt.extend(entry['prefix'])
        rebuilt.extend(data)
        rebuilt.extend(b'\0' * (-len(data) % 4))
        changes.append({'path': '/' + name, 'before_sha256': digest(entry['data']),
                        'after_sha256': digest(data), 'before_bytes': len(entry['data']),
                        'after_bytes': len(data), 'metadata_unchanged_except_size': True})
    rebuilt.extend(b'\0' * (-len(rebuilt) % 512))
    actual_changes = 0
    for old, new in itertools.zip_longest(cpio.records(raw), cpio.records(rebuilt)):
        if old is None or new is None or old['name'] != new['name']:
            raise ValueError('Newc record count or ordering changed')
        if old['raw'] == new['raw']:
            continue
        name = canonical(old['name'])
        a, b = list(old['fields']), list(new['fields'])
        a[6] = b[6] = 0
        if name not in replacements or a != b or new['data'] != replacements[name]:
            raise ValueError('Unexpected newc data or metadata change')
        actual_changes += 1
    if actual_changes != len(replacements):
        raise ValueError('Unexpected replacement count')
    return rebuilt, {'base_release': old_release, 'release': new_release,
                     'archive_entries_including_trailer': count,
                     'changed_entries': actual_changes, 'replaced_entries': changes,
                     'image_kind_absence_preserved': profile == 'engineering',
                     'all_other_records_byte_identical': True}


def xorriso(tool, env, arguments):
    command = [str(tool), '-no_rc', '-abort_on', 'FAILURE', '-return_with', 'FAILURE', '32'] + arguments
    return subprocess.run(command, env=env, check=True, text=True, capture_output=True)


def iso_inventory(tool, env, image):
    result = xorriso(tool, env, ['-indev', str(image), '-find', '/', '-type', 'f',
                                '-exec', 'report_lba', '--', '-end'])
    entries = {}
    size = image.stat().st_size
    with image.open('rb') as stream:
        for line in result.stdout.splitlines():
            if line.startswith('Report layout:'):
                continue
            match = re.fullmatch(r'File data lba:\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(.+)', line)
            if not match:
                raise ValueError('Unexpected ISO extent report')
            extent, lba, blocks, length = map(int, match.groups()[:4])
            names = shlex.split(match[5])
            if len(names) != 1:
                raise ValueError('Ambiguous ISO filename')
            name = names[0]
            if (extent != 0 or not name.startswith('/') or '..' in PurePosixPath(name).parts
                    or name in entries or length > blocks * 2048 or lba * 2048 + length > size
                    or len(entries) >= 256):
                raise ValueError('Unsupported or invalid ISO extent')
            stream.seek(lba * 2048)
            remaining = length
            sha = hashlib.sha256()
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError('Truncated ISO file data')
                sha.update(chunk)
                remaining -= len(chunk)
            entries[name] = {'lba': lba, 'bytes': length, 'sha256': sha.hexdigest()}
    return entries


def prepare_base(image, directory, inventory):
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        raise ValueError('Unsafe base directory')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    allowed = {'vmlinuz', 'initramfs.gz', 'SHA256SUMS'}
    if any(path.name not in allowed for path in directory.iterdir()):
        raise ValueError('Base directory contains unrelated files')
    with image.open('rb') as source:
        for name in sorted(allowed):
            row = inventory['/boot/' + name]
            target = directory / name
            if not target.exists():
                source.seek(row['lba'] * 2048)
                with target.open('xb') as output:
                    remaining = row['bytes']
                    while remaining:
                        chunk = source.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise ValueError('Truncated boot payload')
                        output.write(chunk)
                        remaining -= len(chunk)
                target.chmod(0o644)
            ordinary_file(target)
            if target.stat().st_size != row['bytes'] or file_digest(target) != row['sha256']:
                raise ValueError('Existing base payload differs from its verified ISO: ' + name)
    recorded = {}
    for line in (directory / 'SHA256SUMS').read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (vmlinuz|initramfs\.gz)', line)
        if not match or match[2] in recorded:
            raise ValueError('Unexpected or duplicate boot checksum entry')
        recorded[match[2]] = match[1]
    if set(recorded) != {'vmlinuz', 'initramfs.gz'}:
        raise ValueError('Boot checksum manifest is incomplete')
    for name, sha in recorded.items():
        if file_digest(directory / name) != sha:
            raise ValueError('Boot manifest does not match payload')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=sorted(BASE_SHA256), required=True)
    parser.add_argument('--input-iso', type=Path, required=True)
    parser.add_argument('--expected-input-sha256', required=True)
    parser.add_argument('--controller', type=Path, required=True)
    parser.add_argument('--expected-controller-sha256', required=True)
    parser.add_argument('--release-identity', type=Path, required=True)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--base-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--source-date-epoch', type=int, default=1795478400,
                        help='Reproducible ISO metadata epoch; default 2026-11-24 00:00:00 UTC')
    args = parser.parse_args()
    image, controller_path, release_path = map(ordinary_file, (args.input_iso, args.controller, args.release_identity))
    if (args.expected_input_sha256 != BASE_SHA256[args.profile]
            or file_digest(image) != args.expected_input_sha256):
        parser.error('Input ISO is not the reviewed 0.3 artifact for this profile')
    controller = controller_path.read_bytes()
    if (digest(controller) != args.expected_controller_sha256 or not 64 <= len(controller) <= 16 * 1024 * 1024
            or controller[:6] != b'\x7fELF\x02\x01' or controller[18:20] != b'\x3e\x00'):
        parser.error('Controller digest or x86-64 ELF identity differs')
    release = release_path.read_bytes()
    if args.output_dir.exists() or args.report.exists():
        parser.error('Output directory and report must be new; preserve earlier evidence')
    if not 0 <= args.source_date_epoch <= 4102444800:
        parser.error('ISO metadata epoch is out of range')
    timestamp = datetime.datetime.fromtimestamp(args.source_date_epoch, datetime.timezone.utc).strftime('%Y%m%d%H%M%S00')
    cpio, parser_path = load_parser()
    tool = ordinary_file(args.tool_root / 'usr/bin/xorriso')
    env = dict(os.environ, LD_LIBRARY_PATH=str(args.tool_root / 'usr/lib/x86_64-linux-gnu'))
    harness_sha256 = file_digest(Path(__file__))
    before = iso_inventory(tool, env, image)
    prepare_base(image, args.base_dir, before)
    with gzip.open(args.base_dir / 'initramfs.gz', 'rb') as source:
        raw = source.read(MAX_UNCOMPRESSED + 1)
    if len(raw) > MAX_UNCOMPRESSED:
        parser.error('Base initramfs exceeds its uncompressed bound')
    rebuilt, audit = repack_records(cpio, raw, controller, release, args.profile)
    args.output_dir.mkdir(parents=True, mode=0o700)
    initramfs = args.output_dir / ('aegis-validation-initramfs.cpio.gz' if args.profile == 'engineering' else 'initramfs.gz')
    with initramfs.open('xb') as output:
        with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0, compresslevel=6) as zipped:
            zipped.write(rebuilt)
    with gzip.open(initramfs, 'rb') as emitted:
        for offset in range(0, len(rebuilt), 1024 * 1024):
            if emitted.read(min(1024 * 1024, len(rebuilt) - offset)) != rebuilt[offset:offset + 1024 * 1024]:
                raise ValueError('Serialized initramfs differs from checked newc records')
        if emitted.read(1):
            raise ValueError('Serialized initramfs has unexpected trailing data')
    kernel = args.output_dir / 'vmlinuz'
    kernel.write_bytes((args.base_dir / 'vmlinuz').read_bytes())
    initramfs_sha256 = file_digest(initramfs)
    checksums = args.output_dir / 'SHA256SUMS'
    checksums.write_text(file_digest(kernel) + '  vmlinuz\n' + initramfs_sha256 + '  initramfs.gz\n')
    for path in (initramfs, kernel, checksums):
        path.chmod(0o644)
        os.utime(path, (args.source_date_epoch, args.source_date_epoch))
    output_iso = args.output_dir / ('aegis-validation-x86_64-bios.iso' if args.profile == 'engineering' else 'aegis-source-x86_64.iso')
    # Preserve each reviewed baseline's layout convention. Engineering used
    # mkisofs with no emulated session; source used xorriso replay defaults.
    # Applying either profile's convention to the other moves its boot images
    # and causes valid but out-of-scope boot-info-table rewrites.
    layout_args = (['-assess_indev_features', 'replay', '-compliance', 'no_emul_toc']
                   if args.profile == 'engineering' else ['-compliance', 'no_emul_toc_off'])
    built = xorriso(tool, env, ['-indev', str(image), '-outdev', str(output_iso),
                              *layout_args,
                              '-boot_image', 'any', 'replay', '-iso_nowtime', timestamp,
                              '-volume_date', 'c', timestamp, '-volume_date', 'm', timestamp,
                              '-volume_date', 'uuid', timestamp,
                              '-map', str(initramfs), '/boot/initramfs.gz',
                              '-map', str(checksums), '/boot/SHA256SUMS',
                              '-alter_date', 'b-c', timestamp, '/boot/initramfs.gz', '/boot/SHA256SUMS', '--',
                              '-alter_date', 'c', timestamp, '/boot/initramfs.gz', '/boot/SHA256SUMS', '--', '-end'])
    (args.output_dir / 'xorriso.log').write_text(built.stdout + built.stderr)
    after = iso_inventory(tool, env, output_iso)
    if set(before) != set(after):
        raise ValueError('ISO regular file set changed')
    changed = sorted(name for name in before if before[name]['sha256'] != after[name]['sha256'])
    if changed != ['/boot/SHA256SUMS', '/boot/initramfs.gz']:
        raise ValueError('Unexpected ISO payload change: ' + repr(changed))
    if after['/boot/initramfs.gz']['sha256'] != initramfs_sha256 or after['/boot/SHA256SUMS']['sha256'] != file_digest(checksums):
        raise ValueError('Output ISO does not contain the checked replacement payloads')
    if (file_digest(image) != args.expected_input_sha256 or file_digest(controller_path) != args.expected_controller_sha256
            or file_digest(release_path) != digest(release) or file_digest(Path(__file__)) != harness_sha256):
        raise ValueError('A frozen build input changed during image construction')
    report = {'schema_version': 1, 'operation': 'reviewed-controller-release-hotfix', 'profile': args.profile,
              'fresh_buildroot_build': False, 'harness_sha256': harness_sha256,
              'newc_parser_sha256': file_digest(parser_path), 'xorriso_sha256': file_digest(tool),
              'input_iso_sha256': args.expected_input_sha256, 'output_iso_sha256': file_digest(output_iso),
              'input_iso_bytes': image.stat().st_size, 'output_iso_bytes': output_iso.stat().st_size,
              'input_initramfs_sha256': before['/boot/initramfs.gz']['sha256'],
              'output_initramfs_sha256': initramfs_sha256, 'controller_sha256': args.expected_controller_sha256,
              'kernel_sha256': file_digest(kernel), 'source_date_epoch': args.source_date_epoch,
              'iso_changed_regular_files': changed, 'all_other_iso_regular_payloads_byte_identical': True,
              'iso_filesystem_features_replayed': args.profile == 'engineering',
              'iso_emulated_multisession': args.profile == 'source',
              'iso_boot_metadata': 'El Torito/system-area layout replayed by xorriso; bootloader file payloads unchanged',
              'iso_payload_inventory_before': before, 'iso_payload_inventory_after': after,
              'public_trust_configuration_and_userland_records_unchanged': True,
              'signed_update_bundle_created': False, 'qualification': 'Exact-image runtime gates required separately', **audit}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as result:
        result.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'profile': args.profile, 'iso': str(output_iso), 'iso_sha256': report['output_iso_sha256'],
                      'bytes': report['output_iso_bytes'], 'changed_newc_records': report['changed_entries'],
                      'all_other_iso_regular_payloads_byte_identical': True}))


if __name__ == '__main__':
    main()
