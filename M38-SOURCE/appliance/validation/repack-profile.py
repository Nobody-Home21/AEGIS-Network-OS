#!/usr/bin/env python3
"""Apply a reviewed /etc/profile correction to an existing newc initramfs.

This offline release tool preserves every other archive entry, including its
metadata and data. It does not rebuild the controller, kernel or userland and
does not extract an archive onto the host filesystem. Its report records the
complete file-level scope of the correction; firmware tests remain separate.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import stat


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def records(data):
    offset = 0
    found_trailer = False
    while offset < len(data):
        start = offset
        header = data[offset:offset + 110]
        if len(header) != 110 or header[:6] != b'070701':
            raise ValueError('A complete uncompressed newc archive is required')
        fields = [int(header[6 + index * 8:14 + index * 8], 16) for index in range(13)]
        size, name_size = fields[6], fields[11]
        if name_size < 1 or name_size > 4096:
            raise ValueError('Invalid newc filename length')
        name_bytes = data[offset + 110:offset + 110 + name_size]
        if len(name_bytes) != name_size or not name_bytes.endswith(b'\0'):
            raise ValueError('Invalid newc filename')
        name = name_bytes[:-1].decode('utf-8')
        content_start = (offset + 110 + name_size + 3) & ~3
        content_end = content_start + size
        offset = (content_end + 3) & ~3
        if offset > len(data):
            raise ValueError('Truncated newc entry')
        entry = {'name': name, 'fields': fields, 'data': data[content_start:content_end],
                 'prefix': data[start + 110:content_start], 'raw': data[start:offset]}
        yield entry
        if name == 'TRAILER!!!':
            found_trailer = True
            if any(data[offset:]):
                raise ValueError('Unexpected nonzero content after newc trailer')
            break
    if not found_trailer:
        raise ValueError('Missing newc trailer')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve() or args.output.exists():
        parser.error('Output must be a new file; preserve the original image')
    before_compressed = args.input.read_bytes()
    before = list(records(gzip.decompress(before_compressed)))
    candidates = [entry for entry in before
                  if entry['name'].removeprefix('./') == 'etc/profile']
    if len(candidates) != 1:
        parser.error('Exactly one /etc/profile entry is required')
    target = candidates[0]
    mode, uid, gid, links = target['fields'][1:5]
    if not stat.S_ISREG(mode) or uid != 0 or gid != 0 or links != 1:
        parser.error('/etc/profile must be a root-owned regular file with one link')
    replacement = args.profile.read_bytes()
    if replacement == target['data']:
        parser.error('The replacement profile does not change the image')
    blocks = []
    for entry in before:
        if entry is target:
            fields = list(entry['fields'])
            fields[6] = len(replacement)
            header = b'070701' + b''.join(f'{value:08x}'.encode() for value in fields)
            blocks.append(header + entry['prefix'] + replacement + b'\0' * (-len(replacement) % 4))
        else:
            blocks.append(entry['raw'])
    rebuilt = b''.join(blocks)
    rebuilt += b'\0' * (-len(rebuilt) % 512)
    after = list(records(rebuilt))
    if len(before) != len(after):
        raise RuntimeError('Archive entry count changed')
    changes = []
    for old, new in zip(before, after):
        if old['name'] != new['name']:
            raise RuntimeError('Archive entry order changed')
        if old['raw'] != new['raw']:
            old_metadata, new_metadata = list(old['fields']), list(new['fields'])
            old_metadata[6] = new_metadata[6] = 0
            if old['name'] != target['name'] or old_metadata != new_metadata:
                raise RuntimeError('Unexpected archive data or metadata change')
            changes.append({'path': '/etc/profile', 'before_bytes': len(old['data']),
                            'after_bytes': len(new['data']),
                            'before_sha256': sha256(old['data']),
                            'after_sha256': sha256(new['data']),
                            'metadata_unchanged_except_content_size': True})
    if len(changes) != 1:
        raise RuntimeError('Expected exactly one profile content correction')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    compression_level = {2: 9, 4: 1}.get(before_compressed[8], 6)
    with args.output.open('xb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0,
                           compresslevel=compression_level) as compressed:
            compressed.write(rebuilt)
    after_compressed = args.output.read_bytes()
    # Verify the serialized artifact, not just the in-memory representation.
    if gzip.decompress(after_compressed) != rebuilt:
        raise RuntimeError('Serialized initramfs failed its readback check')
    report = {'schema_version': 1, 'operation': 'reviewed-profile-only-initramfs-correction',
              'input_initramfs_sha256': sha256(before_compressed),
              'output_initramfs_sha256': sha256(after_compressed),
              'input_bytes': len(before_compressed), 'output_bytes': len(after_compressed),
              'compression_level': compression_level,
              'archive_entries_including_trailer': len(before), 'changed_entries': changes,
              'unchanged_entries': len(before) - 1,
              'all_other_entries_byte_identical': True,
              'qualification': 'Exact artifact boot and logout regression gates required separately'}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
