#!/usr/bin/env python3
"""Correct only public Suricata support-file modes in a reviewed initramfs."""
import argparse
import gzip
import importlib.util
import json
from pathlib import Path
import stat

spec = importlib.util.spec_from_file_location('repack_profile', Path(__file__).with_name('repack-profile.py'))
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or args.output.resolve() == args.input.resolve():
        parser.error('Output must be a new file; preserve the original image')
    original = args.input.read_bytes()
    entries = list(helpers.records(gzip.decompress(original)))
    required = {'etc/suricata/' + name for name in
                ['classification.config', 'reference.config', 'threshold.config']}
    changes = []
    blocks = []
    for entry in entries:
        name = entry['name'].removeprefix('./')
        fields = list(entry['fields'])
        if name in required:
            mode, uid, gid, links = fields[1:5]
            if mode != stat.S_IFREG | 0o600 or (uid, gid, links) != (0, 0, 1):
                parser.error('Unexpected public support-file type, mode or owner: ' + name)
            fields[1] = stat.S_IFREG | 0o644
            header = b'070701' + b''.join(f'{value:08x}'.encode() for value in fields)
            blocks.append(header + entry['raw'][110:])
            changes.append({'path': '/' + name, 'before_mode': '0600', 'after_mode': '0644',
                            'uid': uid, 'gid': gid, 'content_bytes': len(entry['data']),
                            'content_sha256_unchanged': helpers.sha256(entry['data'])})
        else:
            blocks.append(entry['raw'])
    if len(changes) != 3 or {item['path'].lstrip('/') for item in changes} != required:
        parser.error('Exactly the three reviewed public support files are required')
    rebuilt = b''.join(blocks)
    rebuilt += b'\0' * (-len(rebuilt) % 512)
    after = list(helpers.records(rebuilt))
    if len(entries) != len(after):
        raise RuntimeError('Archive entry count changed')
    for old, new in zip(entries, after):
        if old['name'] != new['name'] or old['data'] != new['data']:
            raise RuntimeError('Archive entry contents changed')
        old_meta, new_meta = list(old['fields']), list(new['fields'])
        if old['name'].removeprefix('./') in required:
            old_meta[1] = new_meta[1]
        if old_meta != new_meta:
            raise RuntimeError('Unexpected archive metadata change')
        if old['name'].removeprefix('./') not in required and old['raw'] != new['raw']:
            raise RuntimeError('Unrelated archive entry changed')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    level = {2: 9, 4: 1}.get(original[8], 6)
    with args.output.open('xb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0, compresslevel=level) as compressed:
            compressed.write(rebuilt)
    output = args.output.read_bytes()
    if gzip.decompress(output) != rebuilt:
        raise RuntimeError('Serialized output failed readback')
    report = {'schema_version': 1, 'operation': 'public-suricata-support-metadata-correction',
              'input_initramfs_sha256': helpers.sha256(original),
              'output_initramfs_sha256': helpers.sha256(output),
              'input_bytes': len(original), 'output_bytes': len(output),
              'archive_entries_including_trailer': len(entries), 'changed_entries': changes,
              'all_entry_content_bytes_unchanged': True,
              'all_other_entries_byte_identical': True,
              'unchanged_entries': len(entries) - 3,
              'qualification': 'Exact-artifact isolated validator and live sensor gates required separately'}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
