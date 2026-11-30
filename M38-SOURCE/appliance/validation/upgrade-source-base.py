#!/usr/bin/env python3
"""Apply the enumerated 0.3 controller/overlay update to a verified source base.

This is an incremental initramfs build, not a fresh Buildroot/kernel rebuild.
All unrelated newc records remain byte-identical, including owner, devices,
links and permissions. Nothing is extracted onto the host filesystem.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import stat


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--expected-input-sha256', required=True)
    parser.add_argument('--controller', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or args.report.exists() or args.input.resolve() == args.output.resolve():
        parser.error('Output/report must be new files; preserve existing build evidence')
    source = args.input.read_bytes()
    if digest(source) != args.expected_input_sha256:
        parser.error('Base initramfs digest differs from the explicitly reviewed input')
    project = Path(__file__).resolve().parents[2]
    overlay = project / 'appliance/buildroot/board/x86_64/overlay'
    spec = importlib.util.spec_from_file_location('aegis_newc', Path(__file__).with_name('repack-profile.py'))
    cpio = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cpio)
    before = list(cpio.records(gzip.decompress(source)))
    replacement_paths = {
        'usr/bin/aegis': args.controller,
        'etc/aegis/release.json': overlay / 'etc/aegis/release.json',
        'etc/aegis/update-trust.json': overlay / 'etc/aegis/update-trust.json',
        'etc/aegis/suricata.yaml': overlay / 'etc/aegis/suricata.yaml',
        'etc/init.d/S40aegis': overlay / 'etc/init.d/S40aegis',
        'usr/sbin/aegis-sensor-supervise': overlay / 'usr/sbin/aegis-sensor-supervise',
        'usr/sbin/aegis-worker-selftest': project / 'appliance/validation/worker-selftest.sh',
    }
    replacements = {}
    for name, path in replacement_paths.items():
        if path.is_symlink() or not path.is_file():
            raise ValueError('Replacement must be an ordinary file: ' + name)
        replacements[name] = path.read_bytes()
    version = json.loads(replacements['etc/aegis/release.json'])['version']
    replacements['etc/aegis/image-kind'] = (
        'AEGIS Buildroot-base appliance; incremental controller/overlay update ' + version + '.\n'
    ).encode()
    counts = {name: 0 for name in replacements}
    blocks = []
    changes = []
    for entry in before:
        name = entry['name'].removeprefix('./')
        if name not in replacements:
            blocks.append(entry['raw'])
            continue
        counts[name] += 1
        fields = list(entry['fields'])
        if not stat.S_ISREG(fields[1]) or fields[2:5] != [0, 0, 1]:
            raise ValueError('Replacement target must be root-owned regular one-link file: ' + name)
        if fields[1] & 0o022:
            raise ValueError('Replacement target is writable outside root: ' + name)
        if name.startswith('usr/') and fields[1] & 0o111 == 0:
            raise ValueError('Replacement executable has no executable permission: ' + name)
        data = replacements[name]
        fields[6] = len(data)
        header = b'070701' + b''.join(f'{value:08x}'.encode() for value in fields)
        blocks.append(header + entry['prefix'] + data + b'\0' * (-len(data) % 4))
        changes.append({'path': '/' + name, 'before_sha256': digest(entry['data']),
                        'after_sha256': digest(data), 'before_bytes': len(entry['data']),
                        'after_bytes': len(data), 'metadata_unchanged_except_size': True})
    if any(count != 1 for count in counts.values()):
        raise ValueError('Each enumerated replacement must occur exactly once: ' + repr(counts))
    rebuilt = b''.join(blocks)
    rebuilt += b'\0' * (-len(rebuilt) % 512)
    after = list(cpio.records(rebuilt))
    if len(before) != len(after):
        raise ValueError('Record count changed')
    changed_count = 0
    for old, new in zip(before, after):
        if old['name'] != new['name']:
            raise ValueError('Record ordering changed')
        if old['raw'] != new['raw']:
            name = old['name'].removeprefix('./')
            a, b = list(old['fields']), list(new['fields'])
            a[6] = b[6] = 0
            if name not in replacements or a != b or new['data'] != replacements[name]:
                raise ValueError('Unreviewed content or metadata change')
            changed_count += 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('xb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0, compresslevel=6) as zipped:
            zipped.write(rebuilt)
    emitted = args.output.read_bytes()
    if gzip.decompress(emitted) != rebuilt:
        raise ValueError('Serialized output differs from checked records')
    report = {'schema_version': 1, 'operation': 'enumerated-controller-overlay-update',
              'version': version, 'fresh_buildroot_build': False,
              'input_initramfs_sha256': digest(source), 'output_initramfs_sha256': digest(emitted),
              'input_bytes': len(source), 'output_bytes': len(emitted),
              'archive_entries_including_trailer': len(before),
              'replaced_entries': changes, 'changed_entries': changed_count,
              'all_other_records_byte_identical': True,
              'scope': 'Kernel, Suricata, system libraries and bootloaders preserved from verified source-built base. New controller compiled separately. Exact-image qualification required.'}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as output:
        output.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'output_sha256': digest(emitted), 'changed_entries': changed_count,
                      'all_other_records_byte_identical': True}))


if __name__ == '__main__':
    main()
