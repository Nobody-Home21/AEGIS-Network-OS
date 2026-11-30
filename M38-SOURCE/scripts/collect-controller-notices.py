#!/usr/bin/env python3
"""Collect notices for every locked controller crate from a verified vendor tree.

This inventories all locked target/development/build dependencies, including
other platforms. Original notices are verified against Cargo's vendor file and
package checksums. Explicitly labelled upstream-project supplements cover two
old GNU import-library crates whose published archives omit license texts.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import tomllib


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    project = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vendor', type=Path, required=True)
    parser.add_argument('--lock', type=Path, default=project / 'Cargo.lock')
    parser.add_argument('--output', type=Path, default=project / 'third-party/rust-licenses')
    args = parser.parse_args()
    vendor = args.vendor.resolve(strict=True)
    locked = {(p['name'], p['version']): p for p in tomllib.loads(args.lock.read_text())['package']
              if p.get('source')}
    if any(not p['source'].startswith('registry+') or
           not re.fullmatch(r'[0-9a-f]{64}', p.get('checksum', '')) for p in locked.values()):
        parser.error('This inventory requires pinned registry crate checksums; other source types need separate review')
    crates = {}
    for directory in sorted(vendor.iterdir()):
        if not directory.is_dir() or directory.is_symlink():
            parser.error('Vendor inputs must be ordinary crate directories')
        metadata = tomllib.loads((directory / 'Cargo.toml').read_text())['package']
        key = (metadata['name'], metadata['version'])
        if key in crates:
            parser.error('Duplicate vendor package: ' + repr(key))
        checksum = json.loads((directory / '.cargo-checksum.json').read_text())
        if key not in locked or checksum.get('package') != locked[key].get('checksum'):
            parser.error('Vendor package does not match Cargo.lock: ' + repr(key))
        crates[key] = (directory, metadata, checksum)
    if set(crates) != set(locked):
        parser.error('Vendor tree must contain exactly all locked third-party packages')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    packages = []
    provenance = {}

    def copy_notice(source_key, relative, destination, kind):
        directory, _, checksum = crates[source_key]
        source = directory / relative
        if source.is_symlink() or not source.is_file():
            parser.error('Notice must be an ordinary source file: ' + str(source))
        value = digest(source)
        if checksum['files'].get(relative) != value:
            parser.error('Notice does not match its Cargo file checksum: ' + str(source))
        target = output / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        provenance[destination] = {'kind': kind, 'source_package': source_key[0],
                                   'source_version': source_key[1], 'source_path': relative,
                                   'sha256': value, 'cargo_file_checksum_verified': True}

    for key in sorted(crates):
        directory, metadata, _ = crates[key]
        selected = []
        for path in directory.iterdir():
            if path.name.upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'COPYRIGHT', 'NOTICE', 'AUTHORS')):
                selected.extend([path] if path.is_file() else [p for p in path.rglob('*') if p.is_file()])
        if metadata.get('license-file'):
            path = directory / metadata['license-file']
            if path.resolve().is_relative_to(directory.resolve()):
                selected.append(path)
            else:
                parser.error('License file escapes its crate')
        files = []
        for path in sorted(set(selected)):
            relative = str(path.relative_to(directory))
            destination = key[0] + '-' + key[1] + '/' + relative
            copy_notice(key, relative, destination, 'crate-owned notice')
            files.append(destination)
        supplements = []
        if not files and key in {('winapi-i686-pc-windows-gnu', '0.4.0'),
                                 ('winapi-x86_64-pc-windows-gnu', '0.4.0')}:
            # Their Cargo include list explicitly excludes project LICENSE
            # files. Retain the crate's own declaration and source the texts
            # from the locked companion package, without misattributing them.
            declaration = key[0] + '-' + key[1] + '/Cargo.toml'
            copy_notice(key, 'Cargo.toml', declaration, 'crate-owned license declaration')
            files.append(declaration)
            for name in ['LICENSE-MIT', 'LICENSE-APACHE']:
                destination = key[0] + '-' + key[1] + '/UPSTREAM-PROJECT-' + name
                copy_notice(('winapi', '0.3.9'), name, destination,
                            'explicit upstream-project supplement from locked companion winapi')
                files.append(destination)
                supplements.append(destination)
        if not files:
            parser.error('No collected notice or reviewed supplement for ' + repr(key))
        record = {'name': key[0], 'version': key[1], 'license': metadata.get('license'),
                  'files': files}
        if supplements:
            record['upstream_project_supplements'] = supplements
            record['note'] = 'Original crate omits license texts; Cargo.toml is crate-owned, and separately labelled texts come from locked companion winapi 0.3.9.'
        packages.append(record)
    index = {'scope': 'Notices for all third-party dependencies in Cargo.lock, including controller, build/development and other-platform dependencies; other image components retain separate notices',
             'cargo_lock_sha256': digest(args.lock), 'package_count': len(packages),
             'provenance_file': 'PROVENANCE.json', 'packages': packages}
    (output / 'INDEX.json').write_text(json.dumps(index, indent=2) + '\n')
    (output / 'PROVENANCE.json').write_text(json.dumps({'cargo_lock_sha256': digest(args.lock),
        'source': 'Exact completed controller Cargo vendor tree', 'files': provenance,
        'scope': 'Notice provenance and inventory; not a completed redistribution/license review'}, indent=2) + '\n')
    print(json.dumps({'locked_packages': len(locked), 'indexed_packages': len(packages),
                      'notice_files': len(provenance),
                      'explicit_companion_supplements': sum('supplement' in v['kind'] for v in provenance.values())}, indent=2))


if __name__ == '__main__':
    main()
