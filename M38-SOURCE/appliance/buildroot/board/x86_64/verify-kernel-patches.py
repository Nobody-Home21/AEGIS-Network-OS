#!/usr/bin/env python3
"""Apply or verify only the explicitly catalogued AEGIS kernel modifications."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

PROJECT = Path(__file__).resolve().parents[4]
CATALOG = Path(__file__).with_name('kernel-patches.json')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load_catalog():
    catalog = json.loads(CATALOG.read_text())
    if catalog.get('schema_version') != 1 or not catalog.get('patches'):
        raise RuntimeError('An explicit kernel patch catalog is required')
    seen = set()
    for record in catalog['patches']:
        relative = Path(record['path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise RuntimeError('Unsafe kernel patch pathname')
        patch = PROJECT / relative
        if patch.is_symlink() or digest(patch) != record['sha256']:
            raise RuntimeError('Kernel patch differs from its catalogued SHA256')
        destinations = set()
        for line in patch.read_text().splitlines():
            if line.startswith('+++ b/'):
                destinations.add(line[6:].split('\t', 1)[0])
        if destinations != set(record['files']):
            raise RuntimeError('Kernel patch modifies files outside its catalog')
        for name in destinations:
            path = Path(name)
            if path.is_absolute() or '..' in path.parts or name in seen:
                raise RuntimeError('Unsafe or overlapping patched source file')
            seen.add(name)
    return catalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--mode', choices=['apply', 'verify'], default='verify')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    catalog = load_catalog()
    for record in catalog['patches']:
        observed = {}
        for name, expected in record['files'].items():
            path = args.source_dir / name
            if path.is_symlink() or not path.is_file():
                raise RuntimeError('Kernel patch target must be an existing regular file')
            observed[name] = digest(path)
        patched = all(observed[name] == expected['patched_sha256']
                      for name, expected in record['files'].items())
        if not patched:
            if args.mode != 'apply' or not all(
                    observed[name] == expected['upstream_sha256']
                    for name, expected in record['files'].items()):
                raise RuntimeError('Kernel source does not match its explicit upstream/patched identity')
            patch = PROJECT / record['path']
            base = ['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', str(patch)]
            subprocess.run(base + ['--dry-run'], cwd=args.source_dir, check=True)
            subprocess.run(base, cwd=args.source_dir, check=True)
        for name, expected in record['files'].items():
            if digest(args.source_dir / name) != expected['patched_sha256']:
                raise RuntimeError('Applied kernel source differs from the exact patched digest')
    report = {'schema_version': 1, 'kind': 'aegis-local-kernel-patches',
              'catalog_sha256': digest(CATALOG), 'upstream_version': catalog['upstream_version'],
              'source_archive_sha256': catalog['source_archive_sha256'],
              'kernel_localversion': catalog['kernel_localversion'],
              'patches': catalog['patches'], 'exact_patched_sources_verified': True,
              'upstream_backport_claimed': False, 'runtime_qualified': False}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'patches_verified': len(catalog['patches']),
                      'catalog_sha256': report['catalog_sha256']}))


if __name__ == '__main__':
    main()
