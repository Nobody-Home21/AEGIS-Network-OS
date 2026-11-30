#!/usr/bin/env python3
"""Bind the versioned Squid source-profile identity patch before compilation."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXTERNAL = HERE.parents[1]


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('Expected an ordinary source file: ' + str(path))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.source_dir.is_symlink() or not args.source_dir.is_dir():
        parser.error('A regular extracted source directory is required')
    catalog_path = HERE / 'squid-identity-patch.json'
    catalog = json.loads(catalog_path.read_text())
    if catalog.get('schema_version') != 2 or not catalog.get('patches'):
        raise RuntimeError('Unsupported Squid identity patch catalog')
    source = args.source_dir.resolve()
    checks = [
        (EXTERNAL / patch['path'], patch['sha256']) for patch in catalog['patches']
    ] + [
        (source / catalog['version_source']['path'], catalog['version_source']['sha256']),
        (source / catalog['changed_source']['path'], catalog['changed_source']['patched_sha256']),
    ] + [
        (source / added['path'], added['sha256']) for added in catalog.get('added_sources', [])
    ]
    for path, expected in checks:
        if digest(path) != expected:
            raise RuntimeError('Squid versioned patch/source identity mismatch: ' + str(path))
    report = {
        'result': 'PASS', 'package': catalog['package'], 'version': catalog['upstream_version'],
        'catalog_sha256': digest(catalog_path), 'patches': catalog['patches'],
        'patched_source_sha256': catalog['changed_source']['patched_sha256'],
        'added_sources': catalog.get('added_sources', []),
        'version_source_sha256': catalog['version_source']['sha256'],
        'scope': 'Exact version and changed source bytes after Buildroot patch application; not a build or runtime test',
        'upstream_archive_verification': 'Owned by the pinned Buildroot download hash check',
    }
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
