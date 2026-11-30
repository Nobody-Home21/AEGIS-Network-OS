#!/usr/bin/env python3
"""Verify and recover pinned native engine packages without host installation.

The bundled Debian InRelease signature binds the frozen compressed package
index. Every selected package identity must match that index before download.
Only dpkg-deb extraction is used; package scripts and service units are never
executed. Requires an independently trusted Debian archive keyring and sqv.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import lzma
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request
import re


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--lock', type=Path, default=here / 'native-engine-packages.json')
    parser.add_argument('--repository-proof', type=Path, default=here / 'native-engine-repository')
    parser.add_argument('--keyring', type=Path, default=Path('/usr/share/keyrings/debian-archive-keyring.gpg'))
    parser.add_argument('--verifier', default='sqv')
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    locked = json.loads(args.lock.read_text())
    signed = args.repository_proof / 'trixie-InRelease'
    packed = args.repository_proof / 'Packages.xz'
    for path, identity in [(signed, 'inrelease_sha256'), (packed, 'index_sha256')]:
        if path.is_symlink() or not path.is_file() or digest(path) != locked[identity]:
            raise RuntimeError('Frozen repository input identity mismatch: ' + str(path))
    with tempfile.TemporaryDirectory(prefix='aegis-repository-signature-') as directory:
        release = Path(directory) / 'Release'
        result = subprocess.run([args.verifier, '--keyring', str(args.keyring),
                                 '--cleartext', '--output', str(release), str(signed)],
                                text=True, capture_output=True)
        if result.returncode:
            raise RuntimeError('Debian InRelease signature verification failed: ' + result.stderr)
        match = re.search(r'^ ([0-9a-f]{64})\s+([0-9]+)\s+main/binary-amd64/Packages.xz$', release.read_text(), re.M)
        if not match or match[1] != digest(packed) or int(match[2]) != packed.stat().st_size:
            raise RuntimeError('Package index is not bound by the signed release.')
    selected = locked['packages']
    found = set()
    origins = {}
    with lzma.open(packed, 'rt', encoding='utf-8') as stream:
        record = {}
        for line in stream:
            if line == '\n':
                name = record.get('Package')
                if name in selected and record.get('Version') == selected[name]['Version']:
                    if any(record.get(key) != value for key, value in selected[name].items()):
                        raise RuntimeError('Package lock differs from the signed index: ' + name)
                    found.add(name)
                    source = record.get('Source', name)
                    source_match = re.fullmatch(r'([^ ()]+)(?: \(([^()]+)\))?', source)
                    if not source_match:
                        raise RuntimeError('Invalid signed source-package field: ' + name)
                    origins[name] = {
                        'binary_package': name, 'binary_version': record['Version'],
                        'binary_sha256': record['SHA256'],
                        'source_package': source_match[1],
                        'source_version': source_match[2] or record['Version'],
                        'source_field_in_signed_index': record.get('Source'),
                        'source_pool_directory': locked['repository_base'] + str(Path(record['Filename']).parent) + '/',
                        'upstream_homepage': record.get('Homepage'),
                    }
                record = {}
            elif not line.startswith((' ', '\t')) and ': ' in line:
                key, value = line.rstrip('\n').split(': ', 1)
                record[key] = value
    if found != set(selected):
        raise RuntimeError('Packages absent from signed index: ' + ', '.join(sorted(set(selected) - found)))
    proof = dict(locked, inrelease_signature_verified=True,
                 keyring_sha256=digest(args.keyring), verifier=args.verifier,
                 signature_result=result.stderr.strip(), host_packages_installed=False,
                 maintainer_scripts_executed=False, source_origins=origins)
    output = args.output.resolve()
    if output == Path('/'):
        raise RuntimeError('A dedicated user-scoped output directory is required.')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'native-engine-source-origins.json').write_text(json.dumps({
        'schema_version': 1, 'index_sha256': locked['index_sha256'],
        'inrelease_sha256': locked['inrelease_sha256'], 'inrelease_signature_verified': True,
        'source_archives_downloaded_or_built': False,
        'scope': 'Source package identities and origin directories from the signature-verified binary index; source archive hashes require separate source-index verification.',
        'packages': origins,
    }, indent=2) + '\n')
    if args.verify_only:
        (output / 'verified-native-engine-index.json').write_text(json.dumps(proof, indent=2) + '\n')
        print(json.dumps({'signature_verified': True, 'packages_verified': len(found), 'downloaded': False}))
        return
    root = output / 'engines-root'
    marker = output / '.aegis-native-engine-root'
    if root.is_symlink() or (root.exists() and any(root.iterdir()) and
                            (not marker.is_file() or marker.read_text() != 'aegis-native-engine-root-v1\n')):
        raise RuntimeError('Refusing to merge into an unrecognized engine extraction directory.')
    root.mkdir(exist_ok=True)
    marker.write_text('aegis-native-engine-root-v1\n')
    cache = output / 'engine-debs'
    cache.mkdir(exist_ok=True)

    def download(record):
        relative = record['Filename']
        if not relative.startswith('pool/') or '..' in Path(relative).parts:
            raise RuntimeError('Invalid signed package path.')
        target = cache / Path(relative).name
        if not target.exists():
            temporary = target.with_suffix('.partial')
            try:
                with urllib.request.urlopen(locked['repository_base'] + relative, timeout=60) as response, temporary.open('wb') as stream:
                    shutil.copyfileobj(response, stream, 1024 * 1024)
                if temporary.stat().st_size != int(record['Size']) or digest(temporary) != record['SHA256']:
                    raise RuntimeError('Downloaded package digest mismatch: ' + record['Package'])
                temporary.replace(target)
            finally:
                temporary.unlink(missing_ok=True)
        if target.is_symlink() or target.stat().st_size != int(record['Size']) or digest(target) != record['SHA256']:
            raise RuntimeError('Cached package digest mismatch: ' + record['Package'])
        return target

    with ThreadPoolExecutor(max_workers=4) as pool:
        archives = list(pool.map(download, selected.values()))
    for archive in archives:
        subprocess.run(['dpkg-deb', '--extract', str(archive), str(root)], check=True)
    if not (root / 'lib').exists():
        (root / 'lib').symlink_to('usr/lib')
    (output / 'engine-package-provenance.json').write_text(json.dumps(proof, indent=2) + '\n')
    print(json.dumps({'signature_verified': True, 'packages': len(archives), 'root': str(root)}))


if __name__ == '__main__':
    main()
