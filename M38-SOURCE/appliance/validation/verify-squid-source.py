#!/usr/bin/env python3
"""Authenticate the exact Squid source inputs used by the Aegis native fix.

An independently trusted Debian archive keyring verifies the frozen InRelease.
Its SHA256 entry binds Sources.xz, whose exact package record binds every source
file. No package installation, maintainer script or source extraction occurs.
"""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def ordinary_file(path, expected, size=None):
    if (path.is_symlink() or not path.is_file()
            or (size is not None and path.stat().st_size != size)
            or digest(path) != expected):
        raise RuntimeError('Pinned regular-file identity mismatch: ' + str(path))


def recover(url, destination, expected, size, fetch):
    if destination.is_symlink():
        raise RuntimeError('Refusing a symlink input: ' + str(destination))
    if not destination.exists():
        if not fetch:
            raise RuntimeError('Missing pinned input; explicitly use --fetch: ' + str(destination))
        with tempfile.NamedTemporaryFile(prefix='.squid-source-', dir=destination.parent,
                                         delete=False) as temporary:
            partial = Path(temporary.name)
            try:
                with urllib.request.urlopen(url, timeout=60) as response:
                    total = 0
                    while block := response.read(min(1024 * 1024, size + 1 - total)):
                        total += len(block)
                        if total > size:
                            raise RuntimeError('Source download exceeds its signed length')
                        temporary.write(block)
                temporary.flush()
                ordinary_file(partial, expected, size)
                partial.replace(destination)
            finally:
                partial.unlink(missing_ok=True)
    ordinary_file(destination, expected, size)


def source_records(path):
    with lzma.open(path, 'rt', encoding='utf-8') as stream:
        record = {}
        previous = None
        for line in stream:
            if line == '\n':
                if record:
                    yield record
                record, previous = {}, None
            elif line.startswith((' ', '\t')):
                if previous is None:
                    raise RuntimeError('Unattached source-index continuation')
                record[previous] += '\n' + line.strip()
            else:
                key, separator, value = line.rstrip('\n').partition(': ')
                if not separator:
                    # Debian multiline fields may have an empty first value.
                    key, separator, value = line.rstrip('\n').partition(':')
                if not separator or key in record:
                    raise RuntimeError('Malformed or duplicate source-index field')
                record[key], previous = value, key
        if record:
            yield record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--repository-proof', type=Path, default=HERE / 'squid-source-repository')
    parser.add_argument('--inrelease', type=Path,
                        default=HERE / 'native-engine-repository/trixie-InRelease')
    parser.add_argument('--keyring', type=Path,
                        default=Path('/usr/share/keyrings/debian-archive-keyring.gpg'))
    parser.add_argument('--verifier', default='sqv')
    parser.add_argument('--fetch', action='store_true', help='Recover absent hash-pinned inputs only')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.source_dir.is_symlink() or args.repository_proof.is_symlink():
        parser.error('Source and proof roots must be ordinary directories')
    args.source_dir.mkdir(parents=True, exist_ok=True)
    lock_path = args.repository_proof / 'SOURCE-LOCK.json'
    lock = json.loads(lock_path.read_text())
    if (lock['package'] != 'squid' or lock['version'] != '6.13-2+deb13u4'
            or lock['repository_base'] != 'https://deb.debian.org/debian/'
            or lock['directory'] != 'pool/main/s/squid'
            or lock['source_index']['path'] != 'dists/trixie/main/source/Sources.xz'):
        raise RuntimeError('Unexpected source package or repository identity')
    ordinary_file(args.inrelease, lock['inrelease_sha256'])
    index = args.repository_proof / 'Sources.xz'
    with tempfile.TemporaryDirectory(prefix='aegis-squid-source-proof-') as temporary:
        release = Path(temporary) / 'Release'
        verified = subprocess.run(
            [args.verifier, '--keyring', str(args.keyring), '--cleartext',
             '--output', str(release), str(args.inrelease)],
            text=True, capture_output=True, check=False)
        if verified.returncode:
            raise RuntimeError('Debian InRelease signature verification failed: ' + verified.stderr)
        match = re.search(r'^ ([0-9a-f]{64})\s+([0-9]+)\s+main/source/Sources.xz$',
                          release.read_text(), re.M)
        if (not match or match[1] != lock['source_index']['sha256']
                or int(match[2]) != lock['source_index']['bytes']):
            raise RuntimeError('Source index is not bound by the authenticated release')
    index_url = (lock['repository_base'] + 'dists/trixie/main/source/by-hash/SHA256/'
                 + lock['source_index']['sha256'])
    recover(index_url, index, lock['source_index']['sha256'],
            lock['source_index']['bytes'], args.fetch)
    records = [r for r in source_records(index)
               if r.get('Package') == lock['package'] and r.get('Version') == lock['version']]
    if len(records) != 1 or records[0].get('Directory') != lock['directory']:
        raise RuntimeError('Exact unique Squid source record absent from signed index')
    signed_files = {}
    for line in records[0].get('Checksums-Sha256', '').splitlines():
        if not line.strip():
            continue
        sha, size, name = line.split()
        if name in signed_files or not re.fullmatch(r'[A-Za-z0-9_.+~-]+', name):
            raise RuntimeError('Ambiguous or unsafe source artifact name')
        signed_files[name] = {'sha256': sha, 'bytes': int(size)}
    if signed_files != lock['files']:
        raise RuntimeError('Pinned source artifacts differ from the authenticated source record')
    for name, identity in signed_files.items():
        recover(lock['repository_base'] + lock['directory'] + '/' + name,
                args.source_dir / name, identity['sha256'], identity['bytes'], args.fetch)
    report = {
        'schema_version': 1, 'result': 'PASS', 'package': lock['package'],
        'version': lock['version'], 'verification': 'Debian InRelease -> Sources.xz -> exact source files',
        'inrelease_signature_verified': True, 'inrelease_sha256': digest(args.inrelease),
        'source_index_sha256': digest(index), 'source_lock_sha256': digest(lock_path),
        'keyring_sha256': digest(args.keyring), 'verifier': args.verifier,
        'signature_stdout': verified.stdout.strip(), 'signature_stderr': verified.stderr.strip(),
        'source_record': records[0], 'files': signed_files,
        'verifier_script_sha256': digest(Path(__file__)),
        'host_packages_installed': False, 'maintainer_scripts_executed': False,
        'source_extracted_or_built': False,
    }
    destination = args.output or args.source_dir / 'VERIFIED-SOURCE.json'
    destination.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': report['result'], 'package': report['package'],
                      'version': report['version'], 'verified_files': len(signed_files),
                      'report': str(destination)}))


if __name__ == '__main__':
    main()
