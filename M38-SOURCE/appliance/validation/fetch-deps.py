#!/usr/bin/env python3
"""Fetch pinned Debian inputs locally; never install packages on the host.

--sources additionally downloads source descriptors and every archive named in
their SHA-256 sections. It can consume several GiB. Archive integrity is checked;
this utility does not claim to verify the Debian archive signing chain.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urljoin, urlparse

parser = argparse.ArgumentParser()
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--sources', action='store_true')
args = parser.parse_args()
output = args.output.resolve()
archives = output / 'debs'
root = output / 'debian-root'
archives.mkdir(parents=True, exist_ok=True)
root.mkdir(parents=True, exist_ok=True)
records = json.loads(Path(__file__).with_name('debian-packages.json').read_text())['packages']

def download(url, destination, expected=None):
    if not destination.exists():
        part = destination.with_suffix(destination.suffix + '.part')
        subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location',
                        '--proto', '=https', '--tlsv1.2', '--connect-timeout', '15',
                        '--max-time', '600', '--retry', '2', url, '-o', str(part)], check=True)
        part.replace(destination)
    if expected and hashlib.sha256(destination.read_bytes()).hexdigest() != expected:
        raise RuntimeError('SHA-256 mismatch: ' + str(destination))

def binary(record):
    path = archives / Path(urlparse(record['download_url']).path).name
    download(record['download_url'], path, record['sha256'])
    return path

with ThreadPoolExecutor(max_workers=4) as pool:
    paths = list(pool.map(binary, records))
# Serialize extraction because packages may update shared directory metadata.
for path in paths:
    subprocess.run(['dpkg-deb', '--extract', str(path), str(root)], check=True)
if not (root / 'lib').exists():
    (root / 'lib').symlink_to('usr/lib')
print('Verified and extracted', len(paths), 'packages to', root)

if args.sources:
    source_root = output / 'sources'
    source_root.mkdir(exist_ok=True)
    for url in sorted({r['source_descriptor_url'] for r in records}):
        descriptor = source_root / Path(urlparse(url).path).name
        download(url, descriptor)
        in_hashes = False
        count = 0
        for line in descriptor.read_text().splitlines():
            if line == 'Checksums-Sha256:':
                in_hashes = True
                continue
            if in_hashes and not line.startswith(' '):
                break
            if in_hashes:
                digest, _size, filename = line.split()
                if not re.fullmatch(r'[0-9a-f]{64}', digest) or Path(filename).name != filename:
                    raise RuntimeError('Invalid source descriptor entry')
                download(urljoin(url, filename), source_root / filename, digest)
                count += 1
        if not count:
            raise RuntimeError('No source hashes in ' + str(descriptor))
    print('Source archives downloaded to', source_root)
