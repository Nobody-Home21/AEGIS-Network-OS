#!/usr/bin/env python3
"""Derive a QA-only public-trust/identity fixture from an exact engineering root.

The original full initramfs is reconstructed and matched to its build receipt
before any substitution. Only the public trust record and optional factory
identity change. No private signing key is accepted or put into the image.
"""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_archive(root, target, replacements):
    def record(stream, name, mode, data=b'', inode=1, major=0, minor=0):
        encoded = name.encode() + b'\0'
        fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(encoded), 0]
        header = b'070701' + b''.join(f'{value:08x}'.encode() for value in fields)
        stream.write(header + encoded)
        stream.write(b'\0' * ((-len(header)-len(encoded)) % 4))
        stream.write(data)
        stream.write(b'\0' * ((-len(data)) % 4))
    replaced = set()
    with target.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw,
                                               mtime=0, compresslevel=6) as stream:
        for inode, path in enumerate(sorted(root.rglob('*')), 1):
            name = str(path.relative_to(root))
            metadata = path.lstat()
            data = (os.readlink(path).encode() if path.is_symlink()
                    else path.read_bytes() if path.is_file() else b'')
            if name in replacements:
                if not stat.S_ISREG(metadata.st_mode):
                    raise RuntimeError('Fixture replacement must be an existing regular file: ' + name)
                data = replacements[name]
                replaced.add(name)
            record(stream, name, metadata.st_mode, data, inode)
        record(stream, 'dev/console', stat.S_IFCHR | 0o600, inode=900001, major=5, minor=1)
        record(stream, 'dev/null', stat.S_IFCHR | 0o666, inode=900002, major=1, minor=3)
        record(stream, 'TRAILER!!!', 0, inode=900003)
    if replaced != set(replacements):
        raise RuntimeError('A requested protected fixture record was not present')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-dir', type=Path, required=True)
    parser.add_argument('--public-trust', type=Path, required=True)
    parser.add_argument('--release-identity', type=Path)
    parser.add_argument('--mksquashfs', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    baseline = args.baseline_dir.resolve()
    root = baseline / 'root'
    build = json.loads((baseline / 'BUILD-MANIFEST.json').read_text())
    receipt = json.loads((baseline / 'immutable-root/BUILD-MANIFEST.json').read_text())
    if (build.get('kind') != 'engineering-validation-initramfs'
            or root.is_symlink() or not root.is_dir()
            or (baseline / '.aegis-initramfs-build-root').read_text() != 'aegis-initramfs-root-v1\n'):
        parser.error('An exact completed engineering build with its retained root staging is required')
    builder = HERE / 'build-squashfs-root.py'
    if receipt.get('builder_sha256') != digest(builder):
        parser.error('Immutable builder changed since the baseline was built')
    for name in ['init', 'usr/sbin/aegis-auto-install']:
        source = HERE / ('init' if name == 'init' else 'install.sh')
        if (root / name).read_bytes() != source.read_bytes():
            parser.error('Current boot/installer source differs from the baseline staging')
    trust_bytes = args.public_trust.read_bytes()
    if len(trust_bytes) > 65536 or b'PRIVATE KEY' in trust_bytes:
        parser.error('Only bounded public update trust data may enter a fixture')
    trust = json.loads(trust_bytes)
    if (not isinstance(trust, dict) or set(trust) != {'schema_version', 'keys'}
            or trust['schema_version'] != 1 or not isinstance(trust['keys'], list)
            or not 1 <= len(trust['keys']) <= 16):
        parser.error('Only the bounded public update-trust schema may enter a fixture')
    for key in trust['keys']:
        if (not isinstance(key, dict)
                or set(key) != {'id', 'public_key_hex', 'revoked', 'minimum_sequence'}
                or not isinstance(key['id'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key['id'])
                or not isinstance(key['public_key_hex'], str) or not re.fullmatch(r'[0-9a-f]{64}', key['public_key_hex'])
                or type(key['revoked']) is not bool or type(key['minimum_sequence']) is not int
                or not 0 < key['minimum_sequence'] < 2**64):
            parser.error('A fixture trust entry contains invalid or nonpublic fields')
    replacements = {'etc/aegis/update-trust.json': trust_bytes}
    if args.release_identity:
        identity = load('aegis_fixture_lifecycle', HERE / 'update-lifecycle-check.py').validate_identity(
            json.loads(args.release_identity.read_bytes()))
        if identity['state_schema'] != 4:
            parser.error('Immutable fixture identities must use generation4')
        replacements['etc/aegis/release.json'] = (json.dumps(identity, indent=2) + '\n').encode()
    output = args.output_dir.resolve()
    if output.exists():
        parser.error('Fixture output must be new')
    output.mkdir(parents=True)
    squash = load('aegis_fixture_squash', builder)
    with tempfile.TemporaryDirectory(prefix='aegis-immutable-derivation-') as directory:
        temporary = Path(directory)
        original = temporary / 'baseline-full.cpio.gz'
        write_archive(root, original, {})
        original_digest = digest(original)
        if original_digest != receipt['input_initramfs_sha256']:
            raise RuntimeError('Retained root staging no longer reproduces the exact baseline full archive')
        rows = squash.load_records(original, original_digest)
        original_boot = temporary / 'baseline-bootstrap.gz'
        squash.write_newc(squash.bootstrap_rows(rows, receipt['files']['rootfs.squashfs']['sha256']), original_boot)
        if digest(original_boot) != digest(baseline / 'aegis-validation-initramfs.cpio.gz'):
            raise RuntimeError('Current bootstrap logic differs from the exact baseline')
        del rows
        original.unlink()
        derived = temporary / 'fixture-full.cpio.gz'
        write_archive(root, derived, replacements)
        subprocess.run(['python3', str(builder), '--input-initramfs', str(derived),
                        '--expected-input-sha256', digest(derived), '--mksquashfs', str(args.mksquashfs.resolve()),
                        '--output-dir', str(output / 'immutable-root')], check=True)
    for name in ['rootfs.squashfs', 'initramfs.gz']:
        os.link(output / 'immutable-root' / name, output / name)
    os.link(output / 'initramfs.gz', output / 'aegis-validation-initramfs.cpio.gz')
    shutil.copy2(baseline / 'vmlinuz', output / 'vmlinuz')
    report = {'kind': 'qa-only-public-trust-derivative', 'must_not_deploy': True,
              'private_signing_material_included': False,
              'baseline': {'iso_sha256': digest(baseline / 'aegis-validation-x86_64-bios.iso'),
                           'rootfs_sha256': digest(baseline / 'rootfs.squashfs'),
                           'initramfs_sha256': digest(baseline / 'aegis-validation-initramfs.cpio.gz'),
                           'full_archive_sha256': original_digest,
                           'controller_sha256': digest(root / 'usr/bin/aegis')},
              'changes': [{'path': name, 'before_sha256': digest(root / name),
                           'after_sha256': hashlib.sha256(data).hexdigest()} for name, data in replacements.items()],
              'files': {name: {'sha256': digest(output / name), 'bytes': (output / name).stat().st_size}
                        for name in ['vmlinuz', 'initramfs.gz', 'rootfs.squashfs']},
              'builder_sha256': digest(Path(__file__))}
    (output / 'QA-DERIVATION.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'kind': report['kind'], 'changes': [row['path'] for row in report['changes']],
                      'rootfs_sha256': report['files']['rootfs.squashfs']['sha256']}))


if __name__ == '__main__':
    main()
