#!/usr/bin/env python3
"""Losslessly preserve completed staging after final10 QA derivations."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
HERE = REPO / 'appliance/validation'
IMAGE = BASE / 'aegis-engineering06-candidate10'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    root = IMAGE / 'root'
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise RuntimeError('An ordinary exact final10 staging directory is required')
    if (IMAGE / '.aegis-initramfs-build-root').read_text() != 'aegis-initramfs-root-v1\n':
        raise RuntimeError('Engineering root ownership marker differs')
    qa = json.loads((IMAGE / 'qa-derivative-evidence/COMPOSITION.json').read_text())
    if [row['label'] for row in qa['derivatives']] != ['base', '601', '602']:
        raise RuntimeError('All three verified QA derivatives must exist before staging compaction')
    if qa['private_signing_material_accepted_or_included'] is not False:
        raise RuntimeError('Unexpected QA trust contract')
    manifest = IMAGE / 'immutable-root/BUILD-MANIFEST.json'
    expected = json.loads(manifest.read_text())['input_initramfs_sha256']
    archive = IMAGE / 'root-staging.cpio.gz'
    receipt = IMAGE / 'ROOT-STAGING-RESTORATION.json'
    if archive.exists() or receipt.exists():
        raise RuntimeError('Refusing to replace an existing preservation artifact')
    serializer = load('final10_staging_serializer', HERE / 'derive-immutable-fixture.py')
    saver = load('final10_atomic_preservation', BASE / 'aegis-tools/compact-final-intermediate-payloads.py')
    serializer.write_archive(root, archive, {})
    if digest(archive) != expected:
        raise RuntimeError('Expanded staging does not reproduce the original immutable build input')
    regular_bytes = sum(p.lstat().st_size for p in root.rglob('*') if stat.S_ISREG(p.lstat().st_mode))
    with tempfile.TemporaryDirectory(prefix='aegis-final10-staging-readback-', dir='/tmp') as temp:
        restored = Path(temp) / 'restored'
        command = [sys.executable, str(HERE / 'restore-engineering-staging.py'),
                   '--input-archive', str(archive), '--expected-sha256', expected,
                   '--output-dir', str(restored)]
        process = subprocess.run(command, capture_output=True, check=True)
        (IMAGE / 'staging-restoration-readback.log').write_bytes(process.stdout + process.stderr)
        roundtrip = Path(temp) / 'roundtrip.cpio.gz'
        serializer.write_archive(restored, roundtrip, {})
        if digest(roundtrip) != expected:
            raise RuntimeError('Restored staging does not reproduce exact bytes, modes and symlink records')
        roundtrip.unlink()
        serializer.write_archive(root, roundtrip, {})
        if digest(roundtrip) != expected:
            raise RuntimeError('Original staging changed before removal')
    report = {'schema_version': 2,
              'scope': 'Exact full-newc staging archive retained after all final QA derivatives were completed',
              'archive': archive.name, 'archive_sha256': expected, 'archive_bytes': archive.stat().st_size,
              'immutable_build_manifest_sha256': digest(manifest),
              'qa_derivatives_composition_sha256': digest(IMAGE / 'qa-derivative-evidence/COMPOSITION.json'),
              'regular_expanded_bytes': regular_bytes,
              'restoration_helper': 'appliance/validation/restore-engineering-staging.py',
              'restoration_helper_sha256': digest(HERE / 'restore-engineering-staging.py'),
              'serializer_sha256': digest(HERE / 'derive-immutable-fixture.py'),
              'full_restore_and_reserialize_readback_verified': True,
              'original_staging_reserialized_unchanged_before_removal': True,
              'all_immutable_payloads_and_isos_retained': True,
              'expanded_staging_removed': False}
    saver.atomic_json(receipt, report, first=True)
    shutil.rmtree(root)
    report['expanded_staging_removed'] = True
    saver.atomic_json(receipt, report)
    print(json.dumps({'result': 'STAGING_PRESERVED', 'receipt_sha256': digest(receipt),
                      'archive_sha256': expected, 'archive_bytes': archive.stat().st_size}), flush=True)


if __name__ == '__main__':
    main()
