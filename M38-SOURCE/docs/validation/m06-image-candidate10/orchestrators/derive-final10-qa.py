#!/usr/bin/env python3
"""Prepare public-trust-only A/B diagnostics from the exact final image."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
HERE = REPO / 'appliance/validation'
IMAGE = BASE / 'aegis-engineering06-candidate10'
TOOLS = BASE / 'aegis-tools/debian-root'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    image_manifest = json.loads((IMAGE / 'IMAGE-MANIFEST.json').read_text())
    controller = image_manifest['controller_sha256']
    if controller != 'aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b':
        raise RuntimeError('Unexpected baseline controller')
    names = ['aegis-validation-x86_64-bios.iso', 'vmlinuz', 'aegis-validation-initramfs.cpio.gz', 'rootfs.squashfs']
    before = {name: digest(IMAGE / name) for name in names}
    if any(before[name] != image_manifest['files'][name]['sha256'] for name in names):
        raise RuntimeError('Final immutable payload differs from composition evidence')
    environment = dict(os.environ, LD_LIBRARY_PATH=str(TOOLS / 'usr/lib/x86_64-linux-gnu'))
    evidence = IMAGE / 'qa-derivative-evidence'
    evidence.mkdir(exist_ok=False)
    reports = []
    for label in ['base', '601', '602']:
        output = Path('/tmp') / ('aegis-qa06-candidate10-' + label)
        command = [sys.executable, str(HERE / 'derive-immutable-fixture.py'),
                   '--baseline-dir', str(IMAGE),
                   '--public-trust', str(BASE / 'aegis-qa06-inputs/public-update-trust.json'),
                   '--mksquashfs', str(TOOLS / 'usr/bin/mksquashfs'),
                   '--output-dir', str(output)]
        if label != 'base':
            command += ['--release-identity', str(BASE / ('aegis-qa06-inputs/release-' + label + '.json'))]
        print('Preparing QA-only final10 derivative ' + label, flush=True)
        with (evidence / (label + '-build.log')).open('xb') as log:
            subprocess.run(command, cwd=REPO, env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)
        receipt = output / 'QA-DERIVATION.json'
        report = json.loads(receipt.read_text())
        expected_paths = ['etc/aegis/update-trust.json'] + ([] if label == 'base' else ['etc/aegis/release.json'])
        if (report['must_not_deploy'] is not True or report['private_signing_material_included'] is not False
                or report['baseline']['controller_sha256'] != controller
                or report['baseline']['iso_sha256'] != before[names[0]]
                or [row['path'] for row in report['changes']] != expected_paths):
            raise RuntimeError('Unexpected derivative authority or changed-file scope')
        for name, record in report['files'].items():
            path = output / name
            if path.is_symlink() or path.stat().st_size != record['bytes'] or digest(path) != record['sha256']:
                raise RuntimeError('Derived payload readback differs')
        if label == 'base':
            with (evidence / 'base-iso-build.log').open('xb') as log:
                subprocess.run(['bash', str(HERE / 'build-iso.sh'), str(TOOLS), str(output)],
                               cwd=REPO, env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)
        destination = evidence / (label + '-QA-DERIVATION.json')
        shutil.copyfile(receipt, destination)
        if digest(receipt) != digest(destination):
            raise RuntimeError('Derivation evidence preservation differs')
        row = {'label': label, 'directory': str(output), 'derivation_sha256': digest(receipt),
               'files': report['files'], 'must_not_deploy': True}
        if label == 'base':
            path = output / 'aegis-validation-x86_64-bios.iso'
            row['iso'] = {'bytes': path.stat().st_size, 'sha256': digest(path)}
        reports.append(row)
        if {name: digest(IMAGE / name) for name in names} != before:
            raise RuntimeError('Original immutable payload changed during QA derivation')
        print(json.dumps(row), flush=True)
    composition = {'schema_version': 1, 'scope': 'Disposable public-trust-only A/B diagnostic images; not deployment artifacts',
                   'private_signing_material_accepted_or_included': False,
                   'original_payloads_unchanged': before, 'controller_sha256': controller,
                   'image_manifest_sha256': digest(IMAGE / 'IMAGE-MANIFEST.json'),
                   'deriver_sha256': digest(HERE / 'derive-immutable-fixture.py'),
                   'orchestrator_sha256': digest(Path(__file__)), 'derivatives': reports,
                   'native_update_results': 'Pending separate BIOS/UEFI lifecycle execution'}
    (evidence / 'COMPOSITION.json').write_text(json.dumps(composition, indent=2) + '\n')
    print(json.dumps({'result': 'DERIVED', 'composition_sha256': digest(evidence / 'COMPOSITION.json'),
                      'runtime_qualified': False}), flush=True)


if __name__ == '__main__':
    main()
