#!/usr/bin/env python3
"""Derive disposable QA12 media from a completely qualified engineering12 image.

This wrapper accepts public trust and public release identities only. It never
accepts or opens a signing key and never starts a guest. The unchanged frozen
deriver builds three independent descendants of the same production baseline.
All packaged entries and bootstrap records are then compared with that baseline.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OPTICAL = HERE / 'run-installer-optical-current-dataset.py'
OPTICAL_SHA256 = '0ff928e416f9465f0b012192ab5685cd6680cfec22174c6cd3de5c5e1bd6d023'
SOURCE_PINS = {
    'appliance/validation/derive-immutable-fixture.py': '6559758f0c78c77e6e647be5090829df86c0207baf70e494d8cafef829a57fc6',
    'appliance/validation/build-squashfs-root.py': 'd64e7e143bdbafbcbb037aba025607c4316a34dea5b644fe574c43f1b7229d9d',
    'appliance/validation/build-iso.sh': '0cd61e4606b13963fa7ae004520b200a9f710f3af85c99a6293c33f53839d4da',
    'appliance/validation/update-lifecycle-check.py': '929767b7782ac356b863c30d6c759785b62e8ae3be209eb16e012f0f5a744f17',
    'appliance/validation/restore-extension-fixture.py': 'd10bc9633a6b824dc5f50e52b6534686f70f981e01700236c73b7d86119f4e04',
    'scripts/pack-update.py': '8cd179ec9268590a7f0a5693058a48d116d15a3219f7b5fb037532c52cc377db',
}
PUBLIC_PINS = {
    'update-trust.json': '8c2656da4f67141d8c880be08eb28ed439356abfd0436278296cca56399788fc',
    'release-601.json': '3cf48256d5f567a3ef997122e7be9f2fb7d16d48cdda35865f3ce49f07b04eb8',
    'release-602.json': 'd60e9be04d92c934d43a3d149d2f3de21ed383f3ed8c16efc855151a93df53a2',
}
BASE_RELEASE = {'schema_version': 1, 'product': 'aegis-network-os', 'architecture': 'x86_64',
                'compatibility': 'aegis-x86_64-grub-v1', 'version': '0.6.0-engineering12',
                'sequence': 600, 'state_schema': 4}
TRUST_PATH = 'etc/aegis/update-trust.json'
RELEASE_PATH = 'etc/aegis/release.json'
ROOT_PIN = 'etc/aegis/rootfs.sha256'
PAYLOADS = ('vmlinuz', 'initramfs.gz', 'rootfs.squashfs')
ISO_FILES = {'EFI/BOOT/BOOTX64.EFI', 'EFI/efiboot.img', 'boot/SHA256SUMS',
             'boot/grub/grub.cfg', 'boot/initramfs.gz', 'boot/rootfs.squashfs', 'boot/vmlinuz',
             'isolinux/boot.cat', 'isolinux/isolinux.bin', 'isolinux/isolinux.cfg', 'isolinux/ldlinux.c32'}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def sha(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def ordinary(path):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), 'An ordinary public input or artifact is required')
    result = {'bytes': before.st_size, 'sha256': sha(path)}
    after = path.lstat()
    require((before.st_dev, before.st_ino, before.st_mode, before.st_size, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns),
            'A bound input changed while being read')
    return result


def json_read(path):
    require(ordinary(path)['bytes'] <= 16 * 1024 * 1024, 'JSON receipt exceeds its bound')
    def unique(pairs):
        value = {}
        for name, item in pairs:
            require(name not in value, 'Duplicate JSON member')
            value[name] = item
        return value
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite JSON value')))


def save(path, value):
    with Path(path).open('x') as output:
        output.write(json.dumps(value, sort_keys=True, indent=2) + '\n')


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def host_tools():
    paths = {'orchestrator_python': Path(sys.executable).resolve(strict=True)}
    for name in ('python3', 'bash', 'readelf'):
        found = shutil.which(name, path='/usr/bin:/bin')
        require(found is not None, 'A controlled host build utility is unavailable: ' + name)
        paths[name] = Path(found).resolve(strict=True)
    return {name: {'resolved': str(path), **ordinary(path)} for name, path in paths.items()}


def release(label):
    require(label in ('base', '601', '602'), 'Unknown QA derivative label')
    return dict(BASE_RELEASE) if label == 'base' else dict(
        BASE_RELEASE, sequence=int(label), version=BASE_RELEASE['version'] + '-lifecycle.' + label)


def public_inputs(directory):
    directory = Path(directory)
    require(not directory.is_symlink() and directory.is_dir(), 'An ordinary public-input directory is required')
    files, contents = {}, {}
    for name, expected in PUBLIC_PINS.items():
        path = directory / name
        files[name] = ordinary(path)
        require(files[name]['bytes'] <= 65536 and files[name]['sha256'] == expected,
                'Reviewed public input identity changed: ' + name)
        contents[name] = path.read_bytes()
    trust = json_read(directory / 'update-trust.json')
    require(isinstance(trust, dict) and set(trust) == {'schema_version', 'keys'}
            and type(trust['schema_version']) is int and trust['schema_version'] == 1
            and isinstance(trust['keys'], list) and len(trust['keys']) == 1,
            'Exactly one disposable public QA signer is required')
    key = trust['keys'][0]
    require(isinstance(key, dict) and set(key) == {'id', 'public_key_hex', 'revoked', 'minimum_sequence'}
            and key['id'] == 'aegis-engineering12-disposable-qa' and key['revoked'] is False
            and type(key['minimum_sequence']) is int and key['minimum_sequence'] == 200
            and isinstance(key['public_key_hex'], str) and re.fullmatch(r'[0-9a-f]{64}', key['public_key_hex']) is not None,
            'Only the exact bounded public QA trust schema may enter a fixture')
    for label in ('601', '602'):
        name = 'release-' + label + '.json'
        require(json_read(directory / name) == release(label)
                and contents[name] == (json.dumps(release(label), indent=2) + '\n').encode(),
                'Candidate identity differs from the independent lifecycle sequence: ' + label)
    return {'files': files, 'contents': contents, 'trust': trust}


def replacements(public, label):
    result = {TRUST_PATH: public['contents']['update-trust.json']}
    if label != 'base':
        release(label)
        result[RELEASE_PATH] = public['contents']['release-' + label + '.json']
    return result


def verify_delta(previous, current, expected):
    require(set(expected) in ({TRUST_PATH}, {TRUST_PATH, RELEASE_PATH}),
            'QA replacement scope must be public trust and optional release identity only')
    require(set(previous) == set(current), 'QA packaged entries were added or removed')
    changed = sorted(name for name in previous if previous[name] != current[name])
    require(changed == sorted(expected), 'QA root differs outside the exact public replacement scope')
    for name, data in expected.items():
        old, new = previous[name], current[name]
        require(new == dict(old, sha256=hashlib.sha256(data).hexdigest(), size_or_device=str(len(data)))
                and old.get('mode') == '-rw-r--r--' and old.get('owner') == '0/0'
                and old.get('links') == 1,
                'QA public replacement changed authority metadata or content: ' + name)
    return {'result': 'PASS', 'added': [], 'removed': [], 'changed': changed,
            'entries': len(previous), 'all_other_packaged_records_unchanged': True,
            'private_signing_material_included': False}


def verify_bootstrap(previous, current, root_digest):
    require(re.fullmatch(r'[0-9a-f]{64}', root_digest) is not None, 'Invalid immutable root identity')
    require(set(previous) == set(current), 'QA bootstrap entry set changed')
    changed = sorted(name for name in previous if previous[name] != current[name])
    require(changed == [ROOT_PIN] and current[ROOT_PIN]['fields'] == previous[ROOT_PIN]['fields']
            and current[ROOT_PIN]['data'] == (root_digest + '\n').encode(),
            'QA bootstrap changed beyond the exact root digest pin')
    return {'result': 'PASS', 'changed': changed, 'rootfs_sha256': root_digest,
            'all_other_bootstrap_records_unchanged': True}


def baseline_inputs(args):
    require(ordinary(OPTICAL)['sha256'] == OPTICAL_SHA256, 'Reviewed source/image guard changed')
    optical = load(OPTICAL, 'qa12_reviewed_source_image_guard')
    validator, frozen, results = optical.complete_source(
        args.source_dir.resolve(), args.source_manifest_sha256, args.controller_sha256)
    rows = {row['path']: row for row in frozen['inputs']}
    for name, expected in SOURCE_PINS.items():
        require(rows.get(name, {}).get('sha256') == expected and ordinary(REPO / name)['sha256'] == expected,
                'Required unchanged frozen QA implementation differs: ' + name)
    image, source = args.image_dir.resolve(), args.source_dir.resolve()
    manifest, _, inventory, _ = optical.verify_image(image, source, args, validator, frozen, results)
    public = public_inputs(args.public_inputs)
    require(not (image / 'root').is_symlink(), 'Retained staging root cannot be a symlink')
    require(validator.verify_extracted(image / 'root', inventory) == inventory,
            'Retained staging differs from the full qualified packaged root')
    require((image / '.aegis-initramfs-build-root').read_bytes() == b'aegis-initramfs-root-v1\n',
            'Retained engineering build marker differs')
    build = json_read(image / 'BUILD-MANIFEST.json')
    immutable = json_read(image / 'immutable-root/BUILD-MANIFEST.json')
    require(build.get('kind') == 'engineering-validation-initramfs'
            and build.get('construction') == 'exact-immutable-root-continuation'
            and build.get('input_initramfs_sha256') == manifest['files']['root-staging.cpio.gz']['sha256']
            and immutable.get('input_initramfs_sha256') == build['input_initramfs_sha256']
            and immutable.get('builder_sha256') == SOURCE_PINS['appliance/validation/build-squashfs-root.py']
            and immutable.get('mksquashfs_sha256') == ordinary(args.tool_root / 'usr/bin/mksquashfs')['sha256']
            and immutable.get('files', {}).get('rootfs.squashfs') == manifest['files']['rootfs.squashfs']
            and immutable.get('files', {}).get('initramfs.gz') == manifest['files']['aegis-validation-initramfs.cpio.gz'],
            'Retained full archive or immutable receipt differs from the qualified baseline')
    bindings = {'source_manifest_sha256': args.source_manifest_sha256,
                'source_results_sha256': ordinary(source / 'source-results.json')['sha256'],
                'controller_sha256': args.controller_sha256,
                'image_manifest_sha256': args.image_manifest_sha256,
                'source_image_guard_sha256': OPTICAL_SHA256, 'source_implementation_sha256': SOURCE_PINS,
                'public_inputs': public['files'], 'tools': manifest['tools'],
                'host_build_tools': host_tools(),
                'production_image_files': manifest['files'], 'production_release': BASE_RELEASE}
    return validator, manifest, inventory, public, bindings


def derivation_command(args, label, output):
    release(label)
    result = [sys.executable, '-B', str(REPO / 'appliance/validation/derive-immutable-fixture.py'),
              '--baseline-dir', str(args.image_dir.resolve()),
              '--public-trust', str((args.public_inputs / 'update-trust.json').resolve()),
              '--mksquashfs', str((args.tool_root / 'usr/bin/mksquashfs').resolve()),
              '--output-dir', str(output)]
    if label != 'base':
        result += ['--release-identity', str((args.public_inputs / ('release-' + label + '.json')).resolve())]
    return result


def full_reproduction(args, validator, manifest, temporary, run=None, evidence=None):
    image = args.image_dir.resolve()
    serializer = load(REPO / 'appliance/validation/derive-immutable-fixture.py', 'qa12_frozen_serializer')
    squash = load(REPO / 'appliance/validation/build-squashfs-root.py', 'qa12_frozen_squash')
    archive = temporary / 'baseline-full.cpio.gz'
    serializer.write_archive(image / 'root', archive, {})
    expected = manifest['files']['root-staging.cpio.gz']
    require(ordinary(archive) == expected, 'Complete retained root does not reproduce the exact full archive')
    rows = squash.load_records(archive, expected['sha256'])
    bootstrap = temporary / 'baseline-bootstrap.cpio.gz'
    squash.write_newc(squash.bootstrap_rows(rows, manifest['files']['rootfs.squashfs']['sha256']), bootstrap)
    require(ordinary(bootstrap) == manifest['files']['aegis-validation-initramfs.cpio.gz'],
            'Retained root does not reproduce the exact baseline bootstrap')
    del rows
    compressed = False
    if run is not None:
        rebuilt = temporary / 'unchanged-immutable-root'
        run([sys.executable, '-B', REPO / 'appliance/validation/build-squashfs-root.py',
             '--input-initramfs', archive, '--expected-input-sha256', expected['sha256'],
             '--mksquashfs', args.tool_root / 'usr/bin/mksquashfs', '--output-dir', rebuilt],
            'baseline-exact-reproduction', timeout=900)
        require(ordinary(rebuilt / 'rootfs.squashfs') == manifest['files']['rootfs.squashfs']
                and ordinary(rebuilt / 'initramfs.gz') == manifest['files']['aegis-validation-initramfs.cpio.gz'],
                'Unchanged full root or bootstrap did not reproduce byte for byte')
        shutil.copyfile(rebuilt / 'BUILD-MANIFEST.json', evidence / 'BASELINE-IMMUTABLE-REPRODUCTION.json')
        require(ordinary(rebuilt / 'BUILD-MANIFEST.json') == ordinary(evidence / 'BASELINE-IMMUTABLE-REPRODUCTION.json'),
                'Baseline reproduction receipt copy differs')
        compressed = True
    baseline_rows = squash.load_records(bootstrap, ordinary(bootstrap)['sha256'])
    archive.unlink()
    return serializer, squash, baseline_rows, {'result': 'PASS', 'full_archive': expected,
        'bootstrap': ordinary(bootstrap), 'compressed_root_reproduced': compressed,
        'rootfs': manifest['files']['rootfs.squashfs']}


def verify_derivation_receipt(report, label, manifest, expected_archive, expected, files):
    source_files = manifest['files']
    baseline = {'iso_sha256': source_files['aegis-validation-x86_64-bios.iso']['sha256'],
                'rootfs_sha256': source_files['rootfs.squashfs']['sha256'],
                'initramfs_sha256': source_files['aegis-validation-initramfs.cpio.gz']['sha256'],
                'full_archive_sha256': source_files['root-staging.cpio.gz']['sha256'],
                'controller_sha256': manifest['controller_sha256']}
    require(report.get('kind') == 'qa-only-public-trust-derivative' and report.get('must_not_deploy') is True
            and report.get('private_signing_material_included') is False and report.get('baseline') == baseline
            and report.get('builder_sha256') == SOURCE_PINS['appliance/validation/derive-immutable-fixture.py']
            and report.get('files') == files, 'Frozen QA derivation receipt differs from actual bound inputs')
    changes = report.get('changes')
    require(isinstance(changes, list) and [row.get('path') for row in changes] == list(expected)
            and all(row['after_sha256'] == hashlib.sha256(expected[row['path']]).hexdigest()
                    for row in changes), 'QA receipt changed-file scope or replacement bytes differ')
    require(files['vmlinuz'] == source_files['vmlinuz'], 'QA fixture kernel differs from production baseline')
    require(isinstance(expected_archive, dict) and set(expected_archive) == {'bytes', 'sha256'},
            'An independently reconstructed candidate archive identity is required')


def iso_readback(args, directory, evidence, run, expected_files):
    with tempfile.TemporaryDirectory(prefix='aegis-qa12-iso-') as temporary:
        extracted = Path(temporary) / 'iso'
        run([args.tool_root / 'usr/bin/xorriso', '-osirrox', 'on', '-indev',
             directory / 'aegis-validation-x86_64-bios.iso', '-extract', '/', extracted],
            'base-iso-readback', timeout=180)
        files = {}
        for path in extracted.rglob('*'):
            mode = path.lstat().st_mode
            require(stat.S_ISREG(mode) or stat.S_ISDIR(mode), 'QA ISO contains an unexpected link or special entry')
            if stat.S_ISREG(mode):
                files[path.relative_to(extracted).as_posix()] = ordinary(path)
        require(set(files) == ISO_FILES, 'QA ISO file set differs from the frozen build contract')
        for name in PAYLOADS:
            require(files['boot/' + name] == expected_files[name]
                    and ordinary(directory / name) == expected_files[name], 'Actual QA ISO payload differs: ' + name)
        sums = ''.join(expected_files[name]['sha256'] + '  ' + name + '\n' for name in PAYLOADS)
        require((extracted / 'boot/SHA256SUMS').read_text() == sums, 'Actual QA ISO payload checksum list differs')
    save(evidence / 'QA-BASE-ISO-READBACK.json', {'result': 'PASS', 'files': files,
         'all_payload_bytes_verified': True, 'file_set_verified': True, 'private_signing_material_included': False})
    return files


def verify_artifacts(report, output):
    rows = report.get('derivatives')
    require(isinstance(rows, list) and [row.get('label') for row in rows] == ['base', '601', '602'],
            'All three independently derived QA images are required')
    for row in rows:
        directory = output / row['label']
        require(row.get('directory') == str(directory) and row.get('release') == release(row['label'])
                and set(row.get('files', {})) == set(PAYLOADS), 'QA derivative directory or release binding differs')
        for name in PAYLOADS:
            require(ordinary(directory / name) == row['files'][name], 'Completed QA payload changed: ' + row['label'] + '/' + name)
        require(ordinary(directory / 'aegis-validation-initramfs.cpio.gz') == row['files']['initramfs.gz']
                and ordinary(directory / 'QA-DERIVATION.json') == row.get('derivation_receipt')
                and ordinary(directory / 'immutable-root/BUILD-MANIFEST.json') == row.get('immutable_receipt'),
                'Completed QA receipt or bootstrap alias changed')
        if row['label'] == 'base':
            require(ordinary(directory / 'aegis-validation-x86_64-bios.iso') == row.get('iso'), 'Completed QA base ISO changed')
    return True


def evidence_inventory(directory):
    require(directory.is_dir() and not directory.is_symlink(), 'An ordinary QA evidence directory is required')
    files = {}
    for path in directory.rglob('*'):
        mode = path.lstat().st_mode
        require(stat.S_ISREG(mode) or stat.S_ISDIR(mode), 'Unexpected linked or special QA evidence entry')
        if stat.S_ISREG(mode):
            files[path.relative_to(directory).as_posix()] = ordinary(path)
    return files


def verify_completed(args, qa_directory, expected_composition):
    """Rebind an existing QA composition before or after a separate guest run."""
    require(re.fullmatch(r'[0-9a-f]{64}', expected_composition) is not None,
            'An explicit completed QA composition identity is required')
    qa_directory = Path(qa_directory)
    require(qa_directory.is_absolute() and qa_directory.is_dir() and not qa_directory.is_symlink(),
            'An ordinary exact QA derivative directory is required')
    qa_directory = qa_directory.resolve()
    receipt = qa_directory / 'QA12-COMPOSITION.json'
    require(ordinary(receipt)['sha256'] == expected_composition, 'QA composition identity changed')
    report = json_read(receipt)
    validator, manifest, inventory, public, bindings = baseline_inputs(args)
    require(report.get('kind') == 'aegis-engineering12-disposable-qa-composition'
            and report.get('result') == 'PASS' and report.get('must_not_deploy') is True
            and report.get('runtime_qualified') is False and report.get('guest_started') is False
            and report.get('private_signing_material_accepted_or_included') is False
            and report.get('all_bound_inputs_unchanged') is True
            and report.get('candidate_kernels_unchanged') is True and report.get('failure') is None
            and report.get('orchestrator_sha256') == ordinary(Path(__file__))['sha256']
            and report.get('bindings') == bindings,
            'A complete matching QA composition with unchanged source/image/public inputs is required')
    reproduced = report.get('baseline_reproduction', {})
    require(reproduced.get('result') == 'PASS' and reproduced.get('compressed_root_reproduced') is True
            and reproduced.get('full_archive') == manifest['files']['root-staging.cpio.gz']
            and reproduced.get('bootstrap') == manifest['files']['aegis-validation-initramfs.cpio.gz']
            and reproduced.get('rootfs') == manifest['files']['rootfs.squashfs'],
            'Byte-exact full root and bootstrap reproduction is required')
    verify_artifacts(report, qa_directory)
    require(evidence_inventory(qa_directory / 'evidence') == report.get('evidence_files'),
            'QA evidence inventory or receipt bytes changed')
    squash = validator.module('qa12_completed_bootstrap_reader', REPO / 'appliance/validation/build-squashfs-root.py')
    baseline_rows = squash.load_records(args.image_dir / 'aegis-validation-initramfs.cpio.gz',
                                       manifest['files']['aegis-validation-initramfs.cpio.gz']['sha256'])
    for row in report['derivatives']:
        label, directory = row['label'], qa_directory / row['label']
        expected = replacements(public, label)
        current = json_read(qa_directory / 'evidence' / ('qa-' + label + '-root-inventory.json'))
        delta = verify_delta(inventory, current, expected)
        require(row.get('root_delta') == delta, 'Saved QA packaged delta differs from complete inventories')
        verify_derivation_receipt(json_read(directory / 'QA-DERIVATION.json'), label, manifest,
                                  row['expected_full_archive'], expected, row['files'])
        bootstrap = squash.load_records(directory / 'initramfs.gz', row['files']['initramfs.gz']['sha256'])
        require(verify_bootstrap(baseline_rows, bootstrap, row['files']['rootfs.squashfs']['sha256'])
                == row.get('bootstrap_readback'), 'Actual QA bootstrap differs from its complete receipt')
    return report


def derive(args):
    validator, manifest, inventory, public, bindings = baseline_inputs(args)
    output = args.output.resolve()
    require(not args.output.is_symlink() and not output.exists(), 'A fresh QA derivation directory is required')
    for protected in (REPO, args.source_dir.resolve(), args.image_dir.resolve(), args.public_inputs.resolve(), args.tool_root.resolve()):
        require(output != protected and protected not in output.parents, 'QA outputs must be outside protected inputs')
    environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC',
                   'PYTHONDONTWRITEBYTECODE': '1', 'OMP_THREAD_LIMIT': '1',
                   'LD_LIBRARY_PATH': str(args.tool_root.resolve() / 'usr/lib/x86_64-linux-gnu')}
    if args.check_only:
        with tempfile.TemporaryDirectory(prefix='aegis-qa12-check-') as temporary:
            _, _, _, reproduction = full_reproduction(args, validator, manifest, Path(temporary))
        require(baseline_inputs(args)[4] == bindings, 'Bound QA inputs changed during verification')
        return {'result': 'INPUTS_VERIFIED', 'bindings': bindings, 'baseline_reproduction': reproduction,
                'candidate_image_built': False, 'guest_started': False, 'signing_key_accepted': False}
    output.mkdir(parents=True, mode=0o700)
    evidence = output / 'evidence'
    evidence.mkdir(mode=0o700)
    report = {'schema_version': 1, 'kind': 'aegis-engineering12-disposable-qa-composition',
              'result': 'INCOMPLETE', 'must_not_deploy': True, 'runtime_qualified': False,
              'guest_started': False, 'private_signing_material_accepted_or_included': False,
              'bindings': bindings, 'orchestrator_sha256': ordinary(Path(__file__))['sha256'],
              'commands': [], 'derivatives': [], 'failure': None}
    def run(command, label, timeout=600):
        command = [str(part) for part in command]
        started = time.monotonic()
        log_path = evidence / (label + '.log')
        with log_path.open('xb') as log:
            result = subprocess.run(command, cwd=REPO, env=environment, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        receipt = {'label': label, 'command': command, 'exit_code': result.returncode,
                   'seconds': round(time.monotonic() - started, 3), 'log': ordinary(log_path)}
        report['commands'].append(receipt)
        save(evidence / (label + '.command.json'), receipt)
        require(result.returncode == 0, 'QA preparation command failed: ' + label)
        print(json.dumps({'stage': label, 'result': 'PASS', 'seconds': receipt['seconds']}), flush=True)
    try:
        save(evidence / 'INPUT-BINDINGS.json', bindings)
        public_copy = evidence / 'public-inputs'
        public_copy.mkdir()
        for name, data in public['contents'].items():
            (public_copy / name).write_bytes(data)
            require(ordinary(public_copy / name) == public['files'][name], 'Public input copy differs')
        with tempfile.TemporaryDirectory(prefix='aegis-qa12-reproduction-') as temporary:
            temporary = Path(temporary)
            serializer, squash, baseline_rows, reproduced = full_reproduction(
                args, validator, manifest, temporary, run=run, evidence=evidence)
            report['baseline_reproduction'] = reproduced
            save(evidence / 'BASELINE-REPRODUCTION.json', reproduced)
            for label in ('base', '601', '602'):
                directory = output / label
                expected = replacements(public, label)
                archive = temporary / ('expected-' + label + '.cpio.gz')
                serializer.write_archive(args.image_dir.resolve() / 'root', archive, expected)
                expected_archive = ordinary(archive)
                archive.unlink()
                run(derivation_command(args, label, directory), label + '-derive', timeout=1200)
                files = {name: ordinary(directory / name) for name in PAYLOADS}
                receipt = json_read(directory / 'QA-DERIVATION.json')
                verify_derivation_receipt(receipt, label, manifest, expected_archive, expected, files)
                immutable = json_read(directory / 'immutable-root/BUILD-MANIFEST.json')
                require(immutable.get('input_initramfs_sha256') == expected_archive['sha256']
                        and immutable.get('builder_sha256') == SOURCE_PINS['appliance/validation/build-squashfs-root.py']
                        and immutable.get('mksquashfs_sha256') == ordinary(args.tool_root / 'usr/bin/mksquashfs')['sha256']
                        and immutable.get('files') == {name: files[name] for name in ('rootfs.squashfs', 'initramfs.gz')},
                        'Candidate immutable build receipt differs from independently reconstructed bytes')
                with tempfile.TemporaryDirectory(prefix='aegis-qa12-root-') as extracted:
                    current = validator.inventory_root(directory / 'rootfs.squashfs', Path(extracted) / 'root',
                        'qa-' + label, evidence, args.tool_root.resolve(), environment)
                    delta = verify_delta(inventory, current, expected)
                    for name, data in expected.items():
                        require((Path(extracted) / 'root' / name).read_bytes() == data, 'Actual public replacement bytes differ')
                    require(json_read(Path(extracted) / 'root' / RELEASE_PATH) == release(label),
                            'Actual protected QA release identity differs')
                for change in receipt['changes']:
                    require(change['before_sha256'] == inventory[change['path']]['sha256'],
                            'QA derivation before-identity differs from production inventory')
                bootstrap = squash.load_records(directory / 'initramfs.gz', files['initramfs.gz']['sha256'])
                pin = verify_bootstrap(baseline_rows, bootstrap, files['rootfs.squashfs']['sha256'])
                require(ordinary(directory / 'aegis-validation-initramfs.cpio.gz') == files['initramfs.gz'],
                        'QA bootstrap alias differs')
                save(evidence / (label + '-ROOT-DELTA.json'), delta)
                save(evidence / (label + '-BOOTSTRAP-READBACK.json'), pin)
                row = {'label': label, 'directory': str(directory), 'release': release(label),
                       'files': files, 'expected_full_archive': expected_archive,
                       'derivation_receipt': ordinary(directory / 'QA-DERIVATION.json'),
                       'immutable_receipt': ordinary(directory / 'immutable-root/BUILD-MANIFEST.json'),
                       'root_delta': delta, 'bootstrap_readback': pin}
                if label == 'base':
                    run(['bash', REPO / 'appliance/validation/build-iso.sh', args.tool_root.resolve(), directory],
                        'base-iso-build', timeout=600)
                    row['iso_file_inventory'] = iso_readback(args, directory, evidence, run, files)
                    row['iso'] = ordinary(directory / 'aegis-validation-x86_64-bios.iso')
                report['derivatives'].append(row)
                require(baseline_inputs(args)[4] == bindings, 'Qualified production or public QA input changed')
                print(json.dumps({'label': label, 'result': 'DERIVED', 'release': release(label),
                                  'rootfs_sha256': files['rootfs.squashfs']['sha256']}), flush=True)
        require(len({row['files']['rootfs.squashfs']['sha256'] for row in report['derivatives']}) == 3,
                'Independent QA root identities unexpectedly coincide')
        verify_artifacts(report, output)
        report['evidence_files'] = evidence_inventory(evidence)
        require(ordinary(Path(__file__))['sha256'] == report['orchestrator_sha256'], 'QA orchestration changed')
        report.update(result='PASS', all_bound_inputs_unchanged=True,
                      candidate_kernels_unchanged=True, native_update_results='Pending separate BIOS/UEFI lifecycle execution')
    except Exception as error:
        report['result'], report['failure'] = 'FAIL', {'type': type(error).__name__, 'message': str(error)}
        raise
    finally:
        save(output / 'QA12-COMPOSITION.json', report)
    return {'result': 'DERIVED', 'composition': str(output / 'QA12-COMPOSITION.json'),
            'composition_sha256': sha(output / 'QA12-COMPOSITION.json'), 'guest_started': False,
            'private_signing_material_accepted_or_included': False, 'runtime_qualified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('source-dir', 'image-dir', 'tool-root', 'previous-iso', 'public-inputs', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('source-manifest-sha256', 'controller-sha256', 'image-manifest-sha256'):
        parser.add_argument('--' + name, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    for value in (args.source_manifest_sha256, args.controller_sha256, args.image_manifest_sha256):
        require(re.fullmatch(r'[0-9a-f]{64}', value) is not None, 'Exact SHA256 identities are required')
    for path in (args.source_dir, args.image_dir, args.tool_root, args.previous_iso, args.public_inputs, args.output):
        require(path.is_absolute() and not path.is_symlink(), 'Explicit absolute non-symlink paths are required')
    if not args.execute and not args.check_only:
        result = {'mode': 'plan_only', 'guest_started': False, 'image_built': False,
                  'requires_complete_source_pass': True, 'source_delta_allowances': [],
                  'private_signing_material_accepted_or_included': False,
                  'baseline': str(args.image_dir), 'outputs': [str(args.output / x) for x in ('base', '601', '602')],
                  'releases': {x: release(x) for x in ('base', '601', '602')},
                  'allowed_root_changes': {'base': [TRUST_PATH], '601': [TRUST_PATH, RELEASE_PATH],
                                           '602': [TRUST_PATH, RELEASE_PATH]}}
    else:
        result = derive(args)
    print(json.dumps(result, indent=2), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
