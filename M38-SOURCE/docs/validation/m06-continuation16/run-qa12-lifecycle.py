#!/usr/bin/env python3
"""Run one separately authorized QA12 BIOS or UEFI update/restore guest.

Plan-only is the default. Exact source, production image, QA composition, public
trust and runtime inputs are rechecked before and after the unmodified frozen
lifecycle harness. The private signing seed is read only for public-key matching
and by the original packer; it is never copied or included in evidence.
"""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PREPARER = HERE / 'prepare-qa12.py'
SSH_VERIFIER = HERE / 'verify-ssh-recovery.py'
SSH_VERIFIER_SHA256 = 'f6d1aaf38013b810a1714d0e5bc730f3fb90741d139a9343b3779565fe6c1fb3'
SSH_PROOF = HERE / 'ssh-recovery/SSH-RECOVERY.json'
SSH_PROOF_SHA256 = 'b391d45ee8d5f569b9686777927f9d72ee026076a0ce2d4d9613138b26065ca9'
INVALID_KERNEL_SHA256 = '322aa067d1e4db3f788b86572d684ae98f2d3dffbec3cfca1f4ccf14f586c685'
LIFECYCLE_SHA256 = '929767b7782ac356b863c30d6c759785b62e8ae3be209eb16e012f0f5a744f17'
RESTORE_STAGES = ('after encrypted restore and controlled restart', 'after signed candidate activation',
                  'after confirmed candidate disk-only cold boot',
                  'after failed-kernel rollback to the last-good image')
RESTORE_SOURCE_STAGE = 'in the exact encrypted restore-source backup'


def require(value, message):
    if not value:
        raise RuntimeError(message)


def sha(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def signing_identity(path, public):
    """Return public metadata only; suppress all errors originating in key parsing."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    try:
        before, parent = path.lstat(), path.parent.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_mode & 0o077
                or before.st_uid != os.getuid() or before.st_nlink != 1 or not 1 <= before.st_size <= 4096
                or not stat.S_ISDIR(parent.st_mode) or stat.S_IMODE(parent.st_mode) != 0o700
                or parent.st_uid != os.getuid()):
            raise ValueError('private authority')
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate field')
                result[key] = value
            return result
        with path.open('rb') as stream:
            data = stream.read(4097)
        value = json.loads(data, object_pairs_hook=unique)
        if (len(data) > 4096 or not isinstance(value, dict)
                or set(value) != {'algorithm', 'key_id', 'private_seed_hex'}
                or value['algorithm'] != 'Ed25519' or value['key_id'] != public['id']
                or not isinstance(value['private_seed_hex'], str)
                or re.fullmatch(r'[0-9a-f]{64}', value['private_seed_hex']) is None):
            raise ValueError('private schema')
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(value['private_seed_hex']))
        derived = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if derived.hex() != public['public_key_hex'] or public['revoked'] is not False:
            raise ValueError('public authority mismatch')
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_mode, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns):
            raise ValueError('private input changed')
        return {'key_id': public['id'], 'public_key_sha256': hashlib.sha256(derived).hexdigest(),
                'private_file_permissions_verified': True, 'matches_pinned_public_trust': True,
                'private_material_logged_or_copied': False}
    except Exception:
        raise RuntimeError('The protected signing key does not match the selected disposable public trust') from None


def ssh_inputs(args, prep):
    require(prep.ordinary(SSH_VERIFIER)['sha256'] == SSH_VERIFIER_SHA256
            and prep.ordinary(SSH_PROOF)['sha256'] == SSH_PROOF_SHA256, 'Reviewed SSH recovery binding changed')
    verifier = load(SSH_VERIFIER, 'qa12_ssh_recovery_guard')
    proof = prep.json_read(SSH_PROOF)
    root, library = args.ssh_client_root.resolve(), args.ssh_library_root.resolve()
    require(proof.get('result') == 'PASS' and str(root) == proof['ssh_client_root']
            and str(library) == proof['ssh_library_root'], 'Selected SSH roots differ from exact recovery evidence')
    inventory_path = Path(proof['extraction_inventory']['path'])
    require(prep.ordinary(inventory_path) == {k: proof['extraction_inventory'][k] for k in ('bytes', 'sha256')},
            'Complete recovered SSH inventory receipt changed')
    expected = {row['path']: row for row in prep.json_read(inventory_path)}
    require(verifier.tree_inventory(root) == expected, 'Complete current SSH extraction differs from its pinned packages')
    require(prep.ordinary(verifier.DNS_MANIFEST)['sha256'] == verifier.DNS_MANIFEST_SHA256,
            'Historical SSH library closure manifest changed')
    expected_library = sorted([row for row in prep.json_read(verifier.DNS_MANIFEST)['inputs']
                               if row['path'].startswith('dnssec-engines/')], key=lambda row: row['path'])
    actual_library = []
    for name, item in verifier.tree_inventory(library).items():
        if item['kind'] == 'directory':
            continue
        row = dict(item, path='dnssec-engines/' + name)
        if row['kind'] == 'symlink':
            row.pop('mode')
        actual_library.append(row)
    require(len(expected_library) == 1660 and sorted(actual_library, key=lambda row: row['path']) == expected_library,
            'Complete current SSH library tree differs from its signed recovered closure')
    helper = load(REPO / 'appliance/validation/restore-extension-fixture.py', 'qa12_exact_restore_ssh')
    pinned = helper.PinnedSsh(root, library)
    resolved = {name: {'path': str(path), **prep.ordinary(path)} for name, path in pinned.paths.items()}
    require(resolved == proof['pinned_loader_list_closure'], 'Actual SSH loader resolution changed')
    return {'recovery_receipt_sha256': SSH_PROOF_SHA256, 'extracted_records': len(expected),
            'library_records': len(expected_library), 'resolved_inputs': resolved}


def runtime_inputs(args, prep):
    optical = load(prep.OPTICAL, 'qa12_reviewed_runtime_tool_guard')
    paths = optical.runtime_tool_paths(args)
    result = {}
    for name, path in paths.items():
        resolved = path.resolve(strict=True)
        result[name] = {'path': str(path), 'resolved': str(resolved), **prep.ordinary(resolved)}
        if path.is_symlink():
            result[name]['symlink_target'] = os.readlink(path)
    return result


def lifecycle_command(args):
    qa = args.qa_dir.resolve()
    return [sys.executable, '-B', str(REPO / 'appliance/validation/update-lifecycle-check.py'),
            '--tool-root', str(args.tool_root.resolve()), '--image-dir', str(qa / 'base'),
            '--rootfs', str(qa / 'base/rootfs.squashfs'),
            '--valid-candidate-dir', str(qa / '601'), '--invalid-candidate-dir', str(qa / '602'),
            '--memory-mib', '4096', '--signing-key', str(args.signing_key.resolve()),
            '--firmware', args.firmware, '--verify-extension-restore',
            '--ssh-client-root', str(args.ssh_client_root.resolve()),
            '--ssh-library-root', str(args.ssh_library_root.resolve()),
            '--report-prefix', 'qa12-update-lifecycle', '--output', str(args.output.resolve() / 'native')]


def mandatory_core_checks():
    path = REPO / 'appliance/validation/update-lifecycle-check.py'
    require(not path.is_symlink() and sha(path) == LIFECYCLE_SHA256, 'Frozen lifecycle assertion inventory changed')
    labels = [node.args[1].value for node in ast.walk(ast.parse(path.read_text()))
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'check'
              and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
              and isinstance(node.args[1].value, str)]
    require(len(labels) == 34 and len(set(labels)) == 34,
            'Complete generation4 lifecycle core assertion inventory differs')
    return set(labels)


def credential_receipt(receipt):
    required = {'archive_sha256', 'archive_bytes', 'authenticated_decryption', 'entry_digest_verified',
                'reference', 'state', 'credential_revision', 'exact_expected_state_verified',
                'credential_value_in_receipt'}
    require(isinstance(receipt, dict) and set(receipt) == required
            and isinstance(receipt['archive_sha256'], str)
            and re.fullmatch(r'[0-9a-f]{64}', receipt['archive_sha256']) is not None
            and type(receipt['archive_bytes']) is int and 58 <= receipt['archive_bytes'] <= 16 * 1024 * 1024
            and receipt['authenticated_decryption'] is True and receipt['entry_digest_verified'] is True
            and receipt['reference'] == 'AEGIS_QA_RESTORE_TOKEN' and receipt['state'] == 'stored'
            and type(receipt['credential_revision']) is int and 0 < receipt['credential_revision'] < 2**64
            and receipt['exact_expected_state_verified'] is True and receipt['credential_value_in_receipt'] is False,
            'Actual authenticated exact stored-credential evidence is missing or malformed')
    return receipt['credential_revision']


def validate_native(report, composition, firmware):
    by_label = {row['label']: row for row in composition['derivatives']}
    base = by_label['base']
    require(report.get('firmware') == firmware and report.get('failure') is None
            and report.get('input_artifacts_unchanged') is True
            and report.get('baseline_identity') == base['release']
            and report.get('iso_sha256') == base['iso']['sha256']
            and report.get('baseline_kernel_sha256') == base['files']['vmlinuz']['sha256']
            and report.get('baseline_initramfs_sha256') == base['files']['initramfs.gz']['sha256']
            and report.get('memory_mib') == 4096 and report.get('serial_device') is False
            and report.get('private_credentials_in_report') is False
            and report.get('temporary_disks_and_screenshots_removed') is True
            and isinstance(report.get('checks'), list) and report.get('passed') == len(report['checks'])
            and report['passed'] > 0 and all(row.get('result') == 'PASS' for row in report['checks']),
            'The exact original lifecycle run did not complete all recorded checks successfully')
    labels = [row.get('test') for row in report['checks']]
    require(all(labels.count(label) == 1 for label in mandatory_core_checks()),
            'A mandatory original generation4 lifecycle assertion was omitted or duplicated')
    launches = report.get('vm_process_diagnostics')
    require(isinstance(launches, list) and len(launches) == 3
            and all(isinstance(row, dict) and row.get('launch') == {
                'ordinal': index + 1, 'boot_source': source,
                'no_reboot_flag': False, 'no_shutdown_flag': False}
                for index, (row, source) in enumerate(zip(launches, ('optical', 'disk', 'disk')))),
            'The original optical installation and two distinct disk-only QEMU launches are required')
    candidates = report.get('candidate_fixtures', {})
    require(set(candidates) == {'601', '602'}, 'Both signed candidate attempts are required')
    for label, row in candidates.items():
        expected = by_label[label]
        require(row.get('release_identity') == expected['release'] and row.get('minimum_source_sequence') == 600
                and row.get('initramfs_sha256') == expected['files']['initramfs.gz']['sha256']
                and row.get('rootfs_sha256') == expected['files']['rootfs.squashfs']['sha256']
                and row.get('kernel_sha256') == (INVALID_KERNEL_SHA256 if label == '602' else expected['files']['vmlinuz']['sha256'])
                and row.get('fault') == ('invalid kernel' if label == '602' else None),
                'Signed candidate identity or intended kernel fault differs')
    extension = report.get('extension_restore', {})
    observations = extension.get('observations')
    credentials = extension.get('provider_credential_observations')
    require(extension.get('requested') is True
            and extension.get('private_keys_logged_or_retained') is False
            and extension.get('provider_secret_value_provisioned_or_verified') is True
            and extension.get('provider_plaintext_written_or_logged') is False
            and isinstance(observations, list) and isinstance(credentials, list),
            'The required actual extension and credential restore/cold/rollback observations are incomplete')
    revisions = set()
    for stage in (*RESTORE_STAGES, RESTORE_SOURCE_STAGE):
        matching = [row for row in credentials if isinstance(row, dict) and row.get('stage') == stage]
        require(len(matching) == 1, 'A unique authenticated credential observation is required at every restore stage')
        receipt = {key: value for key, value in matching[0].items() if key != 'stage'}
        revisions.add(credential_receipt(receipt))
        if stage in RESTORE_STAGES:
            native = [row for row in observations if isinstance(row, dict) and row.get('stage') == stage]
            require(len(native) == 1 and native[0].get('provider_credential') == receipt,
                    'Native extension and exact encrypted credential evidence disagree')
    require(len(revisions) == 1, 'Restored credential revision changed across update, cold boot or rollback')
    return True


def run(args):
    require(not PREPARER.is_symlink() and sha(PREPARER) == args.qa_builder_sha256,
            'Explicitly reviewed QA preparer identity differs')
    prep = load(PREPARER, 'qa12_bound_composition_guard')
    composition = prep.verify_completed(args, args.qa_dir, args.qa_composition_sha256)
    public = prep.public_inputs(args.public_inputs)['trust']['keys'][0]
    output = args.output.resolve()
    require(not output.exists() and not args.output.is_symlink(), 'A fresh lifecycle evidence directory is required')
    for protected in (REPO, args.source_dir, args.image_dir, args.qa_dir, args.tool_root,
                      args.public_inputs, args.signing_key.parent, args.ssh_client_root, args.ssh_library_root):
        require(output != protected.resolve() and protected.resolve() not in output.parents,
                'Lifecycle results must remain outside protected inputs and the private key directory')
    key = signing_identity(args.signing_key, public)
    ssh = ssh_inputs(args, prep)
    tools = runtime_inputs(args, prep)
    before = {'qa_composition_sha256': args.qa_composition_sha256, 'qa_builder_sha256': args.qa_builder_sha256,
              'source_image_bindings': composition['bindings'], 'signer_public_metadata': key,
              'ssh_inputs': ssh, 'runtime_inputs': tools, 'wrapper_sha256': sha(Path(__file__))}
    if args.check_only:
        return {'result': 'INPUTS_VERIFIED', 'guest_started': False, 'firmware': args.firmware, 'bindings': before}
    output.mkdir(parents=True, mode=0o700)
    report = {'schema_version': 1, 'kind': 'qa12-bound-native-update-restore', 'result': 'INCOMPLETE',
              'firmware': args.firmware, 'bindings': before, 'guest_started': False,
              'private_signing_material_logged_or_copied': False, 'failure': None}
    prep.save(output / 'INPUT-BINDINGS.json', before)
    command = lifecycle_command(args)
    public_command = list(command)
    public_command[public_command.index('--signing-key') + 1] = '<private-signing-key>'
    report['command'] = public_command
    started = time.monotonic()
    try:
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', LC_ALL='C', TZ='UTC', OMP_THREAD_LIMIT='1')
        report['guest_launch_requested'] = True
        report['guest_started'] = None
        with (output / 'lifecycle.log').open('xb') as log:
            result = subprocess.run(command, cwd=REPO, env=environment, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT)
        report['exit_code'] = result.returncode
        report['lifecycle_log'] = prep.ordinary(output / 'lifecycle.log')
        original = output / 'native' / ('qa12-update-lifecycle-' + args.firmware + '.json')
        report['native_report'] = prep.ordinary(original)
        native = prep.json_read(original)
        report['guest_started'] = bool(native.get('vm_process_diagnostics'))
        require(result.returncode == 0, 'Original lifecycle harness failed; retain its complete native evidence')
        validate_native(native, composition, args.firmware)
        require(prep.verify_completed(args, args.qa_dir, args.qa_composition_sha256) == composition
                and signing_identity(args.signing_key, public) == key and ssh_inputs(args, prep) == ssh
                and runtime_inputs(args, prep) == tools and sha(Path(__file__)) == before['wrapper_sha256'],
                'Bound lifecycle inputs changed during native execution')
        report.update(result='PASS', all_bound_inputs_unchanged=True, original_harness_unchanged=True,
                      original_checks=native['passed'], native_extension_restore_verified=True,
                      native_stored_provider_restore_verified=True, native_removed_marker_restore_claimed=False)
    except Exception as error:
        report.update(result='FAIL', failure={'type': type(error).__name__})
        raise
    finally:
        report['elapsed_seconds'] = round(time.monotonic() - started, 3)
        prep.save(output / 'QA12-LIFECYCLE-RESULT.json', report)
    return {'result': 'PASS', 'firmware': args.firmware, 'report': str(output / 'QA12-LIFECYCLE-RESULT.json'),
            'report_sha256': sha(output / 'QA12-LIFECYCLE-RESULT.json'), 'original_checks': native['passed']}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('source-dir', 'image-dir', 'tool-root', 'previous-iso', 'public-inputs', 'qa-dir',
                 'ssh-client-root', 'ssh-library-root', 'signing-key', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('source-manifest-sha256', 'controller-sha256', 'image-manifest-sha256',
                 'qa-composition-sha256', 'qa-builder-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--firmware', choices=('bios', 'uefi'), required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            require(value.is_absolute() and not value.is_symlink(), 'Absolute non-symlink selected paths are required')
        elif name.endswith('_sha256'):
            require(re.fullmatch(r'[0-9a-f]{64}', value) is not None, 'Explicit SHA256 identities are required')
    if not args.execute and not args.check_only:
        result = {'mode': 'plan_only', 'guest_started': False, 'private_signing_key_read': False,
                  'firmware': args.firmware, 'memory_mib': 4096, 'simultaneous_guests': 1,
                  'requires_complete_source_pass': True, 'requires_exact_qa_composition': True,
                  'verify_extension_restore': True, 'source_delta_allowances': []}
    else:
        result = run(args)
    print(json.dumps(result, indent=2), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
