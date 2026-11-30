#!/usr/bin/env python3
"""Inert QA12 lifecycle controls; no guests, builders or actual signing keys.

Signing tests create temporary, disposable Ed25519 keys. Native report fixtures
use the original frozen harness's actual result, launch and credential schemas.
Workflow tests stub the previously qualified composition/SSH/runtime boundaries
and replace subprocess execution with a fixture writer. These tiny fixtures are
never represented as qualified source trees, images or real native evidence.
"""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('inert_qa12_lifecycle', HERE / 'run-qa12-lifecycle.py')
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)

SIGNING_ERROR = 'The protected signing key does not match the selected disposable public trust'


def encoded(value):
    return (json.dumps(value, indent=2) + '\n').encode()


def identity(path):
    data = path.read_bytes()
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def synthetic_signing(root):
    """Generate only test material, without locating any workspace signing key."""
    directory = root / 'synthetic-private-authority'
    directory.mkdir(mode=0o700)
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    public_bytes = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    public = {'id': 'inert-disposable-signing-authority', 'public_key_hex': public_bytes.hex(), 'revoked': False}
    value = {'algorithm': 'Ed25519', 'key_id': public['id'], 'private_seed_hex': seed}
    path = directory / 'synthetic-signing-key.json'
    path.write_bytes(encoded(value)); path.chmod(0o600)
    return path, public, value


def arguments(root):
    return SimpleNamespace(source_dir=root / 'qualified-source', image_dir=root / 'production-image',
        tool_root=root / 'runtime-tools', previous_iso=root / 'historical.iso', public_inputs=root / 'public',
        qa_dir=root / 'qa-composition', ssh_client_root=root / 'ssh-client', ssh_library_root=root / 'ssh-libraries',
        signing_key=root / 'synthetic-private-authority/synthetic-signing-key.json',
        output=root / 'new-lifecycle-output', source_manifest_sha256='1' * 64, controller_sha256='2' * 64,
        image_manifest_sha256='3' * 64, qa_composition_sha256='4' * 64,
        qa_builder_sha256=qa.sha(qa.PREPARER), firmware='bios', check_only=False, execute=True)


def cli_arguments(args):
    flags = ('source_dir', 'image_dir', 'tool_root', 'previous_iso', 'public_inputs', 'qa_dir',
             'ssh_client_root', 'ssh_library_root', 'signing_key', 'output',
             'source_manifest_sha256', 'controller_sha256', 'image_manifest_sha256',
             'qa_composition_sha256', 'qa_builder_sha256', 'firmware')
    return ['run-qa12-lifecycle.py', *[part for name in flags
            for part in ('--' + name.replace('_', '-'), str(getattr(args, name)))]]


def composition_fixture():
    rows = []
    for index, label in enumerate(('base', '601', '602')):
        release = {'schema_version': 1, 'product': 'aegis-network-os', 'architecture': 'x86_64',
                   'version': '0.6.0-engineering12' + ('' if label == 'base' else '-lifecycle.' + label),
                   'sequence': 600 if label == 'base' else int(label), 'state_schema': 4}
        row = {'label': label, 'release': release,
               'files': {name: {'bytes': 128 + index, 'sha256': hashlib.sha256((label + name).encode()).hexdigest()}
                         for name in ('vmlinuz', 'initramfs.gz', 'rootfs.squashfs')}}
        # Every QA derivative inherits the same production kernel.
        row['files']['vmlinuz'] = {'bytes': 123, 'sha256': hashlib.sha256(b'inert-shared-kernel').hexdigest()}
        if label == 'base':
            row['iso'] = {'bytes': 1024, 'sha256': hashlib.sha256(b'inert-qa-iso').hexdigest()}
        rows.append(row)
    return {'result': 'PASS', 'bindings': {'inert_complete_source_image_gate': True}, 'derivatives': rows}


def receipt(stage, revision=2):
    return {'archive_sha256': hashlib.sha256(('inert-encrypted-archive-' + stage).encode()).hexdigest(),
            'archive_bytes': 1024, 'authenticated_decryption': True, 'entry_digest_verified': True,
            'reference': 'AEGIS_QA_RESTORE_TOKEN', 'state': 'stored', 'credential_revision': revision,
            'exact_expected_state_verified': True, 'credential_value_in_receipt': False}


def native_fixture(composition, firmware='bios'):
    by_label = {row['label']: row for row in composition['derivatives']}
    base = by_label['base']
    checks = [{'test': label, 'result': 'PASS', 'elapsed_seconds': 1.0}
              for label in sorted(qa.mandatory_core_checks())]
    # The extension helper appends dynamic checks in addition to the 34 literal
    # core assertions; their presence must not reject the real report format.
    checks.append({'test': 'Inert representative dynamic extension check', 'result': 'PASS', 'elapsed_seconds': 2.0})
    report = {'firmware': firmware, 'failure': None, 'input_artifacts_unchanged': True,
              'baseline_identity': copy.deepcopy(base['release']), 'iso_sha256': base['iso']['sha256'],
              'baseline_kernel_sha256': base['files']['vmlinuz']['sha256'],
              'baseline_initramfs_sha256': base['files']['initramfs.gz']['sha256'],
              'memory_mib': 4096, 'serial_device': False, 'private_credentials_in_report': False,
              'temporary_disks_and_screenshots_removed': True, 'passed': len(checks), 'checks': checks,
              'candidate_fixtures': {}, 'vm_process_diagnostics': [
                  {'launch': {'ordinal': index, 'boot_source': source,
                              'no_reboot_flag': False, 'no_shutdown_flag': False},
                   'exit_code_before_cleanup': None, 'exit_code_after_cleanup': 0,
                   'harness_stop_requested': True, 'harness_stop_reason': 'inert fixture',
                   'stderr_tail': '', 'stderr_retention_limit_bytes': 16384,
                   'stderr_bytes_read': 0, 'stderr_tail_truncated': False}
                  for index, source in enumerate(('optical', 'disk', 'disk'), 1)]}
    for label in ('601', '602'):
        candidate = by_label[label]
        report['candidate_fixtures'][label] = {
            'release_identity': copy.deepcopy(candidate['release']), 'minimum_source_sequence': 600,
            'bundle_sha256': hashlib.sha256(('inert-bundle-' + label).encode()).hexdigest(), 'bytes': 4096,
            'kernel_sha256': qa.INVALID_KERNEL_SHA256 if label == '602' else candidate['files']['vmlinuz']['sha256'],
            'initramfs_sha256': candidate['files']['initramfs.gz']['sha256'],
            'rootfs_sha256': candidate['files']['rootfs.squashfs']['sha256'],
            'fault': 'invalid kernel' if label == '602' else None}
    report['extension_restore'] = {'requested': True, 'private_keys_logged_or_retained': False,
        'provider_secret_value_provisioned_or_verified': True, 'provider_plaintext_written_or_logged': False,
        'observations': [{'stage': stage, 'provider_credential': receipt(stage), 'ssh_login': True}
                         for stage in qa.RESTORE_STAGES],
        'provider_credential_observations': [{'stage': stage, **receipt(stage)}
            for stage in (*qa.RESTORE_STAGES, qa.RESTORE_SOURCE_STAGE)]}
    return report


def runtime_fixture(root):
    path, public, private = synthetic_signing(root)
    args = arguments(root); args.signing_key = path
    composition = composition_fixture()
    def save(destination, value):
        destination.write_bytes(encoded(value))
    prep = SimpleNamespace(verify_completed=Mock(return_value=copy.deepcopy(composition)),
        public_inputs=Mock(return_value={'trust': {'keys': [public]}}), save=Mock(side_effect=save),
        ordinary=Mock(side_effect=identity), json_read=Mock(side_effect=lambda p: json.loads(p.read_bytes())))
    ssh = {'inert_verified_complete_ssh_closure': True}
    tools = {'inert_verified_runtime_tools': True}
    return args, composition, prep, public, private, ssh, tools


@contextlib.contextmanager
def inert_runtime(prep, ssh, tools):
    with patch.object(qa, 'load', return_value=prep) as loader, \
            patch.object(qa, 'ssh_inputs', return_value=copy.deepcopy(ssh)) as ssh_guard, \
            patch.object(qa, 'runtime_inputs', return_value=copy.deepcopy(tools)) as runtime_guard, \
            patch.object(qa.subprocess, 'run', side_effect=AssertionError('Native execution is forbidden in inert tests')) as process:
        yield loader, ssh_guard, runtime_guard, process


def fixture_process(args, report, returncode=0):
    def write_report(command, **kwargs):
        # This callback only writes ordinary tiny synthetic JSON. It never
        # executes command, interprets a shell, or invokes an image tool.
        directory = args.output / 'native'; directory.mkdir()
        (directory / ('qa12-update-lifecycle-' + args.firmware + '.json')).write_bytes(encoded(report))
        kwargs['stdout'].write(b'inert native-report writer; no guest was launched\n')
        return SimpleNamespace(returncode=returncode)
    return write_report


class QA12LifecycleTests(unittest.TestCase):
    def test_original_core_inventory_matches_actual_frozen_harness(self):
        source = qa.REPO / 'appliance/validation/update-lifecycle-check.py'
        self.assertEqual(qa.sha(source), qa.LIFECYCLE_SHA256)
        calls = [node for node in ast.walk(ast.parse(source.read_text()))
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'check'
                 and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)
                 and isinstance(node.args[1].value, str)]
        self.assertEqual(len(calls), 34)
        self.assertEqual(qa.mandatory_core_checks(), {node.args[1].value for node in calls})
        self.assertEqual(hashlib.sha256(b'AEGIS intentional signed invalid-kernel fault fixture\n').hexdigest(),
                         qa.INVALID_KERNEL_SHA256)
        with patch.object(qa, 'LIFECYCLE_SHA256', '0' * 64):
            with self.assertRaisesRegex(RuntimeError, 'assertion inventory changed'):
                qa.mandatory_core_checks()

    def test_valid_native_result_schema_accepts_both_firmware_profiles(self):
        composition = composition_fixture()
        for firmware in ('bios', 'uefi'):
            with self.subTest(firmware=firmware):
                report = native_fixture(composition, firmware)
                before = encoded(report)
                self.assertTrue(qa.validate_native(report, composition, firmware))
                self.assertEqual(encoded(report), before)
                self.assertTrue(all(row['result'] == 'PASS' for row in report['checks']))

    def test_native_incomplete_assertions_refuse_even_with_resealed_counts(self):
        composition = composition_fixture()
        for mutation in ('drop', 'duplicate', 'rename', 'legacy_pass_key', 'failed', 'empty', 'count'):
            with self.subTest(mutation=mutation):
                report = native_fixture(composition)
                if mutation == 'drop': report['checks'].pop(0)
                elif mutation == 'duplicate': report['checks'].append(copy.deepcopy(report['checks'][0]))
                elif mutation == 'rename': report['checks'][0]['test'] = 'replacement assertion'
                elif mutation == 'legacy_pass_key':
                    report['checks'][0].pop('result'); report['checks'][0]['passed'] = True
                elif mutation == 'failed': report['checks'][0]['result'] = 'FAIL'
                elif mutation == 'empty': report['checks'] = []
                report['passed'] = len(report['checks']) + (1 if mutation == 'count' else 0)
                with self.assertRaises(RuntimeError):
                    qa.validate_native(report, composition, 'bios')

    def test_native_source_image_privacy_and_resource_mismatches_refuse(self):
        composition = composition_fixture()
        mutations = {'firmware': 'uefi', 'failure': 'inert failure', 'input_artifacts_unchanged': False,
            'baseline_identity': {'sequence': 599}, 'iso_sha256': '0' * 64,
            'baseline_kernel_sha256': '0' * 64, 'baseline_initramfs_sha256': '0' * 64,
            'memory_mib': 2048, 'serial_device': True, 'private_credentials_in_report': True,
            'temporary_disks_and_screenshots_removed': False}
        for key, value in mutations.items():
            with self.subTest(field=key):
                report = native_fixture(composition); report[key] = value
                with self.assertRaises(RuntimeError):
                    qa.validate_native(report, composition, 'bios')

    def test_candidate_receipts_require_both_exact_releases_and_intended_602_kernel(self):
        composition = composition_fixture()
        for label in ('601', '602'):
            mutations = {'release_identity': {'sequence': 999}, 'minimum_source_sequence': 599,
                         'initramfs_sha256': '0' * 64, 'rootfs_sha256': '0' * 64,
                         'kernel_sha256': '0' * 64, 'fault': 'unintended fault'}
            for key, value in mutations.items():
                with self.subTest(candidate=label, field=key):
                    report = native_fixture(composition); report['candidate_fixtures'][label][key] = value
                    with self.assertRaisesRegex(RuntimeError, 'candidate identity'):
                        qa.validate_native(report, composition, 'bios')
            report = native_fixture(composition); del report['candidate_fixtures'][label]
            with self.assertRaisesRegex(RuntimeError, 'Both signed candidate'):
                qa.validate_native(report, composition, 'bios')
        report = native_fixture(composition)
        report['candidate_fixtures']['602']['kernel_sha256'] = composition['derivatives'][2]['files']['vmlinuz']['sha256']
        with self.assertRaisesRegex(RuntimeError, 'candidate identity'):
            qa.validate_native(report, composition, 'bios')

    def test_vm_receipt_requires_real_optical_and_two_disk_launch_identities(self):
        composition = composition_fixture()
        for mutation in ('missing', 'empty', 'extra', 'source', 'ordinal', 'no_reboot', 'no_shutdown'):
            with self.subTest(mutation=mutation):
                report = native_fixture(composition)
                if mutation == 'missing': del report['vm_process_diagnostics']
                elif mutation == 'empty': report['vm_process_diagnostics'] = []
                elif mutation == 'extra': report['vm_process_diagnostics'].append(copy.deepcopy(report['vm_process_diagnostics'][-1]))
                else:
                    launch = report['vm_process_diagnostics'][2]['launch']
                    if mutation == 'source': launch['boot_source'] = 'optical'
                    elif mutation == 'ordinal': launch['ordinal'] = 2
                    elif mutation == 'no_reboot': launch['no_reboot_flag'] = True
                    elif mutation == 'no_shutdown': launch['no_shutdown_flag'] = True
                with self.assertRaises(RuntimeError):
                    qa.validate_native(report, composition, 'bios')

    def test_credential_receipts_require_authenticated_exact_stored_values(self):
        good = receipt('inert')
        self.assertEqual(qa.credential_receipt(good), 2)
        changes = {'archive_sha256': 'invalid', 'archive_bytes': True, 'authenticated_decryption': False,
                   'entry_digest_verified': False, 'reference': 'OTHER_REFERENCE', 'state': 'removed',
                   'credential_revision': True, 'exact_expected_state_verified': False,
                   'credential_value_in_receipt': True}
        for key, value in changes.items():
            with self.subTest(field=key):
                changed = dict(good, **{key: value})
                with self.assertRaisesRegex(RuntimeError, 'stored-credential evidence'):
                    qa.credential_receipt(changed)
                changed = dict(good); del changed[key]
                with self.assertRaises(RuntimeError): qa.credential_receipt(changed)
        for key, values in {'archive_bytes': [0, 57, 16 * 1024 * 1024 + 1],
                            'credential_revision': [0, -1, 2**64]}.items():
            for value in values:
                with self.assertRaises(RuntimeError): qa.credential_receipt(dict(good, **{key: value}))
        with self.assertRaises(RuntimeError): qa.credential_receipt(dict(good, secret_value='inert forbidden field'))
        with self.assertRaises(RuntimeError): qa.credential_receipt(None)

    def test_every_restore_stage_requires_unique_matching_credential_observations(self):
        composition = composition_fixture()
        for stage in (*qa.RESTORE_STAGES, qa.RESTORE_SOURCE_STAGE):
            for mutation in ('missing', 'duplicate', 'wrong_state', 'changed_revision'):
                with self.subTest(stage=stage, mutation=mutation):
                    report = native_fixture(composition); extension = report['extension_restore']
                    rows = extension['provider_credential_observations']
                    chosen = next(row for row in rows if row['stage'] == stage)
                    if mutation == 'missing': rows.remove(chosen)
                    elif mutation == 'duplicate': rows.append(copy.deepcopy(chosen))
                    else:
                        chosen['state' if mutation == 'wrong_state' else 'credential_revision'] = 'removed' if mutation == 'wrong_state' else 3
                        # Reseal the parallel extension receipt too: a joint
                        # mutation still fails state/revision consistency.
                        for row in extension['observations']:
                            if row['stage'] == stage:
                                row['provider_credential'] = {k: v for k, v in chosen.items() if k != 'stage'}
                    with self.assertRaises(RuntimeError): qa.validate_native(report, composition, 'bios')
        for stage in qa.RESTORE_STAGES:
            for mutation in ('missing', 'duplicate', 'different_archive', 'receipt_removed'):
                with self.subTest(stage=stage, native_mutation=mutation):
                    report = native_fixture(composition); observations = report['extension_restore']['observations']
                    chosen = next(row for row in observations if row['stage'] == stage)
                    if mutation == 'missing': observations.remove(chosen)
                    elif mutation == 'duplicate': observations.append(copy.deepcopy(chosen))
                    elif mutation == 'different_archive': chosen['provider_credential']['archive_sha256'] = '0' * 64
                    else: del chosen['provider_credential']
                    with self.assertRaises(RuntimeError): qa.validate_native(report, composition, 'bios')

    def test_aggregate_flags_or_stage_only_rows_cannot_replace_actual_exports(self):
        composition = composition_fixture()
        for mutation in ('credentials_removed', 'stage_only', 'requested', 'private_keys', 'provider_flag', 'plaintext'):
            with self.subTest(mutation=mutation):
                report = native_fixture(composition); extension = report['extension_restore']
                if mutation == 'credentials_removed': del extension['provider_credential_observations']
                elif mutation == 'stage_only':
                    extension['observations'] = [{'stage': stage} for stage in qa.RESTORE_STAGES]
                    extension['provider_credential_observations'] = [{'stage': stage} for stage in (*qa.RESTORE_STAGES, qa.RESTORE_SOURCE_STAGE)]
                elif mutation == 'requested': extension['requested'] = False
                elif mutation == 'private_keys': extension['private_keys_logged_or_retained'] = True
                elif mutation == 'provider_flag': extension['provider_secret_value_provisioned_or_verified'] = False
                else: extension['provider_plaintext_written_or_logged'] = True
                with self.assertRaises(RuntimeError): qa.validate_native(report, composition, 'bios')

    def test_ephemeral_private_key_returns_only_public_metadata(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-signing-') as directory:
            path, public, private = synthetic_signing(Path(directory))
            before = identity(path)
            result = qa.signing_identity(path, public)
            self.assertEqual(set(result), {'key_id', 'public_key_sha256', 'private_file_permissions_verified',
                                          'matches_pinned_public_trust', 'private_material_logged_or_copied'})
            self.assertEqual(result['public_key_sha256'], hashlib.sha256(bytes.fromhex(public['public_key_hex'])).hexdigest())
            self.assertTrue(result['private_file_permissions_verified'])
            self.assertTrue(result['matches_pinned_public_trust'])
            self.assertFalse(result['private_material_logged_or_copied'])
            self.assertFalse(private['private_seed_hex'] in json.dumps(result), 'Private material appeared in public metadata')
            self.assertEqual(identity(path), before)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_private_authority_permissions_ownership_links_and_bounds_refuse(self):
        cases = ('file_mode', 'parent_mode', 'owner', 'hardlink', 'file_symlink', 'parent_symlink', 'empty', 'oversize')
        for mutation in cases:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-key-refusal-') as directory:
                root = Path(directory); path, public, _ = synthetic_signing(root)
                if mutation == 'file_mode': path.chmod(0o640)
                elif mutation == 'parent_mode': path.parent.chmod(0o750)
                elif mutation == 'hardlink': os.link(path, path.parent / 'extra-link')
                elif mutation == 'file_symlink':
                    link = path.parent / 'key-link'; link.symlink_to(path); path = link
                elif mutation == 'parent_symlink':
                    link = root / 'linked-parent'; link.symlink_to(path.parent, target_is_directory=True); path = link / path.name
                elif mutation == 'empty': path.write_bytes(b'')
                elif mutation == 'oversize': path.write_bytes(b'x' * 4097)
                with contextlib.ExitStack() as stack:
                    if mutation == 'owner': stack.enter_context(patch.object(qa.os, 'getuid', return_value=os.getuid() + 1))
                    with self.assertRaisesRegex(RuntimeError, '^' + SIGNING_ERROR + '$'):
                        qa.signing_identity(path, public)

    def test_private_schema_public_mismatch_and_parse_errors_are_suppressed(self):
        cases = ('wrong_public', 'revoked', 'wrong_id', 'extra_field', 'bad_seed', 'duplicate', 'invalid_json', 'missing')
        for mutation in cases:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-key-schema-') as directory:
                path, public, private = synthetic_signing(Path(directory))
                if mutation == 'wrong_public': public['public_key_hex'] = '0' * 64
                elif mutation == 'revoked': public['revoked'] = True
                elif mutation == 'wrong_id': private['key_id'] = 'wrong-disposable-authority'
                elif mutation == 'extra_field': private['public_key_hex'] = public['public_key_hex']
                elif mutation == 'bad_seed': private['private_seed_hex'] = 'SYNTHETIC_PRIVATE_PARSE_MARKER'
                if mutation == 'duplicate':
                    path.write_text('{"algorithm":"Ed25519","algorithm":"Ed25519","private_seed_hex":"SYNTHETIC_PRIVATE_PARSE_MARKER"}')
                elif mutation == 'invalid_json': path.write_text('SYNTHETIC_PRIVATE_PARSE_MARKER not json')
                elif mutation == 'missing': path.unlink()
                else: path.write_bytes(encoded(private))
                with self.assertRaises(RuntimeError) as raised:
                    qa.signing_identity(path, public)
                self.assertEqual(str(raised.exception), SIGNING_ERROR)
                self.assertTrue(raised.exception.__suppress_context__)
                self.assertIsNone(raised.exception.__cause__)
                self.assertFalse('SYNTHETIC_PRIVATE_PARSE_MARKER' in str(raised.exception))
                self.assertFalse(str(path) in str(raised.exception))

    def test_exact_original_command_covers_both_firmware_profiles_without_vcpu_override(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-command-') as directory:
            args = arguments(Path(directory) / 'path with spaces')
            for firmware in ('bios', 'uefi'):
                args.firmware = firmware
                expected = [sys.executable, '-B', str(qa.REPO / 'appliance/validation/update-lifecycle-check.py'),
                    '--tool-root', str(args.tool_root), '--image-dir', str(args.qa_dir / 'base'),
                    '--rootfs', str(args.qa_dir / 'base/rootfs.squashfs'),
                    '--valid-candidate-dir', str(args.qa_dir / '601'), '--invalid-candidate-dir', str(args.qa_dir / '602'),
                    '--memory-mib', '4096', '--signing-key', str(args.signing_key), '--firmware', firmware,
                    '--verify-extension-restore', '--ssh-client-root', str(args.ssh_client_root),
                    '--ssh-library-root', str(args.ssh_library_root), '--report-prefix', 'qa12-update-lifecycle',
                    '--output', str(args.output / 'native')]
                self.assertEqual(qa.lifecycle_command(args), expected)
                self.assertNotIn('--vcpus', expected)
                self.assertEqual(expected.count('--signing-key'), 1)

    def test_plan_default_does_not_read_inputs_keys_or_execute_anything(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-plan-') as directory:
            args = arguments(Path(directory))
            for firmware in ('bios', 'uefi'):
                args.firmware = firmware
                output = io.StringIO()
                with patch.object(sys, 'argv', cli_arguments(args)), contextlib.redirect_stdout(output), \
                        patch.object(qa, 'run', side_effect=AssertionError('plan reached runtime')) as runner, \
                        patch.object(qa, 'load', side_effect=AssertionError('plan loaded an input')) as loader, \
                        patch.object(Path, 'open', side_effect=AssertionError('plan read an input')) as opener, \
                        patch.object(qa.subprocess, 'run', side_effect=AssertionError('plan launched a process')) as process:
                    qa.main()
                result = json.loads(output.getvalue())
                self.assertEqual(result['mode'], 'plan_only')
                self.assertEqual(result['firmware'], firmware)
                self.assertEqual(result['memory_mib'], 4096)
                self.assertEqual(result['simultaneous_guests'], 1)
                self.assertEqual(result['source_delta_allowances'], [])
                for key in ('requires_complete_source_pass', 'requires_exact_qa_composition', 'verify_extension_restore'):
                    self.assertTrue(result[key])
                self.assertFalse(result['guest_started']); self.assertFalse(result['private_signing_key_read'])
                runner.assert_not_called(); loader.assert_not_called(); opener.assert_not_called(); process.assert_not_called()
                self.assertFalse(args.output.exists())

    def test_cli_rejects_ambiguous_modes_relative_paths_symlinks_and_nonexact_hashes(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-cli-') as directory:
            root = Path(directory); args = arguments(root)
            base = cli_arguments(args)
            for extra in (['--execute', '--check-only'], ['--vcpus', '1'], ['--qa-builder', '0' * 64]):
                with self.subTest(extra=extra), patch.object(sys, 'argv', base + extra), \
                        contextlib.redirect_stderr(io.StringIO()), patch.object(qa, 'run') as runner:
                    with self.assertRaises(SystemExit): qa.main()
                    runner.assert_not_called()
            for field, value in (('source_dir', Path('relative-source')), ('controller_sha256', 'A' * 64)):
                changed = copy.copy(args); setattr(changed, field, value)
                with patch.object(sys, 'argv', cli_arguments(changed)), patch.object(qa, 'run') as runner:
                    with self.assertRaises(RuntimeError): qa.main()
                    runner.assert_not_called()
            target = root / 'target'; target.mkdir(); link = root / 'symlink-input'; link.symlink_to(target)
            args.qa_dir = link
            with patch.object(sys, 'argv', cli_arguments(args)), patch.object(qa, 'run') as runner:
                with self.assertRaisesRegex(RuntimeError, 'non-symlink'): qa.main()
                runner.assert_not_called()

    def test_check_only_invokes_complete_composition_and_public_private_ssh_runtime_gates(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-check-only-') as directory:
            args, composition, prep, public, private, ssh, tools = runtime_fixture(Path(directory))
            args.check_only = True; args.execute = False
            with inert_runtime(prep, ssh, tools) as (loader, ssh_guard, runtime_guard, process):
                result = qa.run(args)
            loader.assert_called_once_with(qa.PREPARER, 'qa12_bound_composition_guard')
            prep.verify_completed.assert_called_once_with(args, args.qa_dir, args.qa_composition_sha256)
            prep.public_inputs.assert_called_once_with(args.public_inputs)
            ssh_guard.assert_called_once_with(args, prep); runtime_guard.assert_called_once_with(args, prep)
            process.assert_not_called(); prep.save.assert_not_called()
            self.assertEqual(result['result'], 'INPUTS_VERIFIED'); self.assertFalse(result['guest_started'])
            self.assertEqual(result['bindings']['source_image_bindings'], composition['bindings'])
            self.assertFalse(private['private_seed_hex'] in json.dumps(result), 'Private material leaked from check-only')
            self.assertFalse(args.output.exists())

    def test_unreviewed_preparer_or_unqualified_composition_refuses_before_key_or_process(self):
        for mutation in ('preparer', 'source_or_image_gate'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-gate-') as directory:
                args, _, prep, _, _, ssh, tools = runtime_fixture(Path(directory))
                if mutation == 'preparer': args.qa_builder_sha256 = '0' * 64
                else: prep.verify_completed.side_effect = RuntimeError('Complete frozen source or exact image gate refused')
                with inert_runtime(prep, ssh, tools) as (loader, ssh_guard, runtime_guard, process), \
                        patch.object(qa, 'signing_identity', side_effect=AssertionError('key read before source gate')) as signer:
                    with self.assertRaises(RuntimeError): qa.run(args)
                    signer.assert_not_called(); ssh_guard.assert_not_called(); runtime_guard.assert_not_called(); process.assert_not_called()
                    if mutation == 'preparer': loader.assert_not_called()
                self.assertFalse(args.output.exists())

    def test_existing_or_protected_output_refuses_before_signing_or_native_execution(self):
        for protected in ('existing', 'repo', 'source_dir', 'image_dir', 'qa_dir', 'tool_root',
                          'public_inputs', 'private', 'ssh_client_root', 'ssh_library_root'):
            with self.subTest(protected=protected), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-output-') as directory:
                args, _, prep, _, _, ssh, tools = runtime_fixture(Path(directory))
                if protected == 'existing': args.output.mkdir()
                elif protected == 'repo': args.output = qa.REPO / 'inert-must-not-be-created'
                elif protected == 'private': args.output = args.signing_key.parent / 'inert-must-not-be-created'
                else: args.output = getattr(args, protected) / 'inert-must-not-be-created'
                with inert_runtime(prep, ssh, tools) as (_, ssh_guard, runtime_guard, process), \
                        patch.object(qa, 'signing_identity', side_effect=AssertionError('protected output reached signing')) as signer:
                    with self.assertRaises(RuntimeError): qa.run(args)
                    signer.assert_not_called(); ssh_guard.assert_not_called(); runtime_guard.assert_not_called(); process.assert_not_called()
                if protected != 'existing': self.assertFalse(args.output.exists())

    def test_simulated_execution_rechecks_all_bindings_and_redacts_private_path(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-execute-') as directory:
            args, composition, prep, _, private, ssh, tools = runtime_fixture(Path(directory))
            report = native_fixture(composition)
            with inert_runtime(prep, ssh, tools) as (_, ssh_guard, runtime_guard, process):
                process.side_effect = fixture_process(args, report)
                result = qa.run(args)
            self.assertEqual(result['result'], 'PASS')
            self.assertEqual(prep.verify_completed.call_count, 2)
            for call in prep.verify_completed.call_args_list:
                self.assertEqual(call.args, (args, args.qa_dir, args.qa_composition_sha256))
            self.assertEqual(ssh_guard.call_count, 2); self.assertEqual(runtime_guard.call_count, 2)
            process.assert_called_once()
            self.assertEqual(process.call_args.args[0], qa.lifecycle_command(args))
            self.assertEqual(process.call_args.kwargs['cwd'], qa.REPO)
            self.assertEqual(process.call_args.kwargs['stdin'], qa.subprocess.DEVNULL)
            self.assertEqual(process.call_args.kwargs['stderr'], qa.subprocess.STDOUT)
            self.assertEqual({key: process.call_args.kwargs['env'][key] for key in ('PYTHONDONTWRITEBYTECODE', 'LC_ALL', 'TZ', 'OMP_THREAD_LIMIT')},
                             {'PYTHONDONTWRITEBYTECODE': '1', 'LC_ALL': 'C', 'TZ': 'UTC', 'OMP_THREAD_LIMIT': '1'})
            saved = json.loads((args.output / 'QA12-LIFECYCLE-RESULT.json').read_bytes())
            self.assertEqual(saved['result'], 'PASS'); self.assertTrue(saved['all_bound_inputs_unchanged'])
            self.assertTrue(saved['original_harness_unchanged']); self.assertTrue(saved['native_extension_restore_verified'])
            self.assertTrue(saved['native_stored_provider_restore_verified'])
            self.assertFalse(saved['native_removed_marker_restore_claimed'])
            self.assertEqual(saved['command'][saved['command'].index('--signing-key') + 1], '<private-signing-key>')
            self.assertFalse(str(args.signing_key) in json.dumps(saved), 'Private path was retained in public execution evidence')
            self.assertFalse(private['private_seed_hex'] in json.dumps(saved), 'Private material was retained in execution evidence')
            self.assertEqual(saved['original_checks'], report['passed'])
            self.assertEqual(result['report_sha256'], qa.sha(args.output / 'QA12-LIFECYCLE-RESULT.json'))

    def test_changed_after_execution_composition_ssh_runtime_or_signer_refuses(self):
        for mutation in ('composition', 'ssh', 'runtime', 'signer'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-after-') as directory:
                args, composition, prep, public, _, ssh, tools = runtime_fixture(Path(directory))
                if mutation == 'composition':
                    changed = copy.deepcopy(composition); changed['bindings']['altered'] = True
                    prep.verify_completed.side_effect = [composition, changed]
                with inert_runtime(prep, ssh, tools) as (_, ssh_guard, runtime_guard, process):
                    write_report = fixture_process(args, native_fixture(composition))
                    if mutation == 'ssh': ssh_guard.side_effect = [ssh, {'changed': True}]
                    elif mutation == 'runtime': runtime_guard.side_effect = [tools, {'changed': True}]
                    elif mutation == 'signer':
                        def rotate_synthetic_key(command, **kwargs):
                            args.signing_key.write_bytes(encoded({'algorithm': 'Ed25519', 'key_id': public['id'],
                                'private_seed_hex': Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()}))
                            return write_report(command, **kwargs)
                        process.side_effect = rotate_synthetic_key
                    if mutation != 'signer': process.side_effect = write_report
                    with self.assertRaises(RuntimeError): qa.run(args)
                saved = json.loads((args.output / 'QA12-LIFECYCLE-RESULT.json').read_bytes())
                self.assertEqual(saved['result'], 'FAIL'); self.assertEqual(saved['failure'], {'type': 'RuntimeError'})
                self.assertNotIn('all_bound_inputs_unchanged', saved)

    def test_original_process_failure_or_incomplete_report_cannot_be_marked_pass(self):
        for mutation in ('exit_code', 'missing_core', 'missing_export'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-process-fail-') as directory:
                args, composition, prep, _, _, ssh, tools = runtime_fixture(Path(directory))
                report = native_fixture(composition)
                if mutation == 'missing_core': report['checks'].pop(0); report['passed'] = len(report['checks'])
                elif mutation == 'missing_export': report['extension_restore']['provider_credential_observations'].pop()
                with inert_runtime(prep, ssh, tools) as (_, _, _, process):
                    process.side_effect = fixture_process(args, report, returncode=1 if mutation == 'exit_code' else 0)
                    with self.assertRaises(RuntimeError): qa.run(args)
                saved = json.loads((args.output / 'QA12-LIFECYCLE-RESULT.json').read_bytes())
                self.assertEqual(saved['result'], 'FAIL'); self.assertEqual(saved['failure'], {'type': 'RuntimeError'})
                self.assertEqual(prep.verify_completed.call_count, 1)
                self.assertNotIn('native_stored_provider_restore_verified', saved)

    def test_ssh_review_receipt_pins_refuse_before_any_loader_or_native_use(self):
        for mutation in ('verifier', 'proof'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='aegis-inert-qa-ssh-pin-') as directory:
                args = arguments(Path(directory))
                def ordinary(path):
                    digest = qa.SSH_VERIFIER_SHA256 if path == qa.SSH_VERIFIER else qa.SSH_PROOF_SHA256
                    if (mutation == 'verifier' and path == qa.SSH_VERIFIER) or (mutation == 'proof' and path == qa.SSH_PROOF):
                        digest = '0' * 64
                    return {'sha256': digest}
                prep = SimpleNamespace(ordinary=Mock(side_effect=ordinary))
                with patch.object(qa, 'load', side_effect=AssertionError('Changed SSH guard must not load')) as loader, \
                        patch.object(qa.subprocess, 'run', side_effect=AssertionError('SSH pin test must not execute')) as process:
                    with self.assertRaisesRegex(RuntimeError, 'SSH recovery binding changed'): qa.ssh_inputs(args, prep)
                    loader.assert_not_called(); process.assert_not_called()

    def test_runtime_tools_bind_resolved_bytes_and_record_link_text(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-qa-runtime-') as directory:
            root = Path(directory); args = arguments(root)
            real = root / 'ordinary-inert-tool'; real.write_bytes(b'not executable: inert runtime input')
            alias = root / 'tool-alias'; alias.symlink_to(real.name)
            optical = SimpleNamespace(runtime_tool_paths=Mock(return_value={'tool': alias}))
            prep = SimpleNamespace(OPTICAL=root / 'pinned-optical-wrapper.py', ordinary=Mock(side_effect=identity))
            with patch.object(qa, 'load', return_value=optical):
                before = qa.runtime_inputs(args, prep)
                real.write_bytes(b'changed inert tool bytes')
                after = qa.runtime_inputs(args, prep)
            self.assertEqual(before['tool']['symlink_target'], real.name)
            self.assertEqual(before['tool']['resolved'], str(real))
            self.assertNotEqual(before['tool']['sha256'], after['tool']['sha256'])
            self.assertEqual(optical.runtime_tool_paths.call_count, 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
