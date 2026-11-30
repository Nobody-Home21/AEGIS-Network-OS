#!/usr/bin/env python3
"""Inert continuation binding regressions; no image, engine, guest or host mount."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


optical = load('continuation_optical_controls', HERE / 'run-installer-optical-isolation.py')
combined = load('continuation_installer_controls', HERE / 'run-installer-lifecycle-supplements.py')
historical_optical = load('historical_optical_controls', optical.HISTORICAL_WRAPPER)
historical_combined = load('historical_combined_controls', combined.HISTORICAL_WRAPPER)
builder = load('continuation_validator_controls', optical.VALIDATOR)
source_controls = load('continuation_existing_source_controls', REPO / 'appliance/validation/test-engineering-continuation.py')


def function_ast(module, name):
    tree = ast.parse(Path(module.__file__).read_text())
    return ast.dump(next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                         and node.name == name), include_attributes=False)


def selected():
    return SimpleNamespace(tool_root=Path('/tmp/reviewed-tools'),
                           ssh_client_root=Path('/tmp/reviewed-ssh'),
                           ssh_library_root=Path('/tmp/reviewed-libraries'))


def arguments(firmware='bios'):
    roots = selected()
    return ['--tool-root', str(roots.tool_root), '--image-dir', '/tmp/engineering12-test-image',
            '--rootfs', '/tmp/engineering12-test-image/rootfs.squashfs', '--memory-mib', '4096',
            '--output', '/tmp/continuation-test-results', '--firmware', firmware,
            '--verify-state', '--verify-topology', '--verify-core', '--verify-extensions', '--verify-ssh',
            '--geo-csv', '/tmp/supplied-geo.csv', '--ssh-client-root', str(roots.ssh_client_root),
            '--ssh-library-root', str(roots.ssh_library_root), '--legacy-iso', '/tmp/retained-0.4.iso']


class PreservationTests(unittest.TestCase):
    def test_historical_helpers_and_wrappers_keep_exact_byte_identities(self):
        for path, expected in ((optical.HISTORICAL_WRAPPER, optical.HISTORICAL_WRAPPER_SHA256),
                               (combined.HISTORICAL_WRAPPER, combined.HISTORICAL_WRAPPER_SHA256),
                               (optical.HELPER, optical.HELPER_SHA256),
                               (combined.FAMILY_HELPER, combined.FAMILY_HELPER_SHA256),
                               (combined.FAMILY_VALIDATOR, combined.FAMILY_VALIDATOR_SHA256)):
            self.assertEqual(optical.ordinary(path)['sha256'], expected)
        self.assertEqual(combined.reviewed_optical().NEW_RELEASE, optical.NEW_RELEASE)

    def test_every_original_assertion_and_nested_helper_is_preserved(self):
        original = (REPO / optical.HARNESS).read_text()
        self.assertGreaterEqual(len(optical.assertion_asts(original)), 85)
        for transformed in (optical.transformed_harness(original),
                            combined.transformed_harness(original, optical)):
            self.assertEqual(optical.assertion_asts(original), optical.assertion_asts(transformed))
            self.assertEqual(optical.helper_asts(original), optical.helper_asts(transformed))
            self.assertEqual(transformed.count('optical_session.reverse()'), 1)
            self.assertEqual(transformed.count('optical_session.forward()'), 1)
            self.assertEqual(transformed.count('on_ready=verify_legacy_return)'), 1)
            compile(transformed, '<inert-preservation-check>', 'exec')

    def test_historical_runtime_transform_is_identical_except_release_report_label(self):
        original = (REPO / optical.HARNESS).read_text()
        expected = historical_optical.transformed_harness(original)
        actual = optical.transformed_harness(original).replace('image10/engineering12', 'image10/image11')
        self.assertEqual(actual, expected)
        expected = historical_combined.transformed_harness(original, historical_optical)
        actual = combined.transformed_harness(original, optical).replace('image10/engineering12', 'image10/image11')
        self.assertEqual(actual, expected)
        for name in ('transformed_harness', 'expected_native'):
            self.assertEqual(function_ast(combined, name), function_ast(historical_combined, name))
        for name in ('assertion_asts', 'helper_asts'):
            self.assertEqual(function_ast(optical, name), function_ast(historical_optical, name))

    def test_altered_or_duplicated_runtime_hook_is_refused(self):
        original = (REPO / optical.HARNESS).read_text()
        for source in (original.replace('on_ready=verify_legacy_return)', 'on_ready=other)'),
                       original + "\n    failure = None\n    failure_type = None\n    try:\n"):
            with self.assertRaises(RuntimeError):
                optical.transformed_harness(source)

    def test_both_firmware_profiles_preserve_all_required_flags(self):
        for firmware in ('bios', 'uefi'):
            value = optical.installer_arguments(arguments(firmware), selected())
            self.assertEqual(value['--firmware'], firmware)

    def test_changed_tool_arguments_and_scope_reductions_are_refused(self):
        cases = [arguments() + ['--initial-credentials-only'], arguments() + ['--verify-state'],
                 [value for value in arguments() if value != '--verify-core'], arguments() + ['--mem', '4096']]
        for name, replacement in (('--tool-root', '/usr'), ('--ssh-client-root', '/tmp/other-ssh'),
                                   ('--ssh-library-root', '/tmp/other-library'), ('--memory-mib', '6144')):
            value = arguments()
            value[value.index(name) + 1] = replacement
            cases.append(value)
        for value in cases:
            with self.subTest(arguments=value), self.assertRaises(RuntimeError):
                optical.installer_arguments(value, selected())

    def test_complete_source_validation_uses_frozen_independent_target_matrix(self):
        fixture = source_controls.SourceGuards('runTest')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        shutil.copyfile(optical.VALIDATOR, fixture.repo / 'appliance/validation/derive-engineering-continuation.py')
        archive = fixture.source / 'frozen-inputs.tar.gz'
        archive.unlink()
        fixture.frozen['inputs'] = fixture.qualifier.snapshot(fixture.repo, archive)
        fixture.frozen['snapshot'] = builder.identity(archive)
        fixture.seal()
        with patch.object(optical, 'REPO', fixture.repo):
            _, frozen, result = optical.complete_source(fixture.source, fixture.manifest_hash, fixture.controller_hash)
            self.assertEqual(result['result'], 'PASS')
            self.assertEqual(len(frozen['inputs']), len(fixture.frozen['inputs']))
            fixture.results['targets'] = [row for row in fixture.results['targets'] if row['target'] != 'test:additional']
            fixture.results['expected_targets'].remove('test:additional')
            fixture.results['suite_results'] -= 1
            fixture.results['passed'] -= 1
            fixture.seal()
            with self.assertRaisesRegex(RuntimeError, 'matrix is incomplete'):
                optical.complete_source(fixture.source, fixture.manifest_hash, fixture.controller_hash)

    def test_unfinished_source_and_changed_controller_are_refused(self):
        fixture = source_controls.SourceGuards('runTest')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with patch.object(optical, 'REPO', fixture.repo):
            fixture.bound['source_matrix_complete'] = False
            fixture.seal()
            with self.assertRaisesRegex(RuntimeError, 'complete matching'):
                optical.complete_source(fixture.source, fixture.manifest_hash, fixture.controller_hash)
            fixture.bound['source_matrix_complete'] = True
            fixture.seal()
            (fixture.source / 'bin/aegis').write_bytes(b'changed controller')
            with self.assertRaisesRegex(RuntimeError, 'controller changed'):
                optical.complete_source(fixture.source, fixture.manifest_hash, fixture.controller_hash)


class ImageBindingTests(unittest.TestCase):
    """Synthetic image receipts exercise guards, never a product qualification."""
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-inert-installer-bindings-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.image, self.source, self.tools = [self.root / name for name in ('image', 'source', 'tools')]
        for path in (self.image, self.source, self.tools):
            path.mkdir()
        (self.source / 'bin').mkdir()
        for name in ('frozen-inputs.json', 'source-results.json', 'controller.json', 'frozen-inputs.tar.gz', 'bin/aegis'):
            (self.source / name).write_bytes(('Synthetic inert source input: ' + name).encode())
        (self.tools / 'selected-tool').write_bytes(b'Synthetic inert tool, never executed')
        self.args = SimpleNamespace(image_manifest_sha256='', source_manifest_sha256=optical.sha(self.source / 'frozen-inputs.json'),
                                    controller_sha256=optical.sha(self.source / 'bin/aegis'),
                                    previous_iso=self.root / 'prior.iso', tool_root=self.tools)
        self.args.previous_iso.write_bytes(b'Synthetic previous ISO, never booted')
        self.frozen = {'inputs': [{'path': 'synthetic-guard-input'}]}
        self.results = {'passed': 40, 'failed': 0, 'ignored': 7, 'suite_results': 40}
        self.previous, self.old_inventory = builder.load_foundation(REPO)
        self.previous = copy.deepcopy(self.previous)
        self.previous['files']['aegis-validation-x86_64-bios.iso'] = optical.ordinary(self.args.previous_iso)
        self.current_inventory = copy.deepcopy(self.old_inventory)
        replacements = {'usr/bin/aegis': optical.ordinary(self.source / 'bin/aegis'),
                        'etc/init.d/S40aegis': optical.ordinary(REPO / builder.S40_SOURCE),
                        'etc/aegis/release.json': {'bytes': len(optical.NEW_RELEASE_BYTES), 'sha256': optical.NEW_RELEASE_SHA256}}
        for name, replacement in replacements.items():
            self.current_inventory[name].update(sha256=replacement['sha256'], size_or_device=str(replacement['bytes']))
        for name in optical.IMAGE_FILES:
            path = self.image / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('Synthetic inert image input: ' + name).encode())
        self.write_json('image10-root-inventory.json', self.old_inventory)
        self.write_json('engineering12-root-inventory.json', self.current_inventory)
        self.write_json('PACKAGED-ROOT-DELTA.json', builder.verify_root_delta(self.old_inventory, self.current_inventory, replacements))
        (self.image / 'ENGINEERING-RELEASE.json').write_bytes(optical.NEW_RELEASE_BYTES)
        for original, copied in (('frozen-inputs.json', 'SOURCE-INPUTS.json'), ('source-results.json', 'SOURCE-RESULTS.json'),
                                 ('controller.json', 'CONTROLLER-INPUT.json')):
            shutil.copyfile(self.source / original, self.image / copied)
        self.base_files = {}
        preserved = self.image / 'preserved-image10'
        preserved.mkdir()
        for name in builder.BASE_FILES:
            (preserved / name).write_bytes(('Synthetic preserved ' + name).encode())
            self.base_files[name] = optical.ordinary(preserved / name)
        shutil.copyfile(preserved / 'vmlinuz', self.image / 'vmlinuz')
        self.pin = 'etc/aegis/rootfs.sha256'
        self.old_records = {'init': {'fields': [1, 2], 'data': b'exact unchanged synthetic init'},
                            self.pin: {'fields': [3, 4], 'data': b'old-root-pin\n'}}
        self.new_records = copy.deepcopy(self.old_records)
        self.new_records[self.pin]['data'] = (optical.sha(self.image / 'rootfs.squashfs') + '\n').encode()
        self.write_json('BOOTSTRAP-PIN-READBACK.json', {
            'result': 'PASS', 'changed_entries': [self.pin], 'all_other_bootstrap_entries_unchanged': True,
            'rootfs_sha256': optical.sha(self.image / 'rootfs.squashfs')})
        self.validator = SimpleNamespace(ALLOWED_CHANGES=builder.ALLOWED_CHANGES, S40_SOURCE=builder.S40_SOURCE,
            BASE_FILES=self.base_files, BASE_INVENTORY_SHA256=builder.BASE_INVENTORY_SHA256,
            load_foundation=lambda _repo: (self.previous, self.old_inventory), verify_root_delta=builder.verify_root_delta,
            module=lambda *_args: SimpleNamespace(load_records=self.load_records), tool_inputs=self.tool_inputs)
        self.manifest = {'kind': 'aegis-0.6-engineering12-continuation-image', 'builder_sha256': optical.VALIDATOR_SHA256,
            'source_qualification_frozen_manifest_sha256': self.args.source_manifest_sha256,
            'source_archive_sha256': optical.sha(self.source / 'frozen-inputs.tar.gz'),
            'controller_sha256': self.args.controller_sha256, 'source_delta_allowances': [], 'source_test_profile': 'release',
            'build_sources_unchanged': True, 'frozen_inputs': len(self.frozen['inputs']), 'source_counts': self.results,
            'release': optical.NEW_RELEASE, 'allowed_root_changes': list(builder.ALLOWED_CHANGES),
            'native_packages_rebuilt': False, 'disposable_qa_trust_embedded': False,
            'baseline_iso_sha256': optical.OLD_ISO_SHA256, 'baseline_manifest_sha256': optical.OLD_MANIFEST_SHA256,
            'baseline_inventory_sha256': builder.BASE_INVENTORY_SHA256,
            'native_engine_packages': self.previous['native_engine_packages'],
            'native_ssh_packages': self.previous['native_ssh_packages'], 'tools': self.tool_inputs(self.tools)}
        self.seal()

    def write_json(self, name, value):
        (self.image / name).write_text(json.dumps(value, indent=2) + '\n')

    def load_records(self, path, _digest):
        return self.old_records if 'preserved-image10' in path.parts else self.new_records

    def tool_inputs(self, root):
        path = root / 'selected-tool'
        return {'selected-tool': {'resolved': str(path), **optical.ordinary(path)}}

    def seal(self):
        self.manifest['files'] = {name: optical.ordinary(self.image / name) for name in optical.IMAGE_FILES}
        self.write_json('IMAGE-MANIFEST.json', self.manifest)
        self.args.image_manifest_sha256 = optical.sha(self.image / 'IMAGE-MANIFEST.json')

    def verify(self):
        return optical.verify_image(self.image, self.source, self.args, self.validator, self.frozen, self.results)

    def test_complete_synthetic_image_bindings_are_accepted_without_execution(self):
        current, _, inventory, bound = self.verify()
        self.assertEqual(current['release'], optical.NEW_RELEASE)
        self.assertEqual(len(inventory), 4733)
        self.assertIn('optical_previous_iso', bound)

    def test_changed_source_copy_or_root_bytes_are_refused(self):
        for name in ('SOURCE-RESULTS.json', 'rootfs.squashfs'):
            with self.subTest(name=name):
                path = self.image / name
                original = path.read_bytes()
                path.write_bytes(original + b'changed')
                with self.assertRaisesRegex(RuntimeError, 'Bound file content differs'):
                    self.verify()
                path.write_bytes(original)

    def test_resealed_source_copy_substitution_is_refused(self):
        (self.image / 'SOURCE-RESULTS.json').write_bytes(b'Other source PASS')
        self.seal()
        with self.assertRaisesRegex(RuntimeError, 'source receipts differ'):
            self.verify()

    def test_resealed_source_exemption_or_wrong_release_is_refused(self):
        saved = copy.deepcopy(self.manifest)
        for name, value in (('source_delta_allowances', ['src/main.rs']), ('release', optical.OLD_RELEASE),
                            ('kind', 'aegis-0.6-engineering-candidate11-image-composition')):
            self.manifest = copy.deepcopy(saved)
            self.manifest[name] = value
            self.seal()
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, 'source-qualified engineering12'):
                self.verify()

    def test_complete_root_inventory_disallows_fourth_change_and_owner_change(self):
        for name, key, value in (('usr/sbin/dnsmasq', 'sha256', 'a' * 64),
                                  ('usr/bin/aegis', 'owner', '1000/1000')):
            changed = copy.deepcopy(self.current_inventory)
            changed[name][key] = value
            self.write_json('engineering12-root-inventory.json', changed)
            self.seal()
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, 'scope|metadata'):
                self.verify()

    def test_wrong_actual_bootstrap_pin_or_additional_bootstrap_change_is_refused(self):
        saved = copy.deepcopy(self.new_records)
        for name, value in ((self.pin, b'wrong-root\n'), ('init', b'different init')):
            self.new_records = copy.deepcopy(saved)
            self.new_records[name]['data'] = value
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, 'Actual bootstrap differs'):
                self.verify()

    def test_selected_assembly_tool_bytes_cannot_change(self):
        (self.tools / 'selected-tool').write_bytes(b'Other inert tool')
        with self.assertRaisesRegex(RuntimeError, 'assembly tooling'):
            self.verify()

    def test_historical_iso_and_current_kernel_cannot_change(self):
        self.args.previous_iso.write_bytes(b'Other old ISO')
        with self.assertRaisesRegex(RuntimeError, 'historical image10 ISO'):
            self.verify()
        self.args.previous_iso.write_bytes(b'Synthetic previous ISO, never booted')
        (self.image / 'vmlinuz').write_bytes(b'Other kernel')
        self.seal()
        with self.assertRaisesRegex(RuntimeError, 'kernel differs'):
            self.verify()


if __name__ == '__main__':
    unittest.main(verbosity=2)
