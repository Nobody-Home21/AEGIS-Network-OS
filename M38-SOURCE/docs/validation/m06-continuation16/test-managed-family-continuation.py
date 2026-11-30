#!/usr/bin/env python3
"""Inert continuation binding tests; no source edit, guest or engine execution."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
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


wrapper = load('continuation_managed_wrapper', HERE / 'run-managed-family-core.py')
builder = load('continuation_image_binding', REPO / wrapper.BUILDER)
historical = load('historical_managed_wrapper', wrapper.HISTORICAL / 'run-managed-family-core.py')


def functions(path):
    return {node.name: ast.dump(node, include_attributes=False)
            for node in ast.parse(path.read_text()).body if isinstance(node, ast.FunctionDef)}


def core_argv(tool_root):
    return ['--tool-root', str(tool_root), '--iso', '/tmp/new-image/aegis-validation-x86_64-bios.iso',
            '--controller', '/tmp/new-source/bin/aegis', '--services-probe', '/tmp/services-probe',
            '--dns-query-probe', '/tmp/dns-query-probe', '--output-dir', '/tmp/new-core',
            '--label', 'engineering', '--expected-version', '0.6.0', '--core',
            '--core-services-probe', '/tmp/core-services-probe', '--memory-mib', '4096']


class AssertionAndProfileTests(unittest.TestCase):
    def test_historical_transform_and_all_original_core_assertions_are_identical(self):
        old = functions(wrapper.HISTORICAL / 'run-managed-family-core.py')
        new = functions(HERE / 'run-managed-family-core.py')
        for name in ('sha', 'ordinary', 'load', 'check_call_ast', 'transformed_harness'):
            self.assertEqual(old[name], new[name], name)
        core = (REPO / wrapper.HARNESS).read_text()
        self.assertEqual(wrapper.transformed_harness(core), historical.transformed_harness(core))
        self.assertEqual(wrapper.check_call_ast(core), wrapper.check_call_ast(wrapper.transformed_harness(core)))
        self.assertEqual(len(wrapper.check_call_ast(core)), 54)

    def test_exact_historical_helper_and_frozen_verifier_are_pinned(self):
        self.assertEqual(wrapper.sha(wrapper.HISTORICAL / 'run-managed-family-core.py'),
                         wrapper.HISTORICAL_WRAPPER_SHA256)
        self.assertEqual(wrapper.sha(wrapper.HISTORICAL / wrapper.HELPER_NAME), wrapper.HELPER_SHA256)
        self.assertEqual(wrapper.sha(REPO / wrapper.BUILDER), wrapper.BUILDER_SHA256)

    def test_only_explicit_portable_tool_root_and_original_profile_are_accepted(self):
        tool = Path('/tmp/recovered-native-tools')
        argv = core_argv(tool)
        self.assertEqual(wrapper.core_arguments(argv, tool)['--memory-mib'], '4096')
        for flag, value in (('--tool-root', '/tmp/foreign'), ('--label', 'source'),
                            ('--expected-version', '0.6.0-engineering12'), ('--memory-mib', '2048'),
                            ('--vcpus', '3')):
            bad = list(argv)
            if flag in bad:
                bad[bad.index(flag) + 1] = value
            else:
                bad.extend((flag, value))
            with self.subTest(flag=flag), self.assertRaises(RuntimeError):
                wrapper.core_arguments(bad, tool)

    def test_missing_abbreviated_duplicate_and_equals_arguments_are_refused(self):
        tool = Path('/tmp/recovered-native-tools')
        argv = core_argv(tool)
        for bad in (argv[:-1], argv + ['--iso', '/tmp/foreign'], argv + ['--i', '/tmp/foreign'],
                    argv + ['--iso=/tmp/foreign'], argv + ['--core'],
                    [value for value in argv if value != '--core']):
            with self.subTest(argv=bad), self.assertRaises(RuntimeError):
                wrapper.core_arguments(bad, tool)

    def test_missing_source_qualification_is_refused_before_image_or_guest(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = SimpleNamespace(source_dir=Path(temporary), image_dir=Path(temporary) / 'image',
                                   source_manifest_sha256='a' * 64)
            with patch.object(wrapper, 'verify_image', side_effect=AssertionError('image accessed')):
                with self.assertRaises(FileNotFoundError):
                    wrapper.verify(args, [])


class ImageBindingTests(unittest.TestCase):
    """Synthetic payload bytes exercise binding, not ISO/runtime qualification."""
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.image = self.root / 'image'
        self.source = self.root / 'source'
        self.image.mkdir()
        self.source.mkdir()
        for name in wrapper.IMAGE_FILES:
            path = self.image / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('synthetic binding bytes: ' + name).encode())
        for original, copied in (('frozen-inputs.json', 'SOURCE-INPUTS.json'),
                                 ('source-results.json', 'SOURCE-RESULTS.json'),
                                 ('controller.json', 'CONTROLLER-INPUT.json')):
            (self.source / original).write_bytes((self.image / copied).read_bytes())
        (self.source / 'frozen-inputs.tar.gz').write_bytes(b'synthetic archive identity')
        self.controller = {'bytes': 7, 'sha256': '1' * 64}
        self.result = {'passed': 123, 'failed': 0, 'ignored': 8, 'suite_results': 40}
        self.args = SimpleNamespace(source_manifest_sha256='2' * 64,
                                    tool_root=self.root / 'tools')
        self.foundation, self.previous = builder.load_foundation(REPO)
        self.current = copy.deepcopy(self.previous)
        self.replacements = {'usr/bin/aegis': self.controller,
                             'etc/init.d/S40aegis': builder.identity(REPO / wrapper.LAUNCHER),
                             'etc/aegis/release.json': {'bytes': len(builder.RELEASE_BYTES),
                                                      'sha256': hashlib.sha256(builder.RELEASE_BYTES).hexdigest()}}
        for name, record in self.replacements.items():
            self.current[name].update(sha256=record['sha256'], size_or_device=str(record['bytes']))
        self.write('image10-root-inventory.json', self.previous)
        self.write('engineering12-root-inventory.json', self.current)
        self.write('PACKAGED-ROOT-DELTA.json', builder.verify_root_delta(self.previous, self.current, self.replacements))
        (self.image / 'ENGINEERING-RELEASE.json').write_bytes(builder.RELEASE_BYTES)
        self.write('BOOTSTRAP-PIN-READBACK.json', {'result': 'PASS',
                   'changed_entries': ['etc/aegis/rootfs.sha256'], 'all_other_bootstrap_entries_unchanged': True,
                   'rootfs_sha256': builder.identity(self.image / 'rootfs.squashfs')['sha256']})
        self.write('BUILD-MANIFEST.json', {'kind': 'engineering-validation-initramfs',
                   'construction': 'exact-immutable-root-continuation', 'native_packages_rebuilt': False,
                   'controller_sha256': self.controller['sha256'],
                   'input_initramfs_sha256': builder.identity(self.image / 'root-staging.cpio.gz')['sha256'],
                   'allowed_root_changes': list(builder.ALLOWED_CHANGES)})
        self.manifest = {'kind': 'aegis-0.6-engineering12-continuation-image',
            'source_qualification_frozen_manifest_sha256': self.args.source_manifest_sha256,
            'source_archive_sha256': builder.digest(self.source / 'frozen-inputs.tar.gz'),
            'controller_sha256': self.controller['sha256'], 'source_test_profile': 'release',
            'source_delta_allowances': [], 'source_counts': self.result, 'build_sources_unchanged': True,
            'release': builder.RELEASE, 'allowed_root_changes': list(builder.ALLOWED_CHANGES),
            'builder_sha256': wrapper.BUILDER_SHA256, 'baseline_iso_sha256': builder.BASE_ISO_SHA256,
            'baseline_manifest_sha256': builder.BASE_MANIFEST_SHA256,
            'baseline_inventory_sha256': builder.BASE_INVENTORY_SHA256,
            'native_packages_rebuilt': False, 'disposable_qa_trust_embedded': False,
            'native_engine_packages': self.foundation['native_engine_packages'],
            'native_ssh_packages': self.foundation['native_ssh_packages'], 'tools': {'fixture': 'exact'},
            'files': {name: builder.identity(self.image / name) for name in wrapper.IMAGE_FILES}}
        # This fixture never contains a kernel. Bind its temporary bytes as the
        # synthetic test foundation, leaving the real historical pins untouched.
        self.base_files = copy.deepcopy(builder.BASE_FILES)
        self.base_files['vmlinuz'] = self.manifest['files']['vmlinuz']

    def write(self, name, value):
        (self.image / name).write_text(json.dumps(value, sort_keys=True) + '\n')

    def reseal(self, name):
        self.manifest['files'][name] = builder.identity(self.image / name)

    def verify(self):
        with patch.object(builder, 'BASE_FILES', self.base_files), \
             patch.object(builder, 'load_foundation', return_value=(self.foundation, self.previous)), \
             patch.object(builder, 'tool_inputs', return_value={'fixture': 'exact'}):
            return wrapper.verify_image(self.image, self.manifest, self.source, self.args,
                                        builder, self.result, self.controller)

    def test_exact_complete_image_binding_is_accepted(self):
        self.assertEqual(self.verify(), self.current)

    def test_old_image_wrong_controller_release_allowances_or_tools_are_refused(self):
        baseline = copy.deepcopy(self.manifest)
        for key, value in [('kind', 'aegis-0.6-engineering-candidate11-image-composition'),
                           ('controller_sha256', '3' * 64), ('release', dict(builder.RELEASE, sequence=601)),
                           ('source_delta_allowances', ['new source']), ('tools', {'fixture': 'changed'})]:
            self.manifest = copy.deepcopy(baseline)
            self.manifest[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                self.verify()

    def test_missing_or_changed_artifact_is_refused(self):
        self.manifest['files'].pop('CONTROLLER-INPUT.json')
        with self.assertRaises(RuntimeError):
            self.verify()
        self.reseal('CONTROLLER-INPUT.json')
        (self.image / 'rootfs.squashfs').write_bytes(b'changed')
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_resealed_copied_source_result_change_is_refused(self):
        (self.image / 'SOURCE-RESULTS.json').write_bytes(b'changed but resealed')
        self.reseal('SOURCE-RESULTS.json')
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_resealed_native_inventory_change_is_refused(self):
        self.current['usr/sbin/dnsmasq']['sha256'] = '4' * 64
        self.write('engineering12-root-inventory.json', self.current)
        self.reseal('engineering12-root-inventory.json')
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_resealed_replacement_metadata_change_is_refused(self):
        self.current['usr/bin/aegis']['owner'] = '1000/1000'
        self.write('engineering12-root-inventory.json', self.current)
        self.reseal('engineering12-root-inventory.json')
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_resealed_bootstrap_pin_change_is_refused(self):
        self.write('BOOTSTRAP-PIN-READBACK.json', {'result': 'PASS', 'rootfs_sha256': '5' * 64})
        self.reseal('BOOTSTRAP-PIN-READBACK.json')
        with self.assertRaises(RuntimeError):
            self.verify()


if __name__ == '__main__':
    unittest.main(verbosity=2)
