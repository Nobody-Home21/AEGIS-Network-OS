#!/usr/bin/env python3
"""Inert input-profile controls; no image, guest, service or network execution.

Set AEGIS_CURRENT_DATASET_CSV to the recovered ordinary provider CSV. Its exact
bytes are read once; synthetic identity mismatches exercise refusal separately.
"""
import ast
import copy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


original_optical = load('original_input_optical_profile', HERE / 'run-installer-optical-isolation.py')
original_combined = load('original_input_combined_profile', HERE / 'run-installer-lifecycle-supplements.py')
optical = load('current_dataset_optical_profile', HERE / 'run-installer-optical-current-dataset.py')
combined = load('current_dataset_combined_profile', HERE / 'run-installer-lifecycle-current-dataset.py')
NATIVE_METADATA = """    report['dataset_profile'] = OPTICAL_BINDINGS['dataset_profile']
    report['scope'] += '; engineering12/current-dataset profile with a separately pinned provider CSV; original dataset unavailable and not reproduced'
"""


def functions(module):
    return {node.name: ast.dump(node, include_attributes=False)
            for node in ast.parse(Path(module.__file__).read_text()).body
            if isinstance(node, ast.FunctionDef)}


def calls(module, function, names):
    tree = ast.parse(Path(module.__file__).read_text())
    selected = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == function)
    return [ast.dump(node, include_attributes=False) for node in ast.walk(selected)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in names]


class CurrentDatasetProfileTests(unittest.TestCase):
    def test_original_profiles_and_all_runtime_helpers_stay_byte_identical(self):
        expected = ((optical.ORIGINAL_INPUT_PROFILE, optical.ORIGINAL_INPUT_PROFILE_SHA256),
                    (combined.ORIGINAL_INPUT_PROFILE, combined.ORIGINAL_INPUT_PROFILE_SHA256),
                    (optical.HELPER, optical.HELPER_SHA256),
                    (combined.FAMILY_HELPER, combined.FAMILY_HELPER_SHA256),
                    (combined.FAMILY_VALIDATOR, combined.FAMILY_VALIDATOR_SHA256))
        for path, digest in expected:
            self.assertEqual(optical.ordinary(path)['sha256'], digest)
        self.assertEqual(optical.ORIGINAL_INPUT_PROFILE_SHA256,
                         '9db9466486d5cb2e4aab5610ff4b3d2d4de9f80fdd0b156431217cd7e535cb4f')
        self.assertEqual(combined.ORIGINAL_INPUT_PROFILE_SHA256,
                         '84e17ec8a0fba2e7b37b101f245eed275f8c9bbd8b429cc671efa1dc2734c366')
        self.assertEqual(combined.reviewed_optical().CURRENT_CSV_IDENTITY, optical.CURRENT_CSV_IDENTITY)

    def test_actual_recovered_csv_passes_only_the_explicit_new_identity(self):
        value = os.environ.get('AEGIS_CURRENT_DATASET_CSV')
        self.assertIsNotNone(value, 'Set AEGIS_CURRENT_DATASET_CSV to the recovered ordinary CSV')
        path = Path(value)
        record = optical.dataset_identity(path)
        self.assertEqual(record['input'], {'path': str(path.resolve()), **optical.CURRENT_CSV_IDENTITY})
        self.assertEqual(record['selected_dataset'], {
            'bytes': 14072081,
            'sha256': '9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714'})
        self.assertFalse(record['original_dataset_available'])
        self.assertFalse(record['original_dataset_reproduced'])
        self.assertFalse(record['logical_runtime_assertions_changed'])

    def test_size_and_digest_mismatches_each_refuse_without_executing_a_guest(self):
        # These synthetic observation values test the equality boundary only.
        # No wrapper replaces ordinary() or assigns the original CSV hash.
        identity = optical.CURRENT_CSV_IDENTITY
        changed = [dict(identity, bytes=identity['bytes'] + 1),
                   dict(identity, sha256='0' * 64),
                   copy.deepcopy(optical.DATASET_PROFILE['original_dataset'])]
        for observed in changed:
            with self.subTest(observed=observed), patch.object(optical, 'ordinary', return_value=observed):
                with self.assertRaisesRegex(RuntimeError, 'exact CSV size and SHA-256'):
                    optical.dataset_identity(Path('/synthetic/inert-observation.csv'))

    def test_small_changed_file_directory_and_symlink_refuse(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-dataset-input-') as directory:
            root = Path(directory)
            file = root / 'changed.csv'
            file.write_bytes(b'changed,ordinary,diagnostic,input\n')
            link = root / 'alias.csv'
            link.symlink_to(file)
            for path in (file, root, link):
                with self.subTest(path=path), self.assertRaises(RuntimeError):
                    optical.dataset_identity(path)

    def test_source_image_tool_and_installer_profile_guards_are_ast_identical(self):
        old, new = functions(original_optical), functions(optical)
        protected = ('sha', 'ordinary', 'load', 'assertion_asts', 'helper_asts',
                     'installer_arguments', 'complete_source', 'verify_image',
                     'runtime_tool_paths', 'continuation_arguments')
        for name in protected:
            self.assertEqual(old[name], new[name], name)
        protected_calls = {'installer_arguments', 'complete_source', 'verify_image', 'runtime_tool_paths'}
        self.assertEqual(calls(original_optical, 'verify', protected_calls),
                         calls(optical, 'verify', protected_calls))
        legacy = '4347f6c817d3556cd05d7ee8fb9acacf750e704f95efd8348116308352488172'
        self.assertIn(legacy, Path(optical.__file__).read_text())

    def test_family_guard_and_runtime_transform_functions_are_ast_identical(self):
        old, new = functions(original_combined), functions(combined)
        for name in ('load', 'sha', 'reviewed_optical', 'transformed_harness', 'expected_native'):
            self.assertEqual(old[name], new[name], name)

    def test_all_85_original_assertions_and_nested_helpers_are_unchanged(self):
        source = (optical.REPO / optical.HARNESS).read_text()
        self.assertEqual(len(optical.assertion_asts(source)), 85)
        for result in (optical.transformed_harness(source), combined.transformed_harness(source, optical)):
            self.assertEqual(optical.assertion_asts(source), optical.assertion_asts(result))
            self.assertEqual(optical.helper_asts(source), optical.helper_asts(result))
            compile(result, '<current-dataset-inert-runtime-assertions>', 'exec')

    def test_executed_runtime_changes_only_unconditional_profile_metadata(self):
        source = (optical.REPO / optical.HARNESS).read_text()
        pairs = ((original_optical.transformed_harness(source), optical.transformed_harness(source)),
                 (original_combined.transformed_harness(source, original_optical),
                  combined.transformed_harness(source, optical)))
        for old, new in pairs:
            self.assertEqual(new.count(NATIVE_METADATA), 1)
            self.assertEqual(new.replace(NATIVE_METADATA, '', 1), old)
            main = next(node for node in ast.parse(new).body
                        if isinstance(node, ast.FunctionDef) and node.name == 'main')
            # The metadata assignment is in main's body, not behind a successful
            # supplement condition; failures also identify the dataset profile.
            marker = ast.parse("report['dataset_profile'] = OPTICAL_BINDINGS['dataset_profile']").body[0]
            self.assertIn(ast.dump(marker, include_attributes=False),
                          [ast.dump(node, include_attributes=False) for node in main.body])

    def test_profile_metadata_keeps_original_and_replacement_distinct(self):
        profile = optical.DATASET_PROFILE
        self.assertEqual(profile['name'], 'engineering12-current-dataset')
        self.assertEqual(profile['original_dataset'], {
            'bytes': 13825304,
            'sha256': '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'})
        self.assertNotEqual(profile['original_dataset'], profile['selected_dataset'])
        self.assertFalse(profile['original_dataset_available'])
        self.assertFalse(profile['original_dataset_reproduced'])
        self.assertTrue(profile['diagnostic_input_only'])
        self.assertIn('not an original-dataset reproduction', profile['scope'])
        self.assertIn('or native capacity qualification', profile['scope'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
