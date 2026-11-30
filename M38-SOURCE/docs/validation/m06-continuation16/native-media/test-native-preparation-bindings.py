#!/usr/bin/env python3
"""Inert checks for the concrete provenance gaps found in independent review."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('preparation', Path(__file__).with_name('prepare-native-continuation.py'))
preparation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preparation)
NAMES = ['advanced', 'utm', 'granular_firewall', 'geo_qos', 'native_utm', 'native_coexistence',
         'native_advanced_services', 'native_dnssec', 'native_geo_management', 'native_geo_qos_advanced',
         'native_ssh', 'control_boundary']


class ProvenanceBindings(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / 'diagnostics').mkdir()
        self.targets = []
        for name in NAMES:
            path = self.root / 'diagnostics' / ('test-' + name)
            path.write_bytes(('inert fixture ' + name).encode())
            path.chmod(0o755)
            self.targets.append({'target': 'test:' + name,
                'preserved_diagnostic': {'path': str(path), **preparation.ordinary_identity(path)}})
        self.write_result()

    def write_result(self):
        (self.root / 'source-results.json').write_text(json.dumps({'targets': self.targets}))

    def test_complete_exact_diagnostics_accepted(self):
        self.assertEqual(len(preparation.verify_diagnostics(self.root)), 12)

    def test_substituted_diagnostic_rejected(self):
        (self.root / 'diagnostics/test-native_utm').write_bytes(b'replacement')
        with self.assertRaisesRegex(RuntimeError, 'differs'):
            preparation.verify_diagnostics(self.root)

    def test_diagnostic_symlink_rejected(self):
        path = self.root / 'diagnostics/test-native_utm'
        target = self.root / 'copy'
        target.write_bytes(path.read_bytes())
        target.chmod(0o755)
        path.unlink()
        path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, 'ordinary'):
            preparation.verify_diagnostics(self.root)

    def test_changed_execution_mode_rejected(self):
        (self.root / 'diagnostics/test-native_utm').chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, 'mode'):
            preparation.verify_diagnostics(self.root)

    def test_omitted_and_duplicate_target_refused(self):
        self.targets.pop()
        self.write_result()
        with self.assertRaisesRegex(RuntimeError, 'binding'):
            preparation.verify_diagnostics(self.root)
        self.targets.append(self.targets[0])
        self.write_result()
        with self.assertRaisesRegex(RuntimeError, 'binding'):
            preparation.verify_diagnostics(self.root)

    def test_relocated_diagnostic_binding_rejected(self):
        self.targets[0]['preserved_diagnostic']['path'] += '-other'
        self.write_result()
        with self.assertRaisesRegex(RuntimeError, 'differs'):
            preparation.verify_diagnostics(self.root)

    def test_alternate_dataset_cannot_claim_original(self):
        path = self.root / 'current.csv'
        path.write_bytes(b'"0","1","US","United States"\n')
        value = preparation.digest(path)
        self.assertEqual(preparation.verify_dataset(path, value, False)['sha256'], value)
        with self.assertRaisesRegex(RuntimeError, 'Original-input'):
            preparation.verify_dataset(path, value, True)
        with self.assertRaisesRegex(RuntimeError, 'digest'):
            preparation.verify_dataset(path, '0' * 64, False)

    def test_tree_inventory_includes_modes_and_extra_files(self):
        original = preparation.tree_records(self.root / 'diagnostics', '')
        (self.root / 'diagnostics/test-native_utm').chmod(0o644)
        self.assertNotEqual(preparation.tree_records(self.root / 'diagnostics', ''), original)
        (self.root / 'diagnostics/test-native_utm').chmod(0o755)
        (self.root / 'diagnostics/extra').write_text('extra')
        self.assertNotEqual(preparation.tree_records(self.root / 'diagnostics', ''), original)

    def test_absolute_directory_symlink_is_not_dereferenced(self):
        (self.root / 'diagnostics/external').symlink_to('/does-not-exist/aegis-fixture', target_is_directory=True)
        rows = preparation.tree_records(self.root / 'diagnostics', '')
        row = next(row for row in rows if row['path'] == 'external')
        self.assertEqual(row, {'path': 'external', 'kind': 'symlink', 'target': '/does-not-exist/aegis-fixture'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
