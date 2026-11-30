#!/usr/bin/env python3
"""Guard regressions; these tests never construct or qualify an appliance image."""
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
REAL_REPO = HERE.parents[1]
spec = importlib.util.spec_from_file_location('engineering_continuation', HERE / 'derive-engineering-continuation.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class SourceGuards(unittest.TestCase):
    """Synthetic receipts exercise acceptance/refusal, not real source PASS claims."""
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-continuation-guard-')
        self.addCleanup(self.temporary.cleanup)
        base = Path(self.temporary.name)
        self.repo, self.source = base / 'repo', base / 'qualification'
        self.repo.mkdir()
        self.source.mkdir()
        for name in builder.REQUIRED_SOURCE:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'// Synthetic inert guard fixture\n')
            path.chmod(0o644)
        shutil.copyfile(REAL_REPO / 'scripts/qualify-source.py', self.repo / 'scripts/qualify-source.py')
        (self.repo / 'Cargo.toml').write_text('[package]\nname="fixture"\nversion="0.1.0"\n'
            '[lib]\nname="aegis"\npath="src/lib.rs"\n'
            '[[bin]]\nname="aegis"\npath="src/main.rs"\n')
        for name in ['src/lib.rs', 'tests/native_utm.rs', 'tests/additional.rs']:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'// Synthetic source, not compiled by this guard test\n')
        self.qualifier = builder.module('continuation_test_qualifier', self.repo / 'scripts/qualify-source.py')
        rows = self.qualifier.snapshot(self.repo, self.source / 'frozen-inputs.tar.gz')
        (self.source / 'bin').mkdir()
        (self.source / 'bin/aegis').write_bytes(b'Synthetic inert controller bytes; never executed\n')
        controller = builder.identity(self.source / 'bin/aegis')
        self.controller_hash = controller['sha256']
        self.frozen = {'repository': str(self.repo), 'inputs': rows, 'external_cargo_configs': [],
                       'snapshot': builder.identity(self.source / 'frozen-inputs.tar.gz')}
        targets = [{'target': name, 'result': 'PASS', 'passed': 1, 'failed': 0, 'ignored': 0,
                    'filtered': 0, 'measured': 0}
                   for name in ['bin:aegis', 'lib:aegis', 'doc:aegis', 'test:native_utm', 'test:additional']]
        self.results = {'repository': str(self.repo), 'result': 'PASS', 'test_profile': 'release',
                        'all_inputs_unchanged': True, 'production_inputs_unchanged': True,
                        'final_changed_paths': [], 'native_execution': False, 'native_ignored_tests_are_passes': False,
                        'controller': controller, 'targets': targets,
                        'expected_targets': [t['target'] for t in targets], 'suite_results': len(targets),
                        'passed': len(targets), 'failed': 0, 'ignored': 0}
        self.bound = {'controller': controller, 'source_matrix_complete': True}
        self.seal()

    def seal(self):
        (self.source / 'frozen-inputs.json').write_text(json.dumps(self.frozen))
        self.manifest_hash = builder.digest(self.source / 'frozen-inputs.json')
        self.results['frozen_manifest_sha256'] = self.manifest_hash
        (self.source / 'source-results.json').write_text(json.dumps(self.results))
        self.bound['frozen_manifest_sha256'] = self.manifest_hash
        self.bound['source_results_sha256'] = builder.digest(self.source / 'source-results.json')
        (self.source / 'controller.json').write_text(json.dumps(self.bound))

    def verify(self):
        return builder.verify_source(self.repo, self.source, self.manifest_hash, self.controller_hash)

    def test_complete_exact_synthetic_receipts_are_accepted_without_execution(self):
        frozen, results = self.verify()
        self.assertEqual(len(frozen['inputs']), len(builder.REQUIRED_SOURCE) + 3)
        self.assertEqual(results['result'], 'PASS')

    def test_unfinished_or_failed_qualification_is_refused(self):
        self.bound['source_matrix_complete'] = False
        self.seal()
        with self.assertRaisesRegex(RuntimeError, 'complete matching'):
            self.verify()
        self.bound['source_matrix_complete'] = True
        self.results['result'] = 'FAIL'
        self.seal()
        with self.assertRaisesRegex(RuntimeError, 'complete matching'):
            self.verify()

    def test_same_length_source_change_is_refused(self):
        path = self.repo / 'src/main.rs'
        data, saved = path.read_bytes(), path.stat()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        os.utime(path, ns=(saved.st_atime_ns, saved.st_mtime_ns))
        with self.assertRaisesRegex(RuntimeError, 'Frozen source changed'):
            self.verify()

    def test_same_length_controller_change_is_refused(self):
        path = self.source / 'bin/aegis'
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        with self.assertRaisesRegex(RuntimeError, 'controller changed'):
            self.verify()

    def test_unregistered_source_and_symlink_ancestor_are_refused(self):
        added = self.repo / 'src/unregistered.rs'
        added.write_text('unregistered input')
        with self.assertRaisesRegex(RuntimeError, 'added or missing'):
            self.verify()
        added.unlink()
        original = self.repo / 'src'
        moved = self.repo.parent / 'moved-source'
        original.rename(moved)
        original.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, 'symlink ancestor'):
            self.verify()

    def test_rebound_archive_digest_cannot_hide_substituted_source_bytes(self):
        path = self.source / 'frozen-inputs.tar.gz'
        with path.open('wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode='w') as archive:
                for row in self.frozen['inputs']:
                    data = (self.repo / row['path']).read_bytes()
                    if row['path'] == 'src/main.rs':
                        data = bytes([data[0] ^ 1]) + data[1:]
                    member = tarfile.TarInfo(row['path'])
                    member.size, member.mode = len(data), row['mode']
                    member.mtime = member.uid = member.gid = 0
                    archive.addfile(member, io.BytesIO(data))
        self.frozen['snapshot'] = builder.identity(path)
        self.seal()
        with self.assertRaisesRegex(RuntimeError, 'archive content differs'):
            self.verify()

    def test_missing_duplicate_or_filtered_target_cannot_be_a_complete_matrix(self):
        saved = copy.deepcopy(self.results)
        for mutate in [lambda x: x['targets'].pop(),
                       lambda x: x['targets'].append(copy.deepcopy(x['targets'][0])),
                       lambda x: x['targets'][0].update(filtered=1)]:
            with self.subTest(mutation=mutate):
                self.results = copy.deepcopy(saved)
                mutate(self.results)
                self.seal()
                with self.assertRaisesRegex(RuntimeError, 'matrix|filtered'):
                    self.verify()

    def test_joint_target_omission_with_resealed_receipts_is_refused(self):
        self.results['targets'] = [t for t in self.results['targets'] if t['target'] != 'test:additional']
        self.results['expected_targets'].remove('test:additional')
        self.results['suite_results'] -= 1
        self.results['passed'] -= 1
        self.seal()
        with self.assertRaisesRegex(RuntimeError, 'matrix is incomplete'):
            self.verify()

    def test_mutated_source_result_receipt_is_refused(self):
        path = self.source / 'source-results.json'
        path.write_text(path.read_text() + ' ')
        with self.assertRaisesRegex(RuntimeError, 'complete matching'):
            self.verify()

    def test_mismatched_archive_and_duplicate_frozen_path_are_refused(self):
        path = self.source / 'frozen-inputs.tar.gz'
        with path.open('ab') as output:
            output.write(b'tamper')
        with self.assertRaisesRegex(RuntimeError, 'archive identity changed'):
            self.verify()
        self.frozen['inputs'].append(copy.deepcopy(self.frozen['inputs'][0]))
        self.seal()
        with self.assertRaisesRegex(RuntimeError, 'Duplicate frozen'):
            self.verify()


class PreservedImageGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.foundation, cls.inventory = builder.load_foundation(REAL_REPO)

    def replacements(self):
        return {name: {'bytes': int(self.inventory[name]['size_or_device']) + 1,
                       'sha256': hashlib.sha256(name.encode()).hexdigest()}
                for name in builder.ALLOWED_CHANGES}

    def changed_root(self):
        value = copy.deepcopy(self.inventory)
        replacements = self.replacements()
        for name, record in replacements.items():
            value[name].update(size_or_device=str(record['bytes']), sha256=record['sha256'])
        return value, replacements

    def test_exact_three_file_delta_preserves_complete_native_inventory(self):
        current, replacements = self.changed_root()
        receipt = builder.verify_root_delta(self.inventory, current, replacements)
        self.assertTrue(receipt['only_expected_runtime_files_changed'])
        self.assertEqual(receipt['previous_entries'], 4733)

    def test_dependency_mode_and_path_changes_are_refused(self):
        for case in ('dependency', 'mode', 'added', 'removed'):
            current, replacements = self.changed_root()
            if case == 'dependency':
                current['usr/sbin/squid']['sha256'] = '0' * 64
            elif case == 'mode':
                current['usr']['mode'] = 'drwxrwxrwx'
            elif case == 'added':
                current['unknown'] = copy.deepcopy(current['etc/aegis/release.json'])
            else:
                del current['usr/sbin/squid']
            with self.subTest(case=case), self.assertRaisesRegex(RuntimeError, 'exact replacement scope'):
                builder.verify_root_delta(self.inventory, current, replacements)

    def test_replacement_hash_owner_permissions_and_links_are_enforced(self):
        for key, value in [('sha256', '0' * 64), ('owner', '1000/1000'), ('mode', '-rwxrwxrwx'), ('links', 2)]:
            current, replacements = self.changed_root()
            current['usr/bin/aegis'][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, 'authority metadata'):
                builder.verify_root_delta(self.inventory, current, replacements)

    def test_altered_historical_inventory_cannot_supply_its_own_allowlist(self):
        with tempfile.TemporaryDirectory(prefix='aegis-history-refusal-') as temporary:
            repo = Path(temporary)
            history = repo / builder.HISTORY
            history.mkdir(parents=True)
            shutil.copyfile(REAL_REPO / builder.HISTORY / 'IMAGE-MANIFEST.json', history / 'IMAGE-MANIFEST.json')
            changed = copy.deepcopy(self.inventory)
            changed['usr/sbin/squid']['sha256'] = '0' * 64
            (history / 'candidate10-root-inventory.json').write_text(json.dumps(changed))
            with self.assertRaisesRegex(RuntimeError, 'inventory changed'):
                builder.load_foundation(repo)

    def test_extracted_root_rejects_file_changes_and_unlisted_paths(self):
        with tempfile.TemporaryDirectory(prefix='aegis-root-refusal-') as temporary:
            root = Path(temporary)
            root.chmod(0o755)
            file = root / 'payload'
            file.write_bytes(b'original')
            file.chmod(0o644)
            entries = {'': {'mode': 'drwxr-xr-x', 'owner': '0/0', 'size_or_device': '0', 'timestamp': '1970-01-01 00:00:00'},
                       'payload': {'mode': '-rw-r--r--', 'owner': '0/0', 'size_or_device': '8', 'timestamp': '1970-01-01 00:00:00'}}
            baseline = builder.verify_extracted(root, entries)
            file.write_bytes(b'altered!')
            self.assertNotEqual(builder.verify_extracted(root, entries), baseline)
            (root / 'extra').write_bytes(b'x')
            with self.assertRaisesRegex(RuntimeError, 'paths differ'):
                builder.verify_extracted(root, entries)

    def test_absolute_symlink_is_recorded_without_reading_its_outside_target(self):
        with tempfile.TemporaryDirectory(prefix='aegis-link-refusal-') as temporary:
            base = Path(temporary)
            root = base / 'root'
            root.mkdir(mode=0o755)
            outside = base / 'outside'
            outside.write_bytes(b'Outside contents are not an image input')
            link = root / 'external'
            link.symlink_to(outside)
            entries = {'': {'mode': 'drwxr-xr-x', 'owner': '0/0', 'size_or_device': '0', 'timestamp': '1970-01-01 00:00:00'},
                       'external': {'mode': 'lrwxrwxrwx', 'owner': '0/0', 'size_or_device': str(len(str(outside))),
                                    'timestamp': '1970-01-01 00:00:00', 'target': str(outside)}}
            with mock.patch.object(builder, 'digest', side_effect=AssertionError('A symlink target must not be hashed')):
                self.assertEqual(builder.verify_extracted(root, entries), entries)
                link.unlink()
                link.symlink_to(base / 'different-outside-target')
                with self.assertRaisesRegex(RuntimeError, 'symlink differs'):
                    builder.verify_extracted(root, entries)

    def test_default_plan_neither_reads_missing_inputs_nor_creates_output(self):
        with tempfile.TemporaryDirectory(prefix='aegis-plan-only-') as temporary:
            root = Path(temporary)
            output = root / 'uncreated'
            result = subprocess.run([sys.executable, str(HERE / 'derive-engineering-continuation.py'),
                '--source-dir', str(root / 'missing-source'), '--source-manifest-sha256', '0' * 64,
                '--controller-sha256', '1' * 64, '--baseline-iso', str(root / 'missing.iso'),
                '--tool-root', str(root / 'missing-tools'), '--output', str(output)],
                text=True, capture_output=True, timeout=10, check=True)
            plan = json.loads(result.stdout)
            self.assertEqual(plan['mode'], 'plan_only')
            self.assertFalse(plan['image_built'])
            self.assertFalse(output.exists())
            self.assertEqual(plan['source_delta_allowances'], [])
            self.assertEqual(plan['release']['version'], '0.6.0-engineering12')


if __name__ == '__main__':
    unittest.main()
