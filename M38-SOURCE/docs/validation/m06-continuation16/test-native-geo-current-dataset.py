#!/usr/bin/env python3
"""Inert parser and preservation guards; never run the native shell."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('current_geo_profile', HERE / 'derive-native-geo-current-dataset.py')
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_path = HERE.parents[2] / 'tests/native-geo-full-database.sh'
        cls.original = cls.original_path.read_bytes()
        cls.csv = Path(os.environ.get('AEGIS_CURRENT_GEO_CSV', '/workspace/scratch/b970c68c70bb/runtime/native-inputs/current-geo/IP2LOCATION-LITE-DB1.CSV'))
        cls.data = profile.ordinary(cls.csv, 128 * 1024 * 1024)
        cls.analysis = profile.analyze(cls.data)

    def test_actual_current_identity_and_independent_counts(self):
        self.assertEqual((len(self.data), profile.sha(self.data)), (profile.CURRENT_BYTES, profile.CURRENT_SHA256))
        self.assertEqual((self.analysis['row_count'], self.analysis['unknown_range_count'], self.analysis['country_count']), (288385, 5184, 245))
        self.assertEqual((self.analysis['alternating']['selected_countries'], self.analysis['alternating']['merged_intervals'], self.analysis['all']['merged_intervals']), (123, 78641, 5183))
        self.assertEqual((self.analysis['first_start'], self.analysis['last_end'], self.analysis['internal_gap_count']), (0, 2**32 - 1, 0))

    def test_selected_rows_exclude_unknown_and_catalog_is_alphabetical(self):
        codes = [row['code'] for row in self.analysis['country_catalog']]
        self.assertEqual(codes, sorted(set(codes)))
        self.assertNotIn('-', codes)
        self.assertEqual(self.analysis['alternating']['country_codes'], codes[::2])
        self.assertEqual(self.analysis['all']['selected_raw_rows'], self.analysis['row_count'] - self.analysis['unknown_range_count'])

    def test_merging_adjacent_selected_countries_preserves_unknown_gaps(self):
        value = profile.analyze(b'0,4,AA,A\n5,9,BB,B\n10,19,-,-\n20,29,AA,A\n30,39,BB,B\n')
        self.assertEqual(value['default']['merged_intervals'], 0)
        self.assertEqual(value['alternating']['merged_intervals'], 2)
        self.assertEqual(value['all']['selected_raw_rows'], 4)
        self.assertEqual(value['all']['merged_intervals'], 2)
        self.assertEqual(value['all']['selected_addresses'], 30)

    def test_overlapping_range_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'overlapping'):
            profile.analyze(b'0,5,AA,A\n5,9,BB,B\n')

    def test_unordered_range_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'Unordered'):
            profile.analyze(b'5,9,BB,B\n0,4,AA,A\n')

    def test_out_of_family_endpoint_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'IPv4'):
            profile.analyze(b'0,4294967296,AA,A\n')

    def test_nondigit_or_inverted_endpoints_refused(self):
        for data in (b'-1,2,AA,A\n', b'2,1,AA,A\n'):
            with self.subTest(data=data), self.assertRaises(RuntimeError):
                profile.analyze(data)

    def test_lowercase_code_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'country code'):
            profile.analyze(b'0,1,aa,A\n')

    def test_reserved_unknown_name_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'country name'):
            profile.analyze(b'0,1,-,Unknown\n')

    def test_inconsistent_country_name_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'Inconsistent'):
            profile.analyze(b'0,1,AA,A\n2,3,AA,Other\n')

    def test_quoted_csv_and_header_accepted_without_naive_splitting(self):
        value = profile.analyze('\ufeffip_from,ip_to,country_code,country_name\r\n0,1,AA,"A, ""quoted"" name"\r\n'.encode())
        self.assertTrue(value['header_present'])
        self.assertEqual(value['country_catalog'][0]['name'], 'A, "quoted" name')

    def test_control_characters_and_width_drift_refused(self):
        for data in (b'0,1,AA,"A\nB"\n', b'0,1,AA,A\n2,3,BB,B,extra\n'):
            with self.subTest(data=data), self.assertRaises(RuntimeError):
                profile.analyze(data)

    def test_historical_assertion_change_refused(self):
        changed = self.original.replace(b'run_stage import 180', b'run_stage import 181')
        with self.assertRaisesRegex(RuntimeError, 'Historical.*identity changed'):
            profile.derive(changed, self.analysis)

    def test_exactly_eight_reversible_changes_and_all_native_commands_preserved(self):
        derived, transforms = profile.derive(self.original, self.analysis)
        self.assertEqual(len(transforms), 8)
        restored = derived.decode()
        for change in reversed(transforms):
            self.assertEqual(restored.count(change['after']), 1)
            restored = restored.replace(change['after'], change['before'], 1)
        self.assertEqual(restored.encode(), self.original)
        unchanged = lambda data: [line for line in data.decode().splitlines() if re.search(r'(run_stage|timeout|ns/net|withdraw_tables|trap cleanup|native_intervals|default_digest|initial-state|list tables)', line)]
        self.assertEqual(unchanged(derived), unchanged(self.original))
        self.assertIn(b'original_dataset_reproduced:false', derived)
        self.assertEqual(derived.count(b'original_dataset_reproduced=false'), 2)

    def test_different_catalog_shape_refused(self):
        analysis = dict(self.analysis, country_count=244)
        with self.assertRaisesRegex(RuntimeError, 'catalog shape'):
            profile.derive(self.original, analysis)

    def test_default_plan_reads_no_inputs(self):
        output = io.StringIO()
        with patch.object(sys, 'argv', ['derive']), patch.object(profile, 'ordinary', side_effect=AssertionError('input read')), contextlib.redirect_stdout(output):
            profile.main()
        result = json.loads(output.getvalue())
        self.assertFalse(result['inputs_read'])
        self.assertFalse(result['original_dataset_reproduced'])
        self.assertFalse(result['native_execution'])

    def test_wrong_current_csv_identity_refused_before_parse(self):
        with patch.object(sys, 'argv', ['derive', '--check-only', '--csv', 'current.csv', '--historical-script', 'old.sh']), patch.object(profile, 'ordinary', return_value=b'0,1,AA,A\n'), patch.object(profile, 'analyze', side_effect=AssertionError('unbound parse')):
            with self.assertRaisesRegex(RuntimeError, 'CSV identity differs'):
                profile.main()

    def test_symlink_input_refused_before_target_read(self):
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / 'input.csv'
            link.symlink_to(self.csv)
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('symlink target read')):
                with self.assertRaisesRegex(RuntimeError, 'Ordinary bounded file'):
                    profile.ordinary(link, 128 * 1024 * 1024)


if __name__ == '__main__':
    unittest.main(verbosity=2)
