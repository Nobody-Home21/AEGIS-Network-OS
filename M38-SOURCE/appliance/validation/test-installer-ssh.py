#!/usr/bin/env python3
"""Offline counter-receipt guards; no SSH connection or native nft invocation."""
import copy
import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location('installer_ssh', Path(__file__).with_name('installer-boot-check.py'))
INSTALLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALLER)


def fixture():
    return {'nftables': [{'metainfo': {'json_schema_version': 1}}, {'rule': {
        'family': 'inet', 'table': 'aegis', 'chain': 'input', 'handle': 23,
        'comment': 'protected:ssh-source',
        'expr': [{'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 22}},
                 {'counter': {'packets': 0, 'bytes': 0}}, {'drop': None}]}}]}


class NativeSshCounterReceiptTests(unittest.TestCase):
    def test_zero_and_increased_counter_keep_the_same_rule_identity(self):
        value = fixture()
        before = INSTALLER.ssh_ingress_counter(value)
        value['nftables'][1]['rule']['expr'][1]['counter'].update(packets=3, bytes=180)
        after = INSTALLER.ssh_ingress_counter(value)
        self.assertEqual(before['packets'], 0)
        self.assertEqual(after['packets'], 3)
        self.assertEqual(before['rule_sha256'], after['rule_sha256'])
        value['nftables'][1]['rule']['handle'] = 24
        self.assertNotEqual(before['rule_sha256'], INSTALLER.ssh_ingress_counter(value)['rule_sha256'])

    def test_wrong_location_comment_port_or_verdict_is_refused(self):
        for field, invalid in [('family', 'ip'), ('table', 'foreign'), ('chain', 'forward'),
                               ('comment', 'unrelated')]:
            with self.subTest(field=field):
                value = fixture()
                value['nftables'][1]['rule'][field] = invalid
                with self.assertRaises(RuntimeError):
                    INSTALLER.ssh_ingress_counter(value)
        for index, replacement in [(0, {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 23}}),
                                   (2, {'accept': None})]:
            value = fixture()
            value['nftables'][1]['rule']['expr'][index] = replacement
            with self.assertRaises(RuntimeError):
                INSTALLER.ssh_ingress_counter(value)

    def test_missing_or_duplicate_native_rule_is_refused(self):
        for value in [None, {}, {'nftables': []}, {'nftables': 'invalid'}]:
            with self.subTest(value=value):
                with self.assertRaises(RuntimeError):
                    INSTALLER.ssh_ingress_counter(value)
        value = fixture()
        value['nftables'].append(copy.deepcopy(value['nftables'][1]))
        with self.assertRaises(RuntimeError):
            INSTALLER.ssh_ingress_counter(value)

    def test_malformed_or_ambiguous_counters_are_refused(self):
        for invalid in [True, -1, 2**64, '3', None]:
            for field in ['packets', 'bytes']:
                with self.subTest(field=field, invalid=invalid):
                    value = fixture()
                    value['nftables'][1]['rule']['expr'][1]['counter'][field] = invalid
                    with self.assertRaises(RuntimeError):
                        INSTALLER.ssh_ingress_counter(value)
        for extra in [{'counter': {'packets': 1, 'bytes': 60}}, 'counter']:
            value = fixture()
            value['nftables'][1]['rule']['expr'].append(extra)
            with self.assertRaises(RuntimeError):
                INSTALLER.ssh_ingress_counter(value)
        value = fixture()
        value['nftables'][1]['rule']['expr'][1]['counter']['name'] = 'named-observation'
        with self.assertRaises(RuntimeError):
            INSTALLER.ssh_ingress_counter(value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
