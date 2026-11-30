#!/usr/bin/env python3
"""Identity fixture safety checks; no guest, keys, network, or product mutation."""
import gzip
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    'update_lifecycle', Path(__file__).with_name('update-lifecycle-check.py'))
LIFECYCLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LIFECYCLE)
BASELINE = {'schema_version': 1, 'product': 'aegis-network-os',
            'architecture': 'x86_64', 'compatibility': 'aegis-x86_64-grub-v1',
            'version': '0.3.0', 'sequence': 300, 'state_schema': 1}


def entry(name, data, mode=0o100644, uid=0, gid=0, links=1):
    name = name.encode() + b'\0'
    fields = [1, mode, uid, gid, links, 0, len(data), 0, 0, 0, 0, len(name), 0]
    header = b'070701' + b''.join(f'{field:08x}'.encode() for field in fields)
    return header + name + b'\0' * ((-110-len(name)) % 4) + data + b'\0' * (-len(data) % 4)


def archive(*entries):
    return gzip.compress(b''.join(entries) + entry('TRAILER!!!', b'', mode=0), mtime=0)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.source = self.directory / 'baseline.gz'

    def write(self, *entries):
        self.source.write_bytes(archive(*entries))

    def test_reads_exact_baseline_and_derives_both_later_identities(self):
        self.write(entry('etc/aegis/release.json', json.dumps(BASELINE).encode()))
        baseline = LIFECYCLE.read_identity(self.source)
        self.assertEqual(baseline, BASELINE)
        first, second = LIFECYCLE.candidate_identities(baseline)
        self.assertEqual((first['sequence'], second['sequence']), (301, 302))
        self.assertEqual(first['version'], '0.3.0-lifecycle.301')
        self.assertEqual(second['version'], '0.3.0-lifecycle.302')
        self.assertEqual(BASELINE['sequence'], 300)

    def test_repack_changes_identity_only_and_round_trips(self):
        payload = entry('usr/bin/example', b'unchanged product bytes\0\xff', mode=0o100755)
        self.write(entry('./etc/aegis/release.json', json.dumps(BASELINE).encode()), payload)
        target = self.directory / 'candidate.gz'
        candidate = LIFECYCLE.candidate_identities(BASELINE)[0]
        LIFECYCLE.repack_identity(self.source, target, candidate)
        self.assertEqual(LIFECYCLE.read_identity(target), candidate)
        self.assertIn(payload, gzip.decompress(target.read_bytes()))
        self.assertEqual(LIFECYCLE.read_identity(self.source), BASELINE)

    def test_generation_four_candidates_preserve_compatibility_without_cross_generation_downgrade(self):
        baseline = dict(BASELINE, version='0.6.0', sequence=600, state_schema=4)
        first, second = LIFECYCLE.candidate_identities(baseline)
        self.assertEqual((first['sequence'],second['sequence']), (601,602))
        self.assertEqual((first['state_schema'],second['state_schema']), (4,4))
        for generation in (1,2,3,5):
            with self.assertRaises(RuntimeError):
                LIFECYCLE.validate_identity(dict(baseline,state_schema=generation))

    def test_duplicate_missing_unsafe_and_truncated_identity_rejected(self):
        identity = entry('etc/aegis/release.json', json.dumps(BASELINE).encode())
        for content in (archive(identity, identity), archive(),
                        archive(entry('etc/aegis/release.json', b'{}', mode=0o120777)),
                        archive(entry('etc/aegis/release.json', json.dumps(BASELINE).encode(), uid=1)),
                        archive(entry('etc/aegis/release.json', json.dumps(BASELINE).encode(), mode=0o100666)),
                        gzip.compress(gzip.decompress(archive(identity))[:-7], mtime=0)):
            with self.subTest(content_size=len(content)):
                self.source.write_bytes(content)
                with self.assertRaises((RuntimeError, ValueError)):
                    LIFECYCLE.read_identity(self.source)

    def test_unsupported_identity_and_sequence_exhaustion_rejected(self):
        for changes in ({'sequence': True}, {'sequence': 0}, {'sequence': 2**64},
                        {'state_schema': 2}, {'version': 'shell;input'},
                        {'unexpected': True}):
            with self.subTest(changes=changes):
                with self.assertRaises(RuntimeError):
                    LIFECYCLE.validate_identity(dict(BASELINE, **changes))
        with self.assertRaises(RuntimeError):
            LIFECYCLE.candidate_identities(dict(BASELINE, sequence=2**64-2))


if __name__ == '__main__':
    unittest.main()
