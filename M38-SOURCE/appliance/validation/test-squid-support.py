#!/usr/bin/env python3
"""Check canonical source-profile Squid support files using private fixtures."""
import importlib.util
from pathlib import Path
import stat
import tempfile
import unittest


PATH = Path(__file__).parents[1] / 'buildroot/board/x86_64/normalize-squid-support.py'
SPEC = importlib.util.spec_from_file_location('squid_support', PATH)
SUPPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUPPORT)


class SquidSupportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-squid-support-')
        self.addCleanup(self.temporary.cleanup)
        self.target = Path(self.temporary.name) / 'target'
        (self.target / 'etc').mkdir(parents=True, mode=0o755)
        self.source = self.target / SUPPORT.SOURCE
        self.source.write_bytes(b'# Source package fixture\n\\.txt$ text/plain ascii +download\n')
        self.source.chmod(0o644)
        self.destination = self.target / SUPPORT.DESTINATION

    def test_exact_copy_preserves_source_and_is_idempotent(self):
        before = self.source.read_bytes()
        report = SUPPORT.normalize(self.target)
        self.assertEqual(report, SUPPORT.normalize(self.target))
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(self.destination.read_bytes(), before)
        self.assertFalse(self.destination.is_symlink())
        self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o644)
        self.assertEqual(report['bytes'], len(before))

    def test_missing_empty_or_oversized_source_is_rejected(self):
        self.source.unlink()
        with self.assertRaises(FileNotFoundError):
            SUPPORT.normalize(self.target)
        for data in [b'', b'x' * (SUPPORT.MAXIMUM_BYTES + 1)]:
            self.source.write_bytes(data)
            with self.assertRaises(ValueError):
                SUPPORT.normalize(self.target)
        self.assertFalse(self.destination.exists())

    def test_source_symlink_and_nonregular_file_are_rejected(self):
        original = self.target / 'original'
        self.source.rename(original)
        self.source.symlink_to(original)
        with self.assertRaises(ValueError):
            SUPPORT.normalize(self.target)
        self.source.unlink()
        self.source.mkdir()
        with self.assertRaises(ValueError):
            SUPPORT.normalize(self.target)

    def test_unsafe_source_modes_are_rejected(self):
        for mode in [0o664, 0o646, 0o4644, 0o2644]:
            with self.subTest(mode=oct(mode)):
                self.source.chmod(mode)
                with self.assertRaises(ValueError):
                    SUPPORT.normalize(self.target)

    def test_destination_conflict_and_symlink_are_not_replaced(self):
        self.destination.parent.mkdir(parents=True)
        self.destination.write_bytes(b'conflicting package bytes\n')
        with self.assertRaises(ValueError):
            SUPPORT.normalize(self.target)
        self.assertEqual(self.destination.read_bytes(), b'conflicting package bytes\n')
        self.destination.unlink()
        self.destination.symlink_to(self.source)
        with self.assertRaises(ValueError):
            SUPPORT.normalize(self.target)
        self.assertTrue(self.destination.is_symlink())

    def test_symlink_or_writable_destination_parent_is_rejected(self):
        outside = Path(self.temporary.name) / 'outside'
        outside.mkdir()
        (self.target / 'usr').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            SUPPORT.normalize(self.target)
        self.assertEqual(list(outside.iterdir()), [])
        (self.target / 'usr').unlink()
        (self.target / 'usr').mkdir(mode=0o755)
        (self.target / 'usr').chmod(0o777)
        with self.assertRaises(ValueError):
            SUPPORT.normalize(self.target)

    def test_target_alias_and_host_root_are_rejected(self):
        alias = Path(self.temporary.name) / 'alias'
        alias.symlink_to(self.target, target_is_directory=True)
        with self.assertRaises(ValueError):
            SUPPORT.normalize(alias)
        with self.assertRaises(ValueError):
            SUPPORT.normalize(Path('/'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
