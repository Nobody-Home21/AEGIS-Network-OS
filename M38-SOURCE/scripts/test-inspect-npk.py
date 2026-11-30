#!/usr/bin/env python3
"""Negative bounds for the metadata inspector; no vendor package is required."""
import importlib.util
import lzma
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('inspect-npk.py')
SPEC = importlib.util.spec_from_file_location('inspect_npk', SCRIPT)
INSPECT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSPECT)


class InspectorBounds(unittest.TestCase):
    def rejected(self, source, output, diagnostic):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), '--input', str(source), '--output-dir', str(output)],
            capture_output=True, text=True, timeout=5, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(diagnostic, result.stderr)
        self.assertFalse((output / 'inventory.json').exists())

    def test_xz_rejects_oversize_trailing_streams_and_truncation(self):
        block = lzma.compress(b'x' * 8193)
        with self.assertRaises(ValueError):
            INSPECT.xz(block, 8192)
        valid = lzma.compress(b'bounded metadata')
        self.assertEqual(INSPECT.xz(valid, 8192), b'bounded metadata')
        for malformed in [valid + valid, valid[:-1]]:
            with self.assertRaises(ValueError):
                INSPECT.xz(malformed, 8192)

    def test_invalid_outer_header_and_section_explosion_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.npk'
            source.write_bytes(struct.pack('<II', 0xbad0f11e, 500))
            self.rejected(source, root / 'bad-header', 'package header mismatch')
            payload = struct.pack('<HI', 0, 0) * 4097
            source.write_bytes(struct.pack('<II', 0xbad0f11e, len(payload)) + payload)
            self.rejected(source, root / 'bad-count', 'section count exceeds bound')

    def test_oversized_and_nonregular_inputs_are_rejected_without_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'oversized.npk'
            with source.open('wb') as handle:
                handle.truncate(INSPECT.MAX_INPUT + 1)
            self.rejected(source, root / 'oversized-output', 'regular file within')
            self.rejected(root, root / 'directory-output', 'Inspection rejected')
            if hasattr(INSPECT.os, 'O_NOFOLLOW'):
                link = root / 'input-link.npk'
                link.symlink_to(source)
                self.rejected(link, root / 'symlink-output', 'Inspection rejected')


if __name__ == '__main__':
    unittest.main()
