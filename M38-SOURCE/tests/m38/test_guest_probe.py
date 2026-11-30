"""Test guest evidence detection, split serial output, failure and timeout handling."""
import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
check = runpy.run_path(str(ROOT/'scripts/verify-guest-root.py'))['check']


class GuestProbe(unittest.TestCase):
    def test_only_complete_matching_guest_attestation_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            images = Path(tmp)
            for name in ('rootfs.squashfs','rootfs.cpio.gz','bzImage','aegis-x86_64.iso'):
                (images/name).write_bytes(name.encode())
            exe = images/'test-emulator'
            sha = hashlib.sha256(b'rootfs.squashfs').hexdigest()
            prefix = 'AEGIS mounted verified SquashFS source=optical sha256='
            def emulator(script):
                exe.write_text('#!/bin/sh\n' + script)
                exe.chmod(0o755)
            emulator(f"printf '{prefix}'; sleep 0.03; printf '{sha}\\r\\n'")
            self.assertTrue(check(images, exe, 2)['passed'])
            for line in (prefix+'0'*64, 'kernel args: '+prefix+sha, 'Kernel panic'):
                emulator(f"printf '%s\\n' '{line}'")
                with self.assertRaises(RuntimeError):
                    check(images, exe, 2)
            emulator('exec sleep 3')
            with self.assertRaisesRegex(RuntimeError, 'timed out'):
                check(images, exe, .05)
