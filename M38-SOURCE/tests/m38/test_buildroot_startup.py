"""Exercise Buildroot's real post-build hook and the independent image verifier."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


BOARD = Path(__file__).resolve().parents[2] / 'appliance/buildroot/board/x86_64'
GATE = BOARD / 'verify-minimal-image.py'
spec = importlib.util.spec_from_file_location('aegis_minimal_gate', GATE)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
REPORTED = {'S50redis', 'S02sysctl', 'S50crond', 'S11modules', 'S01seedrng'}


class BuildrootStartup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.target = self.work / 'target'
        shutil.copytree(BOARD / 'overlay', self.target)
        self.services = self.target / 'etc/init.d'
        self.images = self.work / 'images'
        for path in ['etc/passwd', 'etc/shadow', 'etc/group', 'etc/inittab',
                     'usr/bin/aegis', 'usr/bin/redis-server', 'usr/bin/seedrng', 'usr/sbin/crond']:
            file = self.target / path
            file.parent.mkdir(exist_ok=True, parents=True)
            file.write_text('fixture\n')
        (self.target / 'var').mkdir()
        (self.target / 'var/log').symlink_to('../tmp')
        (self.target / 'etc/resolv.conf').symlink_to('../run/resolv.conf')
        efi = self.images / 'efi-part/EFI/BOOT/bootx64.efi'
        efi.parent.mkdir(parents=True)
        efi.write_bytes(b'fixture')
        for name in REPORTED | {'S01syslogd'}:
            (self.services / name).write_text('#!/bin/sh\n')
        build = self.work / 'build/linux-test'
        build.mkdir(parents=True)
        (build / '.config').write_text(''.join('CONFIG_' + n + '=y\n' for n in gate.REQUIRED_KERNEL))
        (self.work / '.config').write_text(''.join('BR2_PACKAGE_' + n + '=y\n' for n in gate.REQUIRED_PACKAGES))

    def check_image(self, expected):
        report = self.images / 'minimal-image-check.json'
        run = subprocess.run(['python3', str(GATE), '--build-dir', str(self.work / 'build'),
                              '--target', str(self.target), '--output', str(report)],
                             text=True, capture_output=True)
        self.assertEqual(run.returncode, int(bool(expected)), run.stdout + run.stderr)
        data = json.loads(report.read_text())
        self.assertEqual(set(data['failures']), {'unreviewed startup service: ' + n for n in expected})
        self.assertEqual(data['result'], 'FAIL' if expected else 'PASS')

    def finalize(self):
        subprocess.run(['sh', str(BOARD / 'post-build.sh'), str(self.target)], check=True,
                       env=dict(os.environ, BINARIES_DIR=str(self.images)))

    def test_reported_failure_then_repeatable_clean_target(self):
        self.check_image(REPORTED)
        (self.services / 'S60redis').write_text('older vendor name\n')
        for _ in range(2):
            self.finalize()
            self.check_image(set())
            self.assertFalse((self.services / 'S60redis').exists())
            self.assertTrue((self.services / 'S01syslogd').is_file())
            for entry in (BOARD / 'overlay/etc/init.d').iterdir():
                self.assertEqual(entry.read_bytes(), (self.services / entry.name).read_bytes())
            for binary in ['usr/bin/redis-server', 'usr/bin/seedrng', 'usr/sbin/crond']:
                self.assertEqual((self.target / binary).read_text(), 'fixture\n')

    def test_unreviewed_script_survives_cleanup_and_blocks_image(self):
        (self.services / 'S50other').touch()
        self.finalize()
        self.check_image({'S50other'})
