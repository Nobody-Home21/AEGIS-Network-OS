#!/usr/bin/env python3
"""Exercise release packaging boundaries using entirely synthetic projects."""
import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
import zipfile


PACKAGER = Path(__file__).with_name('package-release.py').resolve()
SOURCE_ROOTS = ['src', 'web', 'config', 'tests', 'scripts', 'appliance', 'docs', 'third-party']


class PackageReleaseBoundary(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-package-test-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.project = self.base / 'project'
        self.project.mkdir()
        for name in SOURCE_ROOTS:
            (self.project / name).mkdir()
        shutil.copyfile(PACKAGER, self.project / 'scripts/package-release.py')
        for name in ['.gitignore', 'Cargo.lock', 'Makefile', 'LICENSE', 'NOTICE', 'README.md',
                     'SECURITY.md', 'package.json', 'package-lock.json']:
            (self.project / name).write_text('Synthetic packaging fixture.\n')
        (self.project / 'Cargo.toml').write_text('[package]\nname="aegis-network-os"\nversion="0.5.0"\n')
        self.binary = self.project / 'target/release/aegis'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b'synthetic binary fixture; never executed')
        self.output = self.project / 'release'
        self.archive = self.output / 'aegis-network-os-0.5.0.zip'

    def invoke(self, *arguments):
        return subprocess.run(['python3', 'scripts/package-release.py', '--output-dir', 'release',
                               *map(str, arguments)], cwd=self.project, text=True,
                              capture_output=True, timeout=20)

    def assert_refused(self, result, message):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertFalse(self.archive.exists(), 'Invalid input must be rejected before archive creation')

    def test_current_source_paths_and_explicit_sidecars_without_runtime_trees(self):
        names = ['src/routing.rs', 'src/bridge_vlan.rs', 'appliance/validation/core-image.py',
                 'docs/CORE-NETWORK-0.5.md']
        for name in names:
            path = self.project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('Synthetic source fixture.\n')
        excluded = ['.tools/build-tool', '.validation/private-capture.pcap', '.state/token',
                    'routeros-fixture.npk', 'target/debug/runtime-output']
        for name in excluded:
            path = self.project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('Synthetic excluded fixture.\n')
        notice = self.base / 'notices-fixture.tar.gz'
        kernel = self.base / 'kernel-evidence-fixture.tar.gz'
        notice.write_bytes(b'synthetic notices accompanying artifact')
        kernel.write_bytes(b'synthetic kernel accompanying artifact')
        result = self.invoke('--additional-artifact', notice, '--additional-artifact', kernel)
        self.assertEqual(result.returncode, 0, result.stderr)
        with zipfile.ZipFile(self.archive) as archive:
            members = set(archive.namelist())
        self.assertTrue(all('aegis-network-os/' + name in members for name in names))
        self.assertTrue(all('aegis-network-os/' + name not in members for name in excluded))
        checksums = (self.output / 'SHA256SUMS.txt').read_text()
        for artifact in [notice, kernel]:
            self.assertEqual((self.output / artifact.name).read_bytes(), artifact.read_bytes())
            self.assertIn(hashlib.sha256(artifact.read_bytes()).hexdigest() + '  ' + artifact.name, checksums)

    def test_source_directory_symlink_cannot_import_external_files(self):
        outside = self.base / 'outside'
        outside.mkdir()
        (outside / 'runtime-fixture').write_bytes(b'synthetic outside fixture')
        (self.project / 'docs').rmdir()
        (self.project / 'docs').symlink_to(outside, target_is_directory=True)
        self.assert_refused(self.invoke(), 'ordinary directory: docs')

    def test_non_directory_source_root_is_rejected(self):
        (self.project / 'docs').rmdir()
        (self.project / 'docs').write_text('not a directory')
        self.assert_refused(self.invoke(), 'ordinary directory: docs')

    def test_missing_source_root_is_rejected(self):
        (self.project / 'third-party').rmdir()
        self.assert_refused(self.invoke(), 'ordinary directory: third-party')

    def test_output_inside_source_root_is_rejected_before_writes(self):
        for output in ['docs', 'docs/release', 'third-party/release']:
            with self.subTest(output=output):
                result = self.invoke('--output-dir', output)
                self.assert_refused(result, 'output directory must be outside source root')
                self.assertFalse((self.project / output / self.archive.name).exists())
                if output.endswith('/release'):
                    self.assertFalse((self.project / output).exists())

    def test_binary_leaf_symlink_is_rejected_before_resolution(self):
        outside = self.base / 'outside-binary-fixture'
        outside.write_bytes(b'synthetic outside fixture')
        self.binary.unlink()
        self.binary.symlink_to(outside)
        self.assert_refused(self.invoke(), 'Release executable must be a regular non-symlink file')

    def test_non_file_binary_is_rejected(self):
        self.binary.unlink()
        self.binary.mkdir()
        self.assert_refused(self.invoke(), 'Release executable must be a regular non-symlink file')

    def test_both_iso_leaf_symlinks_are_rejected_before_resolution(self):
        outside = self.base / 'outside-iso-fixture'
        outside.write_bytes(b'synthetic outside ISO fixture')
        link = self.project / 'linked.iso'
        link.symlink_to(outside)
        for option, label in [('--validation-iso', 'Validation ISO'), ('--source-iso', 'Source ISO')]:
            with self.subTest(option=option):
                self.assert_refused(self.invoke(option, link), label + ' must be a regular non-symlink file')

    def test_existing_same_path_isos_are_retained_and_checksummed(self):
        fixtures = []
        for profile in ['validation', 'source']:
            path = self.project / (profile + '-fixture.iso')
            path.write_bytes(('synthetic ' + profile + ' ISO fixture').encode())
            fixtures.append(path)
        initial = self.invoke('--validation-iso', fixtures[0], '--source-iso', fixtures[1])
        self.assertEqual(initial.returncode, 0, initial.stderr)
        copies = [self.output / ('aegis-0.5.0-' + profile + '-x86_64.iso')
                  for profile in ['validation', 'source']]
        before = [path.read_bytes() for path in copies]
        repeated = self.invoke('--validation-iso', copies[0], '--source-iso', copies[1])
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        checksums = (self.output / 'SHA256SUMS.txt').read_text()
        for path, content in zip(copies, before):
            self.assertEqual(path.read_bytes(), content)
            self.assertIn(hashlib.sha256(content).hexdigest() + '  ' + path.name, checksums)


if __name__ == '__main__':
    unittest.main(verbosity=2)
