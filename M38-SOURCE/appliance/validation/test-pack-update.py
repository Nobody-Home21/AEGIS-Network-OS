#!/usr/bin/env python3
"""State-generation packaging regressions using only disposable signing keys.

Payloads are deliberately nonbootable bytes. No installed trust store, release
key, real image, bundle directory or appliance is read or changed by this gate.
"""
import hashlib
import gzip
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)


PACKER = Path(__file__).resolve().parents[2] / 'scripts' / 'pack-update.py'
MAGIC = b'AEGISUPD\0\x01'


class StateGenerationBoundary(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-pack-boundary-')
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.key = self.directory / 'disposable-private-key.json'
        private = Ed25519PrivateKey.generate()
        self.public = private.public_key()
        seed = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        descriptor = os.open(self.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            json.dump({'algorithm': 'Ed25519', 'key_id': 'disposable-boundary-test',
                       'private_seed_hex': seed.hex()}, output)
        self.key_digest = hashlib.sha256(self.key.read_bytes()).digest()
        self.kernel = self.directory / 'dummy-kernel'
        self.initramfs = self.directory / 'dummy-initramfs'
        self.kernel.write_bytes(b'AEGIS TEST ONLY: deliberately nonbootable kernel\n')
        self.initramfs.write_bytes(b'AEGIS TEST ONLY: deliberately nonbootable initramfs\n')

    def pack(self, *arguments, output_name='candidate.aegis-update'):
        output = self.directory / output_name
        completed = subprocess.run(
            [sys.executable, str(PACKER), 'pack', '--key', str(self.key),
             '--kernel', str(self.kernel), '--initramfs', str(self.initramfs),
             '--output', str(output), *arguments],
            text=True, capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(hashlib.sha256(self.key.read_bytes()).digest(), self.key_digest,
                         'pack operation modified its signing-key input')
        self.assertEqual(self.key.stat().st_mode & 0o077, 0)
        self.assertFalse(list(self.directory.glob('.aegis-bundle-*')),
                         'pack operation left a temporary bundle behind')
        return completed, output

    def verified_manifest(self, completed, output):
        self.assertEqual(completed.returncode, 0, completed.stderr)
        data = output.read_bytes()
        self.assertEqual(data[:len(MAGIC)], MAGIC)
        length = struct.unpack_from('>I', data, len(MAGIC))[0]
        self.assertGreater(length, 0)
        self.assertLessEqual(length, 65536)
        start = len(MAGIC) + 4
        raw = data[start:start + length]
        signature = data[start + length:start + length + 64]
        self.assertEqual(len(signature), 64)
        # Verify independently of the packer's private-key and signing code.
        self.public.verify(signature, raw)
        manifest = json.loads(raw)
        self.assertEqual(manifest['schema_version'], 1)
        self.assertEqual(manifest['key_id'], 'disposable-boundary-test')
        self.assertEqual(manifest['release']['product'], 'aegis-network-os')
        expected_payloads = {'vmlinuz': self.kernel.read_bytes(),
                             'initramfs.gz': self.initramfs.read_bytes()}
        if any(item['name'] == 'rootfs.squashfs' for item in manifest['payloads']):
            expected_payloads['rootfs.squashfs'] = self.rootfs.read_bytes()
        self.assertEqual([item['name'] for item in manifest['payloads']],
                         list(expected_payloads))
        cursor = start + length + 64
        for item in manifest['payloads']:
            expected = expected_payloads[item['name']]
            self.assertEqual(item['bytes'], len(expected))
            self.assertEqual(item['sha256'], hashlib.sha256(expected).hexdigest())
            self.assertEqual(data[cursor:cursor + item['bytes']], expected)
            cursor += item['bytes']
        self.assertEqual(cursor, len(data), 'unexpected trailing bundle bytes')
        report = json.loads(completed.stdout)
        self.assertEqual(report['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(report['release'], manifest['release'])
        return manifest, raw, signature

    def immutable_fixture(self, digest=None, duplicate=False):
        self.rootfs = self.directory / 'dummy-rootfs'
        self.rootfs.write_bytes(b'hsqsAEGIS TEST ONLY: deliberately nonbootable root\n')
        digest = digest or hashlib.sha256(self.rootfs.read_bytes()).hexdigest()
        def entry(name, data, mode=0o100644):
            name = name.encode() + b'\0'
            fields = [1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
            header = b'070701' + b''.join(f'{field:08x}'.encode() for field in fields)
            return header + name + b'\0' * ((-110-len(name)) % 4) + data + b'\0' * ((-len(data)) % 4)
        record = entry('etc/aegis/rootfs.sha256', (digest + '\n').encode())
        self.initramfs.write_bytes(gzip.compress(record * (2 if duplicate else 1) + entry('TRAILER!!!', b'')))

    def test_defaults_pack_signed_generation_four_with_bound_root(self):
        self.immutable_fixture()
        completed, output = self.pack('--version', '0.6.1-test', '--sequence', '601', '--rootfs', str(self.rootfs))
        manifest, raw, signature = self.verified_manifest(completed, output)
        self.assertEqual(manifest['release']['sequence'], 601)
        self.assertEqual(manifest['release']['state_schema'], 4)
        self.assertEqual(manifest['minimum_source_sequence'], 600)
        with self.assertRaises(InvalidSignature):
            self.public.verify(signature, raw.replace(b'"state_schema":4', b'"state_schema":3', 1))

    def test_generation_four_rejects_missing_mismatched_or_duplicate_root_binding(self):
        completed, output = self.pack('--version', '0.6.1-test', '--sequence', '601')
        self.assertEqual(completed.returncode, 2)
        self.assertIn('require a verified SquashFS root', completed.stderr)
        self.assertFalse(output.exists())
        for digest, duplicate in [('0' * 64, False), (None, True)]:
            self.immutable_fixture(digest, duplicate)
            completed, output = self.pack('--version', '0.6.1-test', '--sequence', '601', '--rootfs', str(self.rootfs))
            self.assertEqual(completed.returncode, 2)
            self.assertFalse(output.exists())
        self.initramfs.write_bytes(b'not an archive')
        completed, output = self.pack('--version', '0.6.1-test', '--sequence', '601', '--rootfs', str(self.rootfs))
        self.assertEqual(completed.returncode, 2)
        self.assertFalse(output.exists())

    def test_explicit_historical_generation_three_bundle_remains_packable(self):
        completed, output = self.pack('--version', '0.5.1-test', '--sequence', '501', '--state-schema', '3', '--minimum-source-sequence', '500')
        manifest, raw, signature = self.verified_manifest(completed, output)
        self.assertEqual(manifest['release']['sequence'], 501)
        self.assertEqual(manifest['release']['state_schema'], 3)
        self.assertEqual(manifest['minimum_source_sequence'], 500)
        relabeled = raw.replace(b'"state_schema":3', b'"state_schema":2', 1)
        self.assertNotEqual(relabeled, raw)
        with self.assertRaises(InvalidSignature):
            self.public.verify(signature, relabeled)

    def test_incorrect_generation_labels_rejected_in_every_sequence_band(self):
        for sequence, required_generation in ((399, 1), (400, 2), (499, 2),
                                              (500, 3), (599, 3), (600, 4), (2**64-1, 4)):
            for generation in ({1, 2, 3, 4} - {required_generation}):
                with self.subTest(sequence=sequence, state_schema=generation):
                    completed, output = self.pack(
                        '--version', 'boundary-test', '--sequence', str(sequence),
                        '--state-schema', str(generation), '--minimum-source-sequence', '300',
                        output_name=f'rejected-generation-{generation}-{sequence}.aegis-update',
                    )
                    self.assertEqual(completed.returncode, 2)
                    self.assertIn(f'requires state compatibility generation {required_generation}',
                                  completed.stderr)
                    self.assertFalse(output.exists())
                    self.assertEqual(completed.stdout, '')

    def test_generation_three_rejects_sources_below_500_without_replacing_output(self):
        sentinel = b'existing disposable test output must remain unchanged\n'
        for source in (1, 399, 400, 499):
            with self.subTest(minimum_source_sequence=source):
                output_name = f'rejected-generation-three-source-{source}.aegis-update'
                (self.directory / output_name).write_bytes(sentinel)
                completed, output = self.pack(
                    '--version', '0.5.1-test', '--sequence', '501',
                    '--state-schema', '3', '--minimum-source-sequence', str(source),
                    output_name=output_name,
                )
                self.assertEqual(completed.returncode, 2)
                self.assertIn('Generation-3 updates require a generation-3 source',
                              completed.stderr)
                self.assertEqual(output.read_bytes(), sentinel)
                self.assertEqual(completed.stdout, '')

    def test_generation_two_rejects_sources_below_400_without_replacing_output(self):
        sentinel = b'existing disposable test output must remain unchanged\n'
        for source in (1, 300, 399):
            with self.subTest(minimum_source_sequence=source):
                output_name = f'rejected-source-{source}.aegis-update'
                (self.directory / output_name).write_bytes(sentinel)
                completed, output = self.pack(
                    '--version', '0.4.1-test', '--sequence', '401',
                    '--state-schema', '2', '--minimum-source-sequence', str(source),
                    output_name=output_name,
                )
                self.assertEqual(completed.returncode, 2)
                self.assertIn('Generation-2 updates require a generation-2 source',
                              completed.stderr)
                self.assertEqual(output.read_bytes(), sentinel)
                self.assertEqual(completed.stdout, '')

    def test_explicit_historical_generation_one_bundle_remains_packable(self):
        completed, output = self.pack(
            '--version', '0.3.1-historical-test', '--sequence', '301',
            '--state-schema', '1', '--minimum-source-sequence', '300',
        )
        manifest, _, _ = self.verified_manifest(completed, output)
        self.assertEqual(manifest['release']['sequence'], 301)
        self.assertEqual(manifest['release']['state_schema'], 1)
        self.assertEqual(manifest['minimum_source_sequence'], 300)

    def test_explicit_historical_generation_two_bundle_remains_packable(self):
        completed, output = self.pack(
            '--version', '0.4.1-historical-test', '--sequence', '401',
            '--state-schema', '2', '--minimum-source-sequence', '400',
        )
        manifest, _, _ = self.verified_manifest(completed, output)
        self.assertEqual(manifest['release']['sequence'], 401)
        self.assertEqual(manifest['release']['state_schema'], 2)
        self.assertEqual(manifest['minimum_source_sequence'], 400)

    def test_explicit_same_generation_boundary_sequences_remain_packable(self):
        for generation, source, sequence in ((1, 1, 2), (1, 398, 399),
                                             (2, 498, 499), (3, 500, 501),
                                             (3, 598, 599)):
            with self.subTest(state_schema=generation, source=source, sequence=sequence):
                completed, output = self.pack(
                    '--version', 'same-generation-boundary', '--sequence', str(sequence),
                    '--state-schema', str(generation), '--minimum-source-sequence', str(source),
                    output_name=f'accepted-boundary-{sequence}.aegis-update',
                )
                manifest, _, _ = self.verified_manifest(completed, output)
                self.assertEqual(manifest['release']['sequence'], sequence)
                self.assertEqual(manifest['release']['state_schema'], generation)
                self.assertEqual(manifest['minimum_source_sequence'], source)

    def test_exact_generation_transitions_are_not_packable(self):
        for generation, sequence in ((2, 400), (3, 500), (4, 600)):
            with self.subTest(state_schema=generation, sequence=sequence):
                completed, output = self.pack(
                    '--version', 'forbidden-transition', '--sequence', str(sequence),
                    '--state-schema', str(generation), '--minimum-source-sequence', str(sequence - 1),
                )
                self.assertEqual(completed.returncode, 2)
                self.assertIn(f'Generation-{generation} updates require a generation-{generation} source',
                              completed.stderr)
                self.assertFalse(output.exists())
                self.assertEqual(completed.stdout, '')

    def test_legacy_bundles_cannot_silently_inherit_current_defaults(self):
        for sequence, generation in ((301, 1), (401, 2), (501, 3)):
            for arguments in ((), ('--state-schema', str(generation)),
                              ('--minimum-source-sequence', str(sequence - 1))):
                with self.subTest(sequence=sequence, arguments=arguments):
                    completed, output = self.pack(
                        '--version', 'legacy-needs-explicit-options',
                        '--sequence', str(sequence), *arguments,
                    )
                    self.assertEqual(completed.returncode, 2)
                    self.assertFalse(output.exists())
                    self.assertEqual(completed.stdout, '')

    def test_invalid_sequence_order_and_unsigned_64_bit_bounds_rejected(self):
        for source, sequence in ((0, 501), (-1, 501), (501, 501), (502, 501),
                                 (500, 0), (500, -1), (500, 2**64)):
            with self.subTest(source=source, sequence=sequence):
                completed, output = self.pack(
                    '--version', 'invalid-sequence-test', '--sequence', str(sequence),
                    '--minimum-source-sequence', str(source),
                )
                self.assertEqual(completed.returncode, 2)
                self.assertIn('monotonically increasing release sequence is invalid', completed.stderr)
                self.assertFalse(output.exists())
                self.assertEqual(completed.stdout, '')

    def test_unknown_state_generations_rejected(self):
        for generation in (0, 5, 99):
            with self.subTest(state_schema=generation):
                completed, output = self.pack(
                    '--version', 'unknown-generation-test', '--sequence', '501',
                    '--state-schema', str(generation),
                )
                self.assertEqual(completed.returncode, 2)
                self.assertIn('invalid choice', completed.stderr)
                self.assertFalse(output.exists())
                self.assertEqual(completed.stdout, '')


if __name__ == '__main__':
    unittest.main()
