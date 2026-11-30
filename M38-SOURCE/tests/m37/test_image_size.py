#!/usr/bin/env python3
"""M37 compression and ISO validation: fixtures require no elevated privileges."""
import gzip
import importlib.util
import io
import json
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


SIZE = module(ROOT/'scripts/efi-image-size.py', 'aegis_m37_efi')
VALIDATE = module(ROOT/'scripts/verify-image-compression.py', 'aegis_m37_compression')
BUILDER = module(ROOT/'appliance/validation/build-squashfs-root.py', 'aegis_m37_rootbuilder')


class CompressionTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.root = self.path/'root.squashfs'
        self.bootstrap = self.path/'initramfs.gz'
        self.kernel = self.path/'linux.config'
        self.kernel.write_text('\n'.join(f'{x}=y' for x in [
            'CONFIG_SQUASHFS', 'CONFIG_SQUASHFS_XZ', 'CONFIG_SQUASHFS_ZLIB',
            'CONFIG_XZ_DEC', 'CONFIG_BLK_DEV_LOOP', 'CONFIG_BLK_DEV_INITRD',
            'CONFIG_RD_GZIP', 'CONFIG_XZ_DEC_X86']) + '\n')
        self.set_squash()

    def set_squash(self, compressor=4, block=1048576, size=256, major=4, truncate=False):
        data = bytearray(size)
        data[:4] = b'hsqs'
        struct.pack_into('<I', data, 12, block)
        struct.pack_into('<H', data, 20, compressor)
        struct.pack_into('<H', data, 22, block.bit_length()-1)
        struct.pack_into('<HH', data, 28, major, 0)
        struct.pack_into('<Q', data, 40, size)
        self.root.write_bytes(data[:60] if truncate else data + bytes(-size % 4096))
        self.bootstrap.unlink(missing_ok=True)
        pin = (VALIDATE.digest(self.root) + '\n').encode()
        rows = {n: BUILDER.new_record(n, mode, data) for n, mode, data in [
            ('init', stat.S_IFREG | 0o755, b'#!/bin/sh\n'),
            ('etc/aegis/rootfs.sha256', stat.S_IFREG | 0o644, pin)]}
        BUILDER.write_newc(rows, self.bootstrap)

    def test_rejects_wrong_root_and_gzip_with_invalid_cpio(self):
        image = bytearray(self.root.read_bytes())
        image[100] ^= 1
        self.root.write_bytes(image)
        with self.assertRaisesRegex(ValueError, 'does not match'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')
        self.bootstrap.write_bytes(gzip.compress(b'070701' + b'0' * 256))
        with self.assertRaises(ValueError):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')


    def test_unaligned_loop_payload_and_nonzero_padding_rejected(self):
        self.root.write_bytes(self.root.read_bytes()[:256])
        with self.assertRaisesRegex(ValueError, '4 KiB boundary'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')
        self.set_squash()
        self.root.write_bytes(self.root.read_bytes()[:-1] + b'x')
        with self.assertRaisesRegex(ValueError, 'trailing padding'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')

    def test_smallest_squashfs_xz_command(self):
        command = BUILDER.root_image_command(Path('/usr/bin/mksquashfs'), self.root)
        self.assertEqual(command[command.index('-comp')+1], 'xz')
        self.assertEqual(command[command.index('-b')+1], '1048576')
        self.assertEqual(command[command.index('-Xbcj')+1], 'x86')
        for mandatory in ('-tar', '-noappend', '-root-uid', '-root-gid'):
            self.assertIn(mandatory, command)
        self.assertNotIn('-no-duplicates', command)
        self.assertNotIn('-nopad', command)

    def test_balanced_and_legacy_are_bounded(self):
        for profile, codec, block in [('balanced', 'xz', '262144'), ('legacy', 'gzip', '131072')]:
            args = BUILDER.root_image_command(Path('/x'), self.root, profile)
            self.assertEqual(args[args.index('-comp')+1], codec)
            self.assertEqual(args[args.index('-b')+1], block)
        with self.assertRaisesRegex(ValueError, 'Unknown'):
            BUILDER.root_image_command(Path('/x'), self.root, '--evil')

    def test_real_header_and_bootstrap_crc_pass(self):
        self.set_squash()
        result = VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')
        self.assertEqual(result['compression']['codec'], 'xz')
        self.assertEqual(result['rootfs']['sha256'], VALIDATE.digest(self.root))
        self.assertGreater(result['bootstrap']['expanded_bytes'], 116)
        self.assertTrue(result['compression']['compatible_legacy_gzip'])

    def test_bootstrap_rejects_corrupt_checksum(self):
        self.set_squash()
        self.bootstrap.write_bytes(self.bootstrap.read_bytes()[:-2] + b'!!')
        with self.assertRaises((OSError, EOFError, gzip.BadGzipFile, ValueError)):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')

    def test_mismatched_compression_rejected(self):
        self.set_squash(compressor=1)
        with self.assertRaisesRegex(ValueError, 'format mismatch'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')

    def test_mismatched_block_rejected(self):
        self.set_squash(block=131072)
        with self.assertRaisesRegex(ValueError, 'format mismatch'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')

    def test_missing_kernel_xz_rejected(self):
        self.set_squash()
        self.kernel.write_text(self.kernel.read_text().replace('CONFIG_SQUASHFS_XZ=y', '# CONFIG_SQUASHFS_XZ is not set'))
        with self.assertRaisesRegex(ValueError, 'lacks boot decompressor'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')

    def test_wrong_superblock_magic_and_version_rejected(self):
        self.set_squash()
        self.root.write_bytes(b'xxxx'+self.root.read_bytes()[4:])
        with self.assertRaisesRegex(ValueError, 'magic'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')
        self.set_squash(major=3)
        with self.assertRaisesRegex(ValueError, 'format mismatch'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')

    def test_truncation_and_usage_limit_rejected(self):
        self.set_squash(truncate=True)
        with self.assertRaisesRegex(ValueError, 'Truncated'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')
        self.set_squash()
        image = bytearray(self.root.read_bytes())
        struct.pack_into('<Q', image, 40, 99999999)
        self.root.write_bytes(image)
        with self.assertRaisesRegex(ValueError, 'size/used'):
            VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'smallest')

    def test_legacy_format_survives_transition(self):
        self.set_squash(compressor=1, block=131072)
        self.assertEqual(VALIDATE.inspect(self.root, self.bootstrap, self.kernel, 'legacy')['compression']['codec'], 'gzip')

    def test_bootstrap_script_remains_gzip(self):
        self.assertEqual(self.bootstrap.read_bytes()[:2], b'\x1f\x8b')
        with gzip.open(self.bootstrap, 'rb') as stream:
            self.assertTrue(stream.read(6) == b'070701')


class EfiSizingTests(unittest.TestCase):
    def test_minimum_is_8mib(self):
        self.assertEqual(SIZE.choose(1024), 8*SIZE.MIB)

    def test_grows_at_boundaries(self):
        self.assertEqual(SIZE.choose(5*SIZE.MIB), 8*SIZE.MIB)
        self.assertEqual(SIZE.choose(7*SIZE.MIB), 16*SIZE.MIB)
        self.assertEqual(SIZE.choose(14*SIZE.MIB), 32*SIZE.MIB)

    def test_custom_minimum_and_rejection(self):
        self.assertEqual(SIZE.choose(1*SIZE.MIB, 16), 16*SIZE.MIB)
        for size in (-1, 0, 80*SIZE.MIB):
            with self.assertRaises(ValueError): SIZE.choose(size)
        with self.assertRaises(ValueError): SIZE.choose(1, 9)

    def test_iso_keeps_both_bios_and_uefi(self):
        iso = (ROOT/'scripts/build-iso.sh').read_text()
        for text in ('-b boot/grub/eltorito.img', '-e EFI/efiboot.img',
                     '-boot-info-table', 'AEGIS_SOURCE', 'aegis.confirmwipe=1',
                     'efi-image-size.py', 'mformat', 'mcopy', 'efi_bytes=$((efi_bytes * 2))'):
            self.assertIn(text, iso)
        self.assertNotIn('truncate -s 16M', iso)

    def test_buildroot_mandates_xz_and_legacy_support(self):
        config=(ROOT/'appliance/buildroot/configs/aegis_x86_64_defconfig').read_text()
        kernel=(ROOT/'appliance/buildroot/board/x86_64/linux.fragment').read_text()
        for option in ('BR2_TARGET_ROOTFS_SQUASHFS_BS_1M=y', 'BR2_TARGET_ROOTFS_SQUASHFS4_XZ=y',
                       'BR2_TARGET_ROOTFS_SQUASHFS_EXTREME_COMP=y'):
            self.assertIn(option, config)
        for option in ('CONFIG_SQUASHFS_XZ=y', 'CONFIG_XZ_DEC=y', 'CONFIG_SQUASHFS_ZLIB=y', 'CONFIG_RD_GZIP=y'):
            self.assertIn(option, kernel)
        post=(ROOT/'appliance/buildroot/board/x86_64/post-image.sh').read_text()
        self.assertLess(post.index('verify-image-compression.py'), post.index('build-iso.sh'))
        self.assertIn('image-compression-check.json', post)
        self.assertIn('image-compression-check.json BUILD-MANIFEST.json > SHA256SUMS', post)


if __name__ == '__main__':
    unittest.main(verbosity=2)
