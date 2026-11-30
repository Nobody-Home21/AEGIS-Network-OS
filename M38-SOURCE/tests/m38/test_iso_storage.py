"""Exercise the release decision, real slot files, interruption points and volatile mounts."""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('iso_storage', ROOT / 'appliance/validation/iso-storage.py')
iso = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iso)
BOARD = ROOT / 'appliance/buildroot/board/x86_64'
CURRENT = BOARD / 'overlay/etc/aegis/release.json'


def tree(path):
    return {p.relative_to(path): p.read_bytes() for p in path.rglob('*') if p.is_file()}


class Storage(unittest.TestCase):
    def setUp(self):
        session = tempfile.TemporaryDirectory()
        self.addCleanup(session.cleanup)
        self.root = Path(session.name)
        self.boot = self.root / 'boot'
        self.data = self.root / 'state'
        self.media = self.root / 'media'
        for d in ('grub', 'slots/a', 'slots/b'):
            (self.boot / d).mkdir(parents=True)
        self.data.mkdir()
        self.media.mkdir()
        self.grub = self.boot / 'grub'
        shutil.copyfile(BOARD / 'grub-ab.cfg', self.grub / 'grub.cfg')
        for name in iso.PAYLOADS:
            (self.media / name).write_bytes(os.urandom(2000))
            (self.boot / 'slots/a' / name).write_bytes(b'original slot')
        (self.media / 'SHA256SUMS').write_text(''.join(
            iso.digest(self.media / n) + '  ' + n + '\n' for n in iso.PAYLOADS))
        self.old = dict(iso.release(CURRENT), version='0.6.3', sequence=603)
        self.oldfile = self.boot / 'slots/a/release.json'
        self.oldfile.write_text(json.dumps(self.old))
        (self.data / 'installation.json').write_text(json.dumps(dict(format=2, complete=True,
            boot='grub-bios-uefi-ab-squashfs', compatibility=self.old['compatibility'])))
        (self.data / 'operator-data').write_bytes(os.urandom(1500))
        sysdev = self.root / 'sys/vda'
        sysdev.mkdir(parents=True)
        (sysdev / 'diskseq').write_text('21\n')
        # Use native GRUB when installed, otherwise emulate its environment-file CLI.
        envtool = shutil.which('grub-editenv')
        if not envtool:
            envtool = self.root / 'grub-editenv'
            envtool.write_text('#!/bin/sh\ncase "$2" in create) echo "# GRUB Environment Block" >"$1";; set) shift 2; :;; list) sed "1d" "$1";; esac\n'.replace(
                'shift 2; :', 'file="$1"; shift 2; printf "%s\\n" "$@" >>"$file"'))
            envtool.chmod(0o700)
        for key, replacement in dict(ENV=envtool, SYS=self.root/'sys', RELEASE=CURRENT,
                                     GRUB_CONFIG=BOARD/'grub-ab.cfg').items():
            ctx = patch.object(iso, key, replacement)
            ctx.start()
            self.addCleanup(ctx.stop)
        for name, args in [('good.env', ['aegis_good=a']), ('trial.env', ['aegis_pending=', 'aegis_tries=0'])]:
            iso.command(iso.ENV, self.grub/name, 'create')
            iso.command(iso.ENV, self.grub/name, 'set', *args)

    def plan(self):
        return iso.plan('vda', '21', self.boot, self.data, ['boot-id', 'state-id'])

    def test_factory_and_signed_slot_versions(self):
        self.assertEqual(self.plan()[0], 'UPGRADE')
        self.oldfile.write_text(json.dumps({'release': iso.release(CURRENT), 'payloads': []}))
        self.assertEqual(self.plan()[0], 'REINSTALL')
        for edits in [dict(version='0.6.5', sequence=605), dict(state_schema=3),
                      dict(version='0.6.3', sequence=604), dict(sequence=True), dict(product='other')]:
            self.oldfile.write_text(json.dumps({**self.old, **edits}))
            with self.assertRaises(ValueError):
                self.plan()

    def test_incomplete_or_busy_install_not_offered(self):
        history = self.data / 'updates/state.json'
        history.parent.mkdir()
        for values in [dict(sequence_floor=609, pending=None),dict(sequence_floor=603, pending={})]:
            history.write_text(json.dumps(dict(schema_version=1, **values)))
            with self.assertRaises(ValueError):
                self.plan()
        history.unlink()
        iso.command(iso.ENV, self.grub/'trial.env', 'create')
        iso.command(iso.ENV, self.grub/'trial.env', 'set', 'aegis_pending=b', 'aegis_tries=1')
        with self.assertRaises(ValueError):
            self.plan()

    def test_both_slot_directions_and_same_version(self):
        before = tree(self.data)
        original = tree(self.boot/'slots/a')
        proposed = self.plan()
        iso.install_slot(self.boot, self.media, proposed[4])
        self.assertEqual(tree(self.boot/'slots/a'), original)
        self.assertEqual(self.plan()[0::4], ('REINSTALL', 'b'))
        for slot in ('b', 'a'):
            if slot == 'a':
                iso.install_slot(self.boot, self.media, 'b')
            self.assertEqual(iso.slot_info(self.boot)[0], slot)
            for name in iso.PAYLOADS:
                self.assertEqual((self.boot/'slots'/slot/name).read_bytes(), (self.media/name).read_bytes())
        self.assertEqual(before, tree(self.data))

    def test_corrupt_media_and_unexpected_data_preserved(self):
        (self.boot/'slots/b/operator-file').write_text('protected')
        before = tree(self.boot)
        with self.assertRaisesRegex(ValueError, 'Unexpected data'):
            iso.install_slot(self.boot, self.media, 'a')
        self.assertEqual(before, tree(self.boot))
        (self.media/'vmlinuz').write_text('bad payload')
        with self.assertRaisesRegex(ValueError, 'Invalid ISO'):
            iso.install_slot(self.boot, self.media, 'a')
        self.assertEqual(before, tree(self.boot))

    def test_interruption_before_selector_commit_and_safe_retry(self):
        original, state = tree(self.boot/'slots/a'), tree(self.data)
        with patch.object(iso.os, 'replace', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                iso.install_slot(self.boot, self.media, 'a')
        self.assertEqual(self.plan()[4], 'a')
        self.assertEqual(original, tree(self.boot/'slots/a'))
        iso.install_slot(self.boot, self.media, 'a')
        self.assertEqual(self.plan()[4], 'b')
        self.assertEqual(state, tree(self.data))

    def test_readback_failure_never_switches_slot(self):
        original = iso.digest
        def corrupt(path):
            return 'bad' if path == self.boot/'slots/b/initramfs.gz' else original(path)
        with patch.object(iso, 'digest', side_effect=corrupt):
            with self.assertRaisesRegex(ValueError, 'readback'):
                iso.install_slot(self.boot, self.media, 'a')
        self.assertEqual(self.plan()[4], 'a')

    def test_quick_clean_writes_only_bounded_partition_metadata(self):
        window = iso.METADATA_WINDOW
        disk = self.root / 'disk.img'
        disk.write_bytes(b'X' * (4 * window + 512))
        with disk.open('r+b', buffering=0) as target:
            iso.clear_partition_metadata(target, disk.stat().st_size)
        with disk.open('rb') as source:
            self.assertEqual(source.read(window), bytes(window))
            self.assertEqual(source.read(2 * window + 512), b'X' * (2 * window + 512))
            self.assertEqual(source.read(window), bytes(window))

    def test_quick_clean_rejects_size_identity_and_unsupported_devices(self):
        from types import SimpleNamespace
        import stat
        disk = self.root / 'device.img'
        with disk.open('wb') as target:
            target.truncate(8388608 * 512)
        sysdev = self.root / 'sys/vda'
        (sysdev / 'size').write_text('8388608')
        (sysdev / 'dev').write_text('8:0')
        # Invalid identities fail before any metadata is overwritten.
        with patch.object(iso, 'exclusive_disk', side_effect=lambda _: disk.open('r+b', buffering=0)), \
             patch.object(iso.os, 'fstat', return_value=SimpleNamespace(st_mode=stat.S_IFBLK,
                                                                        st_rdev=os.makedev(8, 0))):
            with self.assertRaisesRegex(ValueError, 'target changed'):
                iso.quick_clean('vda', '22', '8388608')
            with self.assertRaisesRegex(ValueError, 'Unsupported disk'):
                iso.quick_clean('loop0', '21', '8388608')
            with self.assertRaisesRegex(ValueError, 'capacity'):
                iso.quick_clean('vda', '21', '1024')
            iso.quick_clean('vda', '21', '8388608')
        with disk.open('rb') as target:
            self.assertEqual(target.read(1024), bytes(1024))
            target.seek(4 * 1024**3 // 2)
            self.assertEqual(target.read(16), bytes(16))
            target.seek(-1024, 2)
            self.assertEqual(target.read(1024), bytes(1024))
        # Sparse test image: only the two 1MiB metadata windows were written.
        self.assertLess(disk.stat().st_blocks * 512, 16 * 1024**2)

    def test_symlinks_and_duplicate_metadata_are_rejected(self):
        self.oldfile.unlink()
        self.oldfile.symlink_to(CURRENT)
        with self.assertRaises(ValueError):
            self.plan()
        self.oldfile.unlink()
        self.oldfile.write_text(CURRENT.read_text().replace('"sequence": 604', '"sequence": 604, "sequence": 604'))
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.plan()

    def test_config_only_volume_and_invalid_snapshot(self):
        calls = []
        with patch.object(iso.subprocess, 'run', side_effect=lambda argv, **kw: calls.append(argv)):
            self.assertIsNone(iso.config_root(self.data, 'other'))
            nested = self.data / 'var/lib/aegis/controller'
            nested.mkdir(parents=True)
            (nested/'state.json').write_text('fixture')
            self.assertEqual(iso.config_root(self.data, 'other'), 'var/lib/aegis')
            self.assertEqual(calls[-1][-1], nested)
            (nested/'state.json').unlink()
            (nested/'state.json').symlink_to(self.oldfile)
            with self.assertRaises(ValueError):
                iso.config_root(self.data, 'other')

    def test_media_inventory_is_bound_to_running_root(self):
        root = iso.digest(self.media/'rootfs.squashfs')
        iso.verify_media(self.media, root)
        with self.assertRaisesRegex(ValueError, 'running verified image'):
            iso.verify_media(self.media, '0'*64)
        inventory = self.media/'SHA256SUMS'
        original = inventory.read_text()
        for payload in [original + original.splitlines(True)[0],
                        original.replace('vmlinuz','../vmlinuz'), original.splitlines(True)[0]]:
            inventory.write_text(payload)
            with self.assertRaises(ValueError):
                iso.verify_media(self.media, root)
        inventory.write_text(original)
        (self.media/'vmlinuz').write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'Corrupt ISO'):
            iso.verify_media(self.media, root)

    def test_live_uses_identity_from_selected_config_disk(self):
        sysdir = self.root/'sys'
        runtime = self.root/'run'
        runtime.mkdir()
        receipt = runtime/'observation.json'
        parts = {}
        for disk, labels in [('vda', ['AEGIS_STATE', 'AEGIS_BOOT']), ('vdb', ['AEGIS_BOOT'])]:
            parent = sysdir/disk
            parent.mkdir(exist_ok=True)
            (parent/'diskseq').write_text('21')
            for i,label in enumerate(labels, 1):
                part = parent/(disk+str(i))
                part.mkdir()
                (part/'partition').touch()
                parts[part] = dict(TYPE='ext4', LABEL=label, UUID=part.name)
        def identity(boot):
            if boot.parent.name == 'vdb':
                raise AssertionError('Unrelated boot identity opened')
            return 'b', self.old
        with contextlib.ExitStack() as stack:
            for key, value in dict(RUN=runtime, OBSERVATION=receipt).items():
                stack.enter_context(patch.object(iso, key, value))
            for key, fn in dict(fields=parts.__getitem__, available=lambda part: True,
                                config_root=lambda *args: '.', attach=lambda *args: None,
                                command=lambda *args: None, mount_live_overlay=lambda *args: None,
                                mounted=lambda part, *args: contextlib.nullcontext(part),
                                slot_info=identity).items():
                stack.enter_context(patch.object(iso, key, side_effect=fn))
            self.assertTrue(iso.live())
            self.assertEqual(json.loads(receipt.read_text())['installed_release'], self.old)
            self.assertFalse(iso.live('vdb'))
            self.assertFalse(receipt.exists())
            second = sysdir/'vdb/vdb2'
            second.mkdir()
            (second/'partition').touch()
            parts[second] = dict(TYPE='ext4', LABEL='AEGIS_STATE', UUID=second.name)
            with self.assertRaisesRegex(ValueError, 'Multiple saved'):
                iso.live()
            self.assertFalse(receipt.exists())
            with patch.object(iso, 'mounted', side_effect=ValueError('Device is busy')):
                with self.assertRaisesRegex(ValueError, 'busy'):
                    iso.live('vda')
            with patch.object(iso, 'slot_info', return_value=('a', dict(self.old, state_schema=99))):
                with self.assertRaisesRegex(ValueError, 'Unsupported installed state'):
                    iso.live('vda')
            self.assertEqual(json.loads(receipt.read_text())['installed_release']['state_schema'], 99)
            del parts[sysdir/'vda/vda2']
            shutil.rmtree(sysdir/'vda/vda2')
            self.assertTrue(iso.live('vda'))
            self.assertFalse(receipt.exists())

    def test_read_only_probe_rejects_a_journal_requiring_recovery(self):
        part = self.root / 'partition-image'
        block = bytearray(104)
        block[56:58] = bytes.fromhex('53ef')
        with patch.object(iso, 'DEV', self.root):
            for state, flags, valid in [(1, 0, True), (0, 0, False), (3, 0, False), (1, 4, False)]:
                block[58:60] = state.to_bytes(2, 'little')
                block[96:100] = flags.to_bytes(4, 'little')
                part.write_bytes(bytes(1024) + block)
                before = iso.digest(part)
                if valid:
                    iso.inspect_ext_superblock(part)
                else:
                    with self.assertRaisesRegex(ValueError, 'needs recovery'):
                        iso.inspect_ext_superblock(part)
                self.assertEqual(iso.digest(part), before)

    def test_reattached_disk_and_duplicate_labels_refuse_preservation(self):
        (self.root/'sys/vda/diskseq').write_text('22')
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            self.plan()
        parts = [self.root/'vda1', self.root/'vda2', self.root/'vda3']
        with patch.object(iso, 'parts', return_value=parts), patch.object(iso, 'fields',
                  return_value={'LABEL':'AEGIS_BOOT', 'UUID':'duplicate', 'TYPE':'ext2'}):
            with self.assertRaisesRegex(ValueError, 'ambiguous AEGIS_BOOT'):
                iso.preserve('vda', '22')

    def test_real_overlay_redirects_changes_and_preserves_source(self):
        if not shutil.which('unshare') or subprocess.run(['unshare','-Urm','true'],capture_output=True).returncode:
            self.skipTest('Unprivileged mount namespace unavailable')
        script = r"""
import importlib.util, pathlib, subprocess, sys
spec=importlib.util.spec_from_file_location('iso_storage',sys.argv[1])
iso=importlib.util.module_from_spec(spec)
spec.loader.exec_module(iso)
d=pathlib.Path(sys.argv[2])
iso.command('mount','-t','tmpfs','tmpfs',d)
source=d/'lower'
view=d/'view'
source.mkdir()
view.mkdir()
(source/'setting').write_text('original')
(source/'private').write_text('keep')
iso.command('mount','--bind',source,source)
iso.command('mount','-o','remount,bind,ro,nosymfollow',source)
iso.mount_live_overlay(source,d/'upper',d/'work',view)
assert (view/'setting').read_text()=='original'
(view/'setting').write_text('changed')
(view/'private').unlink()
(view/'new').touch()
assert (source/'setting').read_text()=='original' and (source/'private').read_text()=='keep' and not (source/'new').exists()
assert (view/'setting').read_text()=='changed' and not (view/'private').exists()
iso.command('umount',view)
iso.command('umount',source)
iso.command('umount',d)
"""
        subprocess.run(['unshare','-Urm',sys.executable,'-B','-c',script,iso.__file__,self.root],check=True)


if __name__ == '__main__':
    unittest.main()
