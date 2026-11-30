"""Run the installer's actual selection and partition-command path on regular files."""
import hashlib
import os
from pathlib import Path
import pty
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / 'appliance/validation/install.sh'


class InstallerConsent(unittest.TestCase):
    def exercise(self, keys, *, cmdline='aegis.ephemeral=1 aegis.autoinstall=1 aegis.confirmwipe=1',
                 mounted=False, change_identity=False, media_ok=True, two_disks=False, existing_aegis=False, offer=None, saved=False, blank_disk=False, expect_wait=False):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            def put(path, data):
                dest = d / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(data)
                return dest
            def stub(name, contents):
                put('tools/' + name, '#!/bin/sh\nset -eu\n' + contents + '\n').chmod(0o700)
            put('proc/cmdline', cmdline)
            put('proc/self/mountinfo', '4 2 8:0 / /old rw - ext4 /dev/sda rw\n' if mounted else '')
            put('proc/mounts', '')
            put('proc/swaps', 'Filename Type Size Used Priority\n')
            put('dev/console', '')
            put('dev/sr0', 'fake optical media')
            disks = ['sda','sdb'] if two_disks else ['sda']
            for n, disk in enumerate(disks):
                for attr, value in {'ro':'0','size':'8388608','diskseq':str(19+n),
                                    'queue/logical_block_size':'512','removable':'0','dev':f'8:{n*16}'}.items():
                    put(f'sys/class/block/{disk}/{attr}',value)
                (d / f'sys/class/block/{disk}/holders').mkdir()
                put('dev/'+disk,'existing user data with a recognizable signature\n')
            before = [(d/'dev'/disk).read_bytes() for disk in disks]
            media = 'run/aegis-install/media/boot/'
            for name in ['vmlinuz','initramfs.gz']:
                put(media+name, name)
            put(media+'SHA256SUMS',''.join(hashlib.sha256(x.encode()).hexdigest()+'  '+x+'\n'
                for x in ['vmlinuz','initramfs.gz']) if media_ok else 'INVALID\n')
            stub('storage-fixture', """
case "$1" in
inspect) [ -n "$OFFER" ] || exit 1; echo "$OFFER 0.6.3 0.6.4 proof";;
live) [ "$SAVED" = yes ] || exit 3;;
preserve) echo "$*" > "$FIX/os-request";;
quick-clean) echo "$*" > "$FIX/quick-clean-request";;
*) exit 42;;
esac""")
            stub('blkid', ('if [ "$1" = "-t" ]; then echo "$FIX/dev/sda4"; exit 0; fi\n' if existing_aegis else '') +
                 ('case "$1" in -p) exit 2;; *) exit 2;; esac' if blank_disk else 'case "$1" in -p) exit 0;; *) exit 2;; esac'))
            if blank_disk:
                # Exercise an all-zero candidate without allocating a 4 GiB image.
                stub('cmp', 'echo scanned > "$FIX/full-disk-scan"; exit 0')
            stub('mount', 'if [ "$CHANGE_ID" = yes ]; then echo 20 > "$FIX/sys/class/block/sda/diskseq"; fi')
            stub('umount', 'exit 0')
            stub('chvt', 'exit 0')
            stub('sfdisk', 'printf "%s\\n" "$@" > "$FIX/partition-request"; exit 77')
            for path in ['grub-ab.cfg', 'bootx64.efi']:
                put('share/'+path, 'test')
            for arch in ['x86_64-efi', 'i386-pc']:
                (d/'grub'/arch).mkdir(parents=True)
            for tool in ['grub-editenv','mkfs.vfat','mke2fs','grub-install']:
                stub(tool, 'exit 78')
            master, slave = pty.openpty()
            try:
                (d/'dev/tty1').symlink_to(os.ttyname(slave))
                source = INSTALLER.read_text()
                source = source.replace('/usr/bin/python3 -I -B /usr/share/aegis-installer/iso-storage.py', 'storage-fixture')
                if blank_disk:
                    source = source.replace('/usr/bin/cmp -s -n', 'cmp -s -n')
                source = re.sub(r'/(run|proc|dev|var|sys|etc)/',lambda m:str(d)+m[0],source)
                for special in ['null','zero']:
                    source = source.replace(str(d)+'/dev/'+special, '/dev/'+special)
                source = source.replace('[ -b ','[ -f ').replace('[ ! -b ','[ ! -f ')
                source = source.replace('PATH=/usr/sbin:/usr/bin:/sbin:/bin','PATH='+str(d/'tools')+':/usr/bin:/bin')
                source = source.replace('/bin/busybox timeout 90','timeout 0.4')
                source = source.replace('/usr/sbin/',str(d/'tools')+'/')
                source = source.replace('/usr/bin/grub-editenv',str(d/'tools/grub-editenv'))
                source = source.replace('/usr/lib/grub',str(d/'grub')).replace('/usr/share/aegis-installer',str(d/'share'))
                if keys:
                    os.write(master,keys.encode())
                run_args = ['/bin/sh','-c',source]
                environment = dict(os.environ,FIX=str(d),CHANGE_ID='yes' if change_identity else 'no',
                                   OFFER=offer or '', SAVED='yes' if saved else 'no')
                try:
                    run = subprocess.run(run_args, capture_output=True,
                                         timeout=1.4 if expect_wait else 6, env=environment)
                except subprocess.TimeoutExpired:
                    if not expect_wait:
                        raise
                    run = None
                else:
                    if expect_wait:
                        self.fail('Interactive disk installer exited without explicit LIVE choice')
                import json
                snapshot = json.loads((d/'run/aegis/install-status.json').read_text())
                status = snapshot['status']
                if expect_wait:
                    self.assertEqual(snapshot['phase'], 'confirm_disk')
                write = d/'partition-request'
                args = write.read_text().splitlines() if write.exists() else []
                if status == 'os_replaced':
                    self.assertEqual((d/'os-request').read_text().strip(), 'preserve sda 19 proof')
                self.assertEqual((d/'quick-clean-request').exists(), bool(args))
                if blank_disk and 'aegis.confirmwipe=1' in cmdline:
                    self.assertFalse((d/'full-disk-scan').exists(),
                                     'Interactive disk discovery must not scan the entire device')
                self.assertEqual(before,[(d/'dev'/disk).read_bytes() for disk in disks])
                return status,args,run.returncode if run else None,(d/'run/aegis/install-live-only').exists()
            finally:
                os.close(master)
                os.close(slave)

    def test_blank_input_wrong_disk_or_wrong_consent_preserves_data(self):
        for keys in ['\nLIVE\n','sda\n\nLIVE\n','sda\nERASE sdb\nLIVE\n',
                     'sda\nerase sda\nLIVE\n','sdc\nLIVE\n','LIVE\n']:
            with self.subTest(keys=keys):
                self.assertEqual(self.exercise(keys),('live_data_preserved',[],0,True))

    def test_existing_aegis_state_is_not_mounted_on_decline(self):
        self.assertEqual(self.exercise('sda\nLIVE\n',existing_aegis=True),('live_data_preserved',[],0,True))

    def test_selected_disk_and_confirmed_erase_flags_only(self):
        status,args,code,guard = self.exercise('sdb\nERASE sdb\n',two_disks=True)
        self.assertEqual(status,'error')  # the mock stops at the first partition request
        self.assertEqual(args[:-1],['--wipe','always','--wipe-partitions','always'])
        self.assertTrue(args[-1].endswith('/dev/sdb'))
        self.assertNotEqual(code,0)
        self.assertTrue(guard)

    def test_media_identity_and_busy_disk_are_checked_before_partitioning(self):
        for flags,expected in [({'media_ok':False},'media_error'),({'change_identity':True},'device_changed'),
                               ({'mounted':True},'live_data_preserved')]:
            with self.subTest(flags=flags):
                status,args,_,guard=self.exercise('sda\nERASE sda\n',**flags)
                self.assertEqual((status,args,guard),(expected,[],True))

    def test_unattended_and_live_entries_cannot_wipe_used_disk(self):
        for cmd,expected in [('aegis.ephemeral=1 aegis.autoinstall=1','live_data_preserved'),
                             ('aegis.ephemeral=1','live')]:
            with self.subTest(cmd=cmd):
                self.assertEqual(self.exercise('sda\nERASE sda\n',cmdline=cmd),(expected,[],0,True))

    def test_kernel_flags_must_be_whole_literal_tokens(self):
        for cmd in ('aegisXautoinstall=1', 'aegis.autoinstall=1-extra', 'x-aegis.autoinstall=1'):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.exercise('sda\nERASE sda\n', cmdline='aegis.ephemeral=1 ' + cmd),
                                 ('live', [], 0, True))

    def test_local_preserve_choices_never_enter_partition_or_wipe(self):
        for verb in ('UPGRADE', 'REINSTALL'):
            with self.subTest(verb=verb):
                self.assertEqual(self.exercise(f'sda\n{verb} sda\n', offer=verb, saved=True),
                                 ('os_replaced', [], 0, True))

    def test_wrong_version_choice_and_decline_enter_live_with_config(self):
        for keys in ('sda\nREINSTALL sda\nLIVE\n', 'sda\n\nLIVE\n',
                     '\nLIVE\n', 'sda\nUPGRADE sdb\nLIVE\n'):
            self.assertEqual(self.exercise(keys, offer='UPGRADE', saved=True), ('live_saved', [], 0, True))

    def test_installer_waits_for_explicit_choice_and_does_not_write_on_idle(self):
        # No synthetic input means no consent and no silent transition into Live Mode.
        self.assertEqual(self.exercise('', expect_wait=True), ('checking', [], None, True))

    def test_single_blank_disk_still_requires_confirmation(self):
        self.assertEqual(self.exercise('LIVE\n', blank_disk=True), ('live_data_preserved', [], 0, True))
        self.assertEqual(self.exercise('\nLIVE\n', blank_disk=True), ('live_data_preserved', [], 0, True))
        status, args, code, guard = self.exercise('\nERASE\n', blank_disk=True)
        self.assertEqual(status, 'error')
        self.assertEqual(args[:-1], ['--wipe', 'always', '--wipe-partitions', 'always'])
        self.assertTrue(args[-1].endswith('/dev/sda'))
        self.assertNotEqual(code, 0)
        self.assertTrue(guard)
