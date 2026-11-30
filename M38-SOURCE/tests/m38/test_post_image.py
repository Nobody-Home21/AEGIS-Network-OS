"""Exercise the real post-image hook, packer and evidence gates with native-tool stand-ins."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import signal
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BOARD = Path('appliance/buildroot/board/x86_64')
VALIDATION = Path('appliance/validation')


class ImageRetry(unittest.TestCase):
    def test_retry_interruption_and_paired_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            project = work / 'source'
            for relative in [BOARD/'post-image.sh', BOARD/'verify-kernel-config.py',
                             BOARD/'verify-minimal-image.py', BOARD/'linux.fragment',
                             Path('scripts/verify-image-compression.py'), Path('scripts/verify-guest-root.py'),
                             *[VALIDATION/name for name in ('build-squashfs-root.py', 'repack-profile.py',
                                                            'init-squashfs', 'init', 'iso-storage.py', 'install.sh')]]:
                (project / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / relative, project / relative)
            target, images, build, host = (work/name for name in ('target','images','build','host'))
            images.mkdir()
            kernel = build/'linux-fixture'
            (kernel/'include/config').mkdir(parents=True)
            (kernel/'include/config/kernel.release').write_text('fixture\n')
            (kernel/'aegis-kernel-patches.json').write_text('{}')
            shutil.copy2(ROOT/BOARD/'linux.fragment', kernel/'.config')
            (work/'.config').write_text((ROOT/'appliance/buildroot/configs/aegis_x86_64_defconfig').read_text() + '\nBR2_PACKAGE_BUSYBOX=y\n')
            shutil.copytree(ROOT/BOARD/'overlay', target)
            (target/'usr/bin').mkdir(exist_ok=True)
            (target/'usr/bin/aegis').write_text('fixture')
            (images/'bzImage').write_bytes(b'kernel fixture')
            pack = runpy.run_path(str(ROOT/VALIDATION/'build-squashfs-root.py'))
            # A freestanding host ELF needs no distro-specific shared libraries.
            elf = work/'helper'
            subprocess.run(['cc','-nostdlib','-static','-Wl,-e,_start','-x','c','-','-o',elf],
                           input=b'void _start(void) {}', check=True)
            rows = {}
            for name in ('bin/busybox','usr/bin/aegis','usr/sbin/blkid'):
                pack['put'](rows, name, elf.read_bytes(), 0o755)
            rows['bin/sh'] = pack['new_record']('bin/sh', stat.S_IFLNK | 0o777, b'busybox')
            full = images/'rootfs.cpio.gz'
            pack['write_newc'](rows, full)
            original = full.read_bytes()
            (host/'bin').mkdir(parents=True)
            compressor = host/'bin/mksquashfs'
            compressor.write_text("""#!/usr/bin/env python3
import hashlib, os, pathlib, struct, sys, tarfile
if os.environ.get('BREAK_PACK'):
    sys.exit('injected native compressor failure')
members = {}
with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
    for entry in archive:
        if entry.isfile():
            members[entry.name] = hashlib.sha256(archive.extractfile(entry).read()).hexdigest()
assert {'usr/bin/aegis','init','usr/sbin/aegis-auto-install'} <= set(members)
# Synthetic superblock sufficient for verifier orchestration. No mountable root is claimed.
header = bytearray(128)
header[:4] = b'hsqs'
struct.pack_into('<I',header,12,1048576)
struct.pack_into('<HH',header,20,4,20)
struct.pack_into('<HH',header,28,4,0)
struct.pack_into('<Q',header,40,len(header))
header[96:] = hashlib.sha256(repr(sorted(members.items())).encode()).digest()
pathlib.Path(sys.argv[2]).write_bytes(header + bytes(4096 - len(header)))
""")
            compressor.chmod(0o755)
            iso = project/'scripts/build-iso.sh'
            iso.write_text('#!/bin/sh\nset -eu\ncat "$1/bzImage" "$1/rootfs.cpio.gz" "$1/rootfs.squashfs" >"$2"\n[ -z "${BREAK_ISO:-}" ]\n')
            iso.chmod(0o755)
            # Guest serial transport is the boundary here. The actual probe checks the hash.
            qemu = host/'bin/qemu-system-x86_64'
            qemu.write_text("""#!/bin/sh
set -eu
[ -z "${BREAK_MOUNT:-}" ] || { echo 'Kernel panic'; exit 1; }
stage=$(dirname "$(readlink -f test.iso)")
root_hash=$(sha256sum "$stage/rootfs.squashfs" | cut -d' ' -f1)
echo "AEGIS mounted verified SquashFS source=optical sha256=$root_hash"
""")
            qemu.chmod(0o755)
            env = dict(os.environ, PATH=str(host/'bin') + os.pathsep + os.environ['PATH'], BINARIES_DIR=str(images), HOST_DIR=str(host),
                       TARGET_DIR=str(target), BUILD_DIR=str(build), AEGIS_IMAGE_COMPRESSION_PROFILE='smallest')
            def run(ok=True, **extra):
                # A failing native shim must never leave the entire host-check
                # blocked indefinitely. Kill the whole subprocess group, not
                # only the shell, so its inherited pipes cannot hold the gate.
                process = subprocess.Popen(
                    ['sh', project/BOARD/'post-image.sh'], env=env | extra,
                    text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True,
                )
                try:
                    stdout, stderr = process.communicate(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    stdout, stderr = process.communicate()
                    self.fail('post-image fixture exceeded 30 seconds: '
                              + (stdout + stderr)[-2048:])
                self.assertEqual(process.returncode == 0, ok, stdout + stderr)
                self.assertFalse(list(images.glob('.aegis-publish.*')))
                return stderr
            def snapshot():
                return {p.name:hashlib.sha256(p.read_bytes()).digest() for p in images.iterdir()}
            run()
            subprocess.run(['sha256sum','--quiet','-c','SHA256SUMS'], cwd=images, check=True)
            self.assertEqual((images/'aegis-buildroot-full.cpio.gz').read_bytes(), original)
            self.assertNotEqual(full.read_bytes(), original)
            self.assertEqual(json.loads((images/'immutable-root-manifest.json').read_text())[
                'input_initramfs_sha256'], hashlib.sha256(original).hexdigest())
            before = snapshot()
            run()
            self.assertEqual(snapshot(), before)
            self.assertIn('Guest rejected', run(False, BREAK_MOUNT='1'))
            self.assertEqual(snapshot(), before)
            run(False, BREAK_ISO='1')
            self.assertEqual(snapshot(), before)
            self.assertIn('injected native compressor failure', run(False, BREAK_PACK='1'))
            self.assertEqual(snapshot(), before)
            # Simulate termination after publishing the bootstrap but before its public manifest.
            (images/'immutable-root-manifest.json').unlink()
            run()
            self.assertEqual(snapshot(), before)
            (images/'aegis-buildroot-full.cpio.gz').write_bytes(b'wrong full archive')
            self.assertIn('Full Buildroot cpio unavailable', run(False))
            full.write_bytes(original)
            run()
            self.assertEqual(snapshot(), before)
