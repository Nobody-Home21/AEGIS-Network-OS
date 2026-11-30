#!/usr/bin/env python3
"""Boot the published kernel and bootstrap against the exact ISO, without a writable disk."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import subprocess
import tempfile
import time


def sha(path):
    with path.open('rb') as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
        return digest.hexdigest()


def check(images, emulator, timeout=240):
    images = images.resolve(strict=True)
    files = {name: sha(images/name) for name in ('aegis-x86_64.iso', 'rootfs.squashfs', 'rootfs.cpio.gz', 'bzImage')}
    marker = b'AEGIS mounted verified SquashFS source=optical sha256=' + files['rootfs.squashfs'].encode()
    # Use a local alias so commas in the original directory are not parsed as QEMU drive options.
    with tempfile.TemporaryDirectory(prefix='aegis-root-probe-') as tmp:
        (Path(tmp)/'test.iso').symlink_to(images/'aegis-x86_64.iso')
        args = [emulator, '-no-user-config', '-machine', 'pc', '-accel', 'tcg,thread=single',
                '-cpu', 'max', '-smp', '1', '-m', '1024', '-display', 'none', '-serial', 'stdio',
                '-monitor', 'none', '-nic', 'none', '-no-reboot',
                '-kernel', str(images/'bzImage'), '-initrd', str(images/'rootfs.cpio.gz'),
                '-append', 'console=ttyS0,115200 aegis.ephemeral=1',
                '-drive', 'file=test.iso,media=cdrom,if=ide,readonly=on,format=raw']
        process = subprocess.Popen(args, cwd=tmp, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
        tail = b''
        partial = b''
        deadline = time.monotonic() + timeout
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while time.monotonic() < deadline:
                    if not selector.select(max(0, deadline - time.monotonic())):
                        break
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    tail = (tail + chunk)[-12288:]
                    lines = (partial + chunk).split(b'\n')
                    partial = lines.pop()[-4096:]
                    for line in lines:
                        if line.rstrip(b'\r') == marker:
                            return {'passed': True, 'scope':'Guest kernel mounted the verified optical SquashFS',
                                    'files': files, 'writable_guest_disk':False, 'network':False}
                        if b'Network services remain stopped' in line or b'Kernel panic' in line:
                            raise RuntimeError('Guest rejected the root\n' + tail.decode(errors='replace'))
            raise RuntimeError('Guest exited or timed out before the verified mount\n' + tail.decode(errors='replace'))
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            process.stdout.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    evidence = check(args.images, 'qemu-system-x86_64')
    with args.output.open('x') as out:
        json.dump(evidence, out, indent=2)
        out.write('\n')
    print('PASS: exact built guest kernel mounted the ISO root read-only')
