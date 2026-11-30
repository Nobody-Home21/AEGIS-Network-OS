#!/usr/bin/env python3
"""Prove an unchanged early bootstrap rejects a corrupted immutable root.

Only disposable files and a read-only diagnostic medium are used. Direct
kernel launch isolates the early hash-verification boundary; it does not
qualify firmware authentication, Secure Boot, installation or persistence.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--payload-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('A new result path is required')
    payloads = {name: args.payload_dir / filename for name, filename in [
        ('kernel', 'vmlinuz'), ('bootstrap', 'aegis-validation-initramfs.cpio.gz'),
        ('rootfs', 'rootfs.squashfs')]}
    for path in payloads.values():
        if path.is_symlink() or not path.is_file():
            parser.error('Exact regular kernel, bootstrap and root payloads are required')
    if not 8192 <= payloads['rootfs'].stat().st_size <= 512 * 1024 * 1024:
        parser.error('The root payload must fit the bounded negative fixture')
    spec = importlib.util.spec_from_file_location('immutable_rejection_boot',
            Path(__file__).with_name('boot-check.py'))
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    tool = args.tool_root.resolve()
    environment = dict(os.environ, LD_LIBRARY_PATH=str(tool / 'usr/lib/x86_64-linux-gnu'),
                       OMP_THREAD_LIMIT='1')
    frozen = {name: digest(path) for name, path in payloads.items()}
    frozen['harness'] = digest(Path(__file__))
    # A mismatched baseline pair is not a valid corruption test. Establish the
    # exact regular root-owned digest pin before changing the disposable copy.
    spec = importlib.util.spec_from_file_location('immutable_rejection_records',
            Path(__file__).with_name('build-squashfs-root.py'))
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    records = builder.load_records(payloads['bootstrap'], frozen['bootstrap'])
    pin = records.get('etc/aegis/rootfs.sha256')
    if (pin is None or not stat.S_ISREG(pin['fields'][1])
            or pin['fields'][2:4] != [0, 0]
            or pin['data'] != (frozen['rootfs'] + '\n').encode()):
        parser.error('The unchanged bootstrap must pin the exact original root payload')
    report = {'schema_version': 1, 'passed': False, 'inputs_sha256': frozen,
              'scope': 'Corrupted-root rejection by unchanged early bootstrap under direct kernel launch',
              'secure_boot_qualified': False, 'serial_device': False,
              'host_network_changes': False, 'writable_guest_disk': False,
              'mutation': {'rootfs_byte_offset': 4096, 'xor': 1},
              'original_bootstrap_pin_verified': True, 'checks': []}

    def check(value, message):
        report['checks'].append({'test': message, 'passed': bool(value)})
        print(('PASS: ' if value else 'FAIL: ') + message, flush=True)
        if not value:
            raise RuntimeError(message)

    with tempfile.TemporaryDirectory(prefix='aegis-root-rejection-') as directory:
        directory = Path(directory)
        corrupted = directory / 'rootfs.squashfs'
        shutil.copyfile(payloads['rootfs'], corrupted)
        with corrupted.open('r+b') as stream:
            stream.seek(4096)
            original = stream.read(1)
            stream.seek(4096)
            stream.write(bytes([original[0] ^ 1]))
        report['corrupted_rootfs_sha256'] = digest(corrupted)
        check(report['corrupted_rootfs_sha256'] != frozen['rootfs']
              and corrupted.stat().st_size == payloads['rootfs'].stat().st_size,
              'The disposable root payload differs while its length is preserved')
        media = directory / 'corrupted-root.iso'
        subprocess.run([str(tool / 'usr/bin/xorriso'), '-as', 'mkisofs', '-quiet', '-R',
                        '-V', 'AEGIS_ROOT_NEGATIVE', '-o', str(media), '-graft-points',
                        'boot/rootfs.squashfs=' + str(corrupted)],
                       env=environment, check=True, stdout=subprocess.DEVNULL)
        report['diagnostic_iso_sha256'] = digest(media)
        port = boot.free_port()
        command = [str(tool / 'usr/bin/qemu-system-x86_64'), '-L', str(tool / 'usr/share/qemu'),
                   '-machine', 'pc', '-cpu', 'max', '-accel', 'tcg,thread=single',
                   '-m', '1024', '-smp', '1', '-vga', 'none',
                   '-device', 'VGA,romfile=' + str(tool / 'usr/share/seabios/vgabios-stdvga.bin'),
                   '-display', 'none', '-serial', 'none', '-monitor', 'none', '-net', 'none',
                   '-no-reboot', '-no-shutdown', '-qmp', f'tcp:127.0.0.1:{port},server=on,wait=off',
                   '-bios', str(tool / 'usr/share/seabios/bios-256k.bin'),
                   '-kernel', str(payloads['kernel'].resolve()),
                   '-initrd', str(payloads['bootstrap'].resolve()),
                   '-append', 'console=tty0 quiet aegis.ephemeral=1', '-cdrom', str(media)]
        process = qmp = vga = None
        try:
            with (directory / 'qemu.stderr').open('wb') as errors:
                process = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=errors)
            qmp = boot.Qmp(port, process)
            vga = boot.Vga(qmp, directory)
            vga.wait(lambda value: 'Network services remain stopped.' in ' '.join(value.split())
                     and 'Boot trusted recovery media to inspect this installation.'
                     in ' '.join(value.split()),
                     'complete early immutable-root rejection and recovery message', timeout=180)
            screen = ' '.join(vga.text().split())
            check('AEGIS immutable root:' in screen and
                  'Available optical root payload failed its embedded SHA-256 check' in screen and
                  'Network services remain stopped.' in screen,
                  'The unchanged bootstrap refuses the root whose SHA256 does not match its embedded pin')
            check('Boot trusted recovery media to inspect this installation.' in screen,
                  'Failure remains at the early recovery boundary')
            check('AEGIS Network OS - local console' not in screen and 'aegis login:' not in screen,
                  'The rejected root never reaches product init or its administrator login')
            check(frozen == {**{name: digest(path) for name, path in payloads.items()},
                             'harness': digest(Path(__file__))},
                  'Original release payloads and the qualification harness remain unchanged')
            report['console_observation'] = screen[-3000:]
            report['passed'] = True
        except Exception as error:
            report['failure'] = str(error)
            if vga:
                try:
                    report['console_observation'] = ' '.join(vga.text().split())[-3000:]
                except Exception:
                    pass
            raise
        finally:
            if qmp:
                try:
                    qmp.call('quit')
                except Exception:
                    pass
                qmp.close()
            if process:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
