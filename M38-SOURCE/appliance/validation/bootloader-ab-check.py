#!/usr/bin/env python3
"""Exercise GRUB A/B selection in a disposable VM, through its VGA console.

This tests the boot layer and fixed helper, not update signature verification.
No host mounts/devices, serial port, or host networking changes are used.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--iso', type=Path, help='Explicit ISO path, including a source-built Buildroot ISO')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--firmware', choices=['bios', 'uefi'], default='bios')
    args = parser.parse_args()
    os.environ.setdefault('OMP_THREAD_LIMIT', '1')
    tool, images, output = args.tool_root.resolve(), args.image_dir.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    iso = args.iso.resolve() if args.iso else images / 'aegis-validation-x86_64-bios.iso'
    harness_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    spec = importlib.util.spec_from_file_location('vga_helpers', Path(__file__).with_name('boot-check.py'))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    env = dict(os.environ, LD_LIBRARY_PATH=str(tool / 'usr/lib/x86_64-linux-gnu'))
    checks = []
    failure = None
    process, qmp, vga = None, None, None

    def check(ok, text):
        if not ok:
            raise RuntimeError(text)
        checks.append({'test': text, 'result': 'PASS'})
        print('PASS:', text, flush=True)

    def screen():
        return vga.text() if args.firmware == 'bios' else vga.visible_ocr()

    def type_keys(value):
        # Explicit releases avoid send-key's virtual-clock release timer leaving
        # keys held while a heavily scheduled TCG guest is starting login.
        for character in value:
            if character.isascii() and character.isalnum():
                code, shifted = character.lower(), character.isupper()
            else:
                code, shifted = helper.KEYS[character]
            keys = (['shift'] if shifted else []) + [code]
            events = [{'type': 'key', 'data': {'down': True, 'key': {'type': 'qcode', 'data': key}}}
                      for key in keys]
            events += [{'type': 'key', 'data': {'down': False, 'key': {'type': 'qcode', 'data': key}}}
                       for key in reversed(keys)]
            qmp.call('input-send-event', {'events': events})
            time.sleep(.04)

    def wait(predicate, description, timeout=180):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            text = screen()
            found = predicate(text)
            if found:
                return found
            if process.poll() is not None:
                raise RuntimeError('Guest exited while ' + description)
            time.sleep(.3 if args.firmware == 'bios' else .7)
        raise RuntimeError('Timed out: ' + description)

    def command(script):
        # Assertions run in the guest shell; only a fresh, easily recognized
        # result crosses the display channel. EFI OCR can merge V/W/U glyphs;
        # explicitly observe removal of the prior marker before each operation.
        # The printf template prevents echoed command text from being a result.
        if args.firmware == 'uefi':
            type_keys('clear\n')
            wait(lambda text: 'CHECK' not in text.upper(), 'cleared prior console result', 30)
            type_keys(script + "; result=$?; if [ \"$result\" = 0 ]; then printf '\\nCHECK %s\\n' PASS; "
                     "else printf '\\nCHECK %s\\n' FAIL; fi\n")
            value = wait(lambda text: re.search(r'^\s*CHECK\s+(PASS|FAIL)\s*$', text.upper(), re.M),
                         'fixed console operation', 60)
            return (0 if value.group(1) == 'PASS' else 1), ''
        # BIOS text access includes scrollback, so use a unique nonce there.
        nonce = ''.join(secrets.choice('ACEFHKPRTXY') for _ in range(8))
        type_keys("clear; " + script +
                 "; result=$?; if [ \"$result\" = 0 ]; then printf '\\nCHECK %s PASS\\n' " + nonce +
                 "; else printf '\\nCHECK %s FAIL\\n' " + nonce + '; fi\n')
        value = wait(lambda text: re.search(r'CHECK\s+' + nonce + r'\s+(PASS|FAIL)\b', text.upper()),
                     'fixed console operation', 60)
        return (0 if value.group(1) == 'PASS' else 1), ''

    def stop():
        nonlocal process, qmp
        if qmp:
            try:
                qmp.call('quit')
            except Exception:
                pass
            qmp.close()
            qmp = None
        if process:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            process = None

    temporary = tempfile.TemporaryDirectory(prefix='aegis-ab-')
    temp = Path(temporary.name)
    try:
        disk = temp / 'system.raw'
        with disk.open('wb') as stream:
            stream.truncate(512 * 1024 * 1024)
        variables = temp / 'OVMF_VARS.fd'
        if args.firmware == 'uefi':
            shutil.copyfile(tool / 'usr/share/OVMF/OVMF_VARS_4M.fd', variables)

        def boot(cd=False):
            nonlocal process, qmp, vga
            stop()
            port = helper.free_port()
            cmd = [str(tool / 'usr/bin/qemu-system-x86_64'), '-L', str(tool / 'usr/share/qemu'),
                   '-machine', 'pc' if args.firmware == 'bios' else 'q35', '-accel', 'tcg',
                   '-cpu', 'max', '-m', '768', '-smp', '2', '-display', 'none', '-serial', 'none',
                   '-monitor', 'none', '-vga', 'none', '-device', 'VGA,romfile=' + str(tool / 'usr/share/seabios/vgabios-stdvga.bin'),
                   '-qmp', f'tcp:127.0.0.1:{port},server=on,wait=off', '-nic', 'none',
                   '-drive', f'file={disk},if=virtio,format=raw', '-boot', 'd' if cd else 'c']
            if args.firmware == 'bios':
                cmd += ['-bios', str(tool / 'usr/share/seabios/bios-256k.bin')]
            else:
                cmd += ['-drive', 'if=pflash,format=raw,readonly=on,file=' + str(tool / 'usr/share/OVMF/OVMF_CODE_4M.fd'),
                        '-drive', 'if=pflash,format=raw,file=' + str(variables)]
            if cd:
                cmd += ['-cdrom', str(iso)]
            with (temp / 'qemu.stderr').open('wb') as stderr:
                process = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr)
            qmp = helper.Qmp(port, process)
            vga = helper.Vga(qmp, temp)
            wait(lambda s: re.search(r'login\s*:', s, re.I), 'automatic VGA login', 240)
            type_keys('admin\n')
            # Match the actual capitalized login prompt, never the banner's
            # 'Initial password:' text in VGA scrollback.
            wait(lambda s: re.search(r'\bPassword\s*:', s), 'password prompt', 30)
            type_keys('aegis\n')
            wait(lambda s: 'aegis#' in s or (args.firmware == 'uefi' and
                  re.search(r'aeg\s*i\s*s\s*[#t+]', s, re.I)), 'authenticated shell prompt', 60)
            code, _ = command('test \"$(id -u)\" = 0')
            check(code == 0, 'Authenticated VGA administrator shell is available')

        def slot(expected, trial):
            code, _ = command('grep -qw aegis.slot=' + expected + ' /proc/cmdline && grep -qw aegis.trial=' + str(trial) + ' /proc/cmdline')
            check(code == 0,
                  'Actual kernel booted slot ' + expected + ' with trial=' + str(trial))

        boot(cd=True)
        code, _ = command('test -s /var/lib/aegis/installation.json && sync')
        check(code == 0, 'No-input installer committed persistent disk state')
        boot()
        slot('a', 0)
        code, _ = command('cp /run/aegis/boot/slots/a/vmlinuz /run/aegis/boot/slots/b/vmlinuz && cp /run/aegis/boot/slots/a/initramfs.gz /run/aegis/boot/slots/b/initramfs.gz && /usr/sbin/aegis-boot-slot arm b && sync')
        check(code == 0, 'Fixed helper arms a complete inactive slot')
        boot()
        slot('b', 1)
        code, _ = command('/usr/bin/grub-editenv /run/aegis/boot/grub/trial.env list | grep -qx aegis_tries=0')
        check(code == 0, 'GRUB consumed the candidate attempt before running its kernel')
        boot()
        slot('a', 0)
        check(True, 'Unconfirmed candidate falls back on the next cold boot')
        code, _ = command("printf 'INVALID_KERNEL' > /run/aegis/boot/slots/b/vmlinuz; /usr/sbin/aegis-boot-slot arm b && sync")
        check(code == 0, 'Isolated negative fixture arms a nonempty invalid kernel')
        boot()
        slot('a', 0)
        check(True, 'Kernel-load failure returns directly to the last-good slot')
        code, _ = command('cp /run/aegis/boot/slots/a/vmlinuz /run/aegis/boot/slots/b/vmlinuz && /usr/sbin/aegis-boot-slot arm b && sync')
        check(code == 0, 'Inactive slot can be staged again after a failed candidate')
        boot()
        slot('b', 1)
        code, _ = command('/usr/sbin/aegis-boot-slot confirm a')
        check(code != 0, 'Helper rejects confirmation of a slot that is not running')
        code, _ = command('/usr/sbin/aegis-boot-slot arm b')
        check(code != 0, 'Helper rejects arming the currently running slot')
        code, _ = command('/usr/sbin/aegis-boot-slot arm a')
        check(code != 0, 'An unconfirmed candidate cannot arm or replace its last-good recovery slot')
        code, _ = command('/usr/sbin/aegis-boot-slot confirm b && sync')
        check(code == 0, 'Explicit administrator confirmation commits the actual running slot')
        boot()
        slot('b', 0)
        code, _ = command("printf 'CORRUPTED_TRIAL_METADATA' > /run/aegis/boot/grub/trial.env; sync")
        check(code == 0, 'Isolated fixture corrupts trial metadata while preserving last-good metadata')
        boot()
        slot('b', 0)
        check(True, 'Corrupt trial metadata cannot replace the independent last-good selection')
    except Exception as exc:
        failure = str(exc)
        if vga and qmp:
            try:
                (output / 'failure-screen.txt').write_text(helper.sanitized(screen()))
            except Exception:
                pass
    finally:
        stop()
        temporary.cleanup()
    with iso.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    report = {'firmware': args.firmware, 'iso_sha256': digest, 'iso_file': iso.name,
              'harness_sha256': harness_sha256, 'passed': len(checks), 'checks': checks, 'failure': failure,
              'serial_device': False, 'installation_keyboard_input': False, 'authenticated_console_test_commands': True,
              'update_signature_validation_scope': False, 'scope': 'Real disposable QEMU boot chain, GRUB metadata and fixed root helper',
              'temporary_disks_and_screenshots_removed': True}
    (output / ('bootloader-ab-' + args.firmware + '-results.json')).write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': len(checks), 'failure': failure, 'iso_sha256': digest}))
    if failure:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
