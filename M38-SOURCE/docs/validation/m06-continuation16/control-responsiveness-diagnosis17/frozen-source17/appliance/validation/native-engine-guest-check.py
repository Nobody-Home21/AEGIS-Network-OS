#!/usr/bin/env python3
"""Execute an explicit read-only diagnostic medium inside a disposable guest.

No host devices, mounts, network namespace or firewall mutations are used. The
second ISO must contain run.sh. Its exact bytes and the appliance ISO are bound
in the result; a passed fixture is not a claim about unexecuted release paths.
"""
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--iso', type=Path, required=True)
    parser.add_argument('--fixture-iso', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--memory-mib', type=int, default=4096)
    parser.add_argument('--timeout', type=int, default=600)
    parser.add_argument('--isolated-nics', action='store_true',
                        help='Two private user-mode DHCP networks with external access restricted and no host forwarding')
    parser.add_argument('--fixture-script', default='run.sh',
                        help='Explicit bounded shell entrypoint filename on the diagnostic medium')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,59}\.sh', args.fixture_script):
        parser.error('Fixture entrypoint must be one safe shell-script basename')
    if args.output.exists() or not 1024 <= args.memory_mib <= 16384 or not 60 <= args.timeout <= 1800:
        parser.error('New report and bounded guest resources are required')
    boot = load('aegis_native_boot', HERE / 'boot-check.py')
    origin = load('aegis_native_console', HERE / 'origin-boot-check.py')
    tool = args.tool_root.resolve()
    env = dict(os.environ, LD_LIBRARY_PATH=str(tool / 'usr/lib/x86_64-linux-gnu'), OMP_THREAD_LIMIT='1')
    frozen = {'appliance_iso': sha(args.iso), 'diagnostic_iso': sha(args.fixture_iso), 'harness': sha(Path(__file__))}
    report = {'schema_version': 1, 'inputs_sha256': frozen, 'passed': False,
              'scope': 'Explicit native diagnostic script on a disposable BIOS guest',
              'serial_device': False, 'host_network_changes': False, 'writable_guest_disk': False,
              'firmware': 'bios', 'memory_mib': args.memory_mib}
    report['fixture_script'] = args.fixture_script
    report['network_mode'] = ('two restricted QEMU user-mode networks; no host forwarding'
                              if args.isolated_nics else 'no virtual network interfaces')
    with tempfile.TemporaryDirectory(prefix='aegis-native-guest-') as temporary:
        temporary = Path(temporary)
        port = boot.free_port()
        command = [str(tool / 'usr/bin/qemu-system-x86_64'), '-L', str(tool / 'usr/share/qemu'),
                   '-machine', 'pc', '-cpu', 'max', '-accel', 'tcg,thread=single',
                   '-m', str(args.memory_mib), '-smp', '1', '-vga', 'none',
                   '-device', 'VGA,romfile=' + str(tool / 'usr/share/seabios/vgabios-stdvga.bin'),
                   '-display', 'none', '-serial', 'none', '-monitor', 'none', '-no-reboot', '-no-shutdown',
                   '-qmp', f'tcp:127.0.0.1:{port},server=on,wait=off', '-boot', 'd',
                   '-cdrom', str(args.iso.resolve()),
                   '-bios', str(tool / 'usr/share/seabios/bios-256k.bin'),
                   '-drive', 'if=ide,index=3,media=cdrom,readonly=on,file=' + str(args.fixture_iso.resolve())]
        if args.isolated_nics:
            command += ['-netdev', 'user,id=wan,net=198.51.100.0/24,dhcpstart=198.51.100.240,restrict=on',
                        '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
                        '-netdev', 'user,id=lan,net=192.168.0.0/24,dhcpstart=192.168.0.240,restrict=on',
                        '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02']
        else:
            command += ['-net', 'none']
        process = qmp = vga = None
        try:
            with (temporary / 'qemu.stderr').open('wb') as error:
                process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=error)
            qmp = boot.Qmp(port, process)
            vga = boot.Vga(qmp, temporary)
            vga.wait(lambda value: bool(re.search(r'login\s*:', value, re.I)), 'native diagnostic VGA login', timeout=300)
            if not re.search(r'login\s*:', vga.visible_ocr(), re.I):
                raise RuntimeError('Visible VGA login was not confirmed')
            vga.type('admin\n')
            vga.wait(lambda value: 'Password:' in value, 'administrator password prompt', timeout=60, visible=True)
            time.sleep(.5)
            for character in 'aegis\n':
                vga.type(character)
                time.sleep(.06)
            vga.wait(lambda value: 'aegis#' in value, 'authenticated administrator shell', timeout=90)
            receipt = origin.framed_probe(vga,
                "mkdir -p /run/aegis-native-fixture; mount -t iso9660 -o ro,nodev,nosuid /dev/sr1 /run/aegis-native-fixture; "
                "printf 'ready='; test -f /run/aegis-native-fixture/" + args.fixture_script + " && printf 1; printf ';kernel='; uname -r; "
                "printf ';root='; cat /run/aegis/rootfs.sha256; printf ';'", timeout=60)
            if receipt.get('ready') != '1':
                raise RuntimeError('Read-only diagnostic medium did not mount')
            report['guest'] = receipt
            marker = 'AEGIS_NATIVE_DONE_' + frozen['diagnostic_iso'][:8]
            vga.type("(/bin/sh /run/aegis-native-fixture/" + args.fixture_script + " >/run/aegis-native.log 2>&1; r=$?; "
                     "echo $r >/run/aegis-native.exit; printf '\\n" + marker + "\\n') &\n")
            # Match a printed marker on its own line, never the echoed command.
            vga.wait(lambda value: re.search(r'\s' + re.escape(marker) + r'\s', value),
                     'native diagnostic script completion', timeout=args.timeout)
            outcome = origin.framed_probe(vga,
                "printf 'exit='; cat /run/aegis-native.exit; printf ';bytes='; wc -c </run/aegis-native.log; "
                "printf ';digest='; sha256sum /run/aegis-native.log | cut -d ' ' -f 1; printf ';'", timeout=60)
            report['outcome'] = outcome
            size = int(outcome['bytes'])
            if size > 262144:
                raise RuntimeError('Native diagnostic log exceeds its 256 KiB export limit')
            # Detailed native TC and protocol counters are repetitive. Transfer
            # a bounded gzip stream over the authenticated VGA shell, then
            # verify both compressed and original digests before accepting it.
            wire = origin.framed_probe(vga,
                "gzip -c /run/aegis-native.log >/run/aegis-native.log.gz; printf 'bytes='; "
                "wc -c </run/aegis-native.log.gz; printf ';digest='; "
                "sha256sum /run/aegis-native.log.gz | cut -d ' ' -f 1; printf ';'", timeout=60)
            wire_size = int(wire['bytes'])
            if wire_size > 65536:
                raise RuntimeError('Compressed native diagnostic log exceeds its 64 KiB wire limit')
            report['compressed_log'] = wire
            compressed = bytearray()
            for offset in range(0, wire_size, 768):
                block = origin.framed_probe(vga,
                    "printf 'data='; dd if=/run/aegis-native.log.gz bs=1 skip=" + str(offset)
                    + " count=768 2>/dev/null | openssl base64 -A; printf ';'", timeout=60)
                compressed.extend(base64.b64decode(block['data'], validate=True))
            if len(compressed) != wire_size or hashlib.sha256(compressed).hexdigest() != wire['digest']:
                raise RuntimeError('Compressed native diagnostic transfer failed its digest check')
            import io
            with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
                data = stream.read(262145)
            if len(data) != size or hashlib.sha256(data).hexdigest() != outcome['digest']:
                raise RuntimeError('Native diagnostic log transfer failed its digest check')
            args.output.parent.mkdir(parents=True, exist_ok=True)
            log = args.output.with_suffix('.guest.log')
            log.write_bytes(data)
            report['guest_log_sha256'] = sha(log)
            report['guest_log'] = log.name
            print(data.decode(errors='replace'), flush=True)
            report['inputs_unchanged'] = frozen == {'appliance_iso': sha(args.iso), 'diagnostic_iso': sha(args.fixture_iso), 'harness': sha(Path(__file__))}
            report['passed'] = outcome.get('exit') == '0' and report['inputs_unchanged']
            if not report['passed']:
                raise RuntimeError('Native diagnostic failed or an input changed')
        except Exception as error:
            report['failure'] = str(error)
            if vga:
                try:
                    report['console_diagnostic'] = boot.sanitized(vga.visible_ocr(), ['aegis'])[-6000:]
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
