#!/usr/bin/env python3
"""Fail-closed BIOS/UEFI installation + reboot + persistence evidence gate.

Requires a prebuilt ISO and disposable QEMU tooling. This program NEVER builds
an ISO, mounts any real block device, or overwrites an existing image. It
reuses the AEGIS native installer harness, which creates its own sparse disks.
A legacy ISO proves old-disk preservation, NOT automatic cross-generation
upgrade or a migrated backup restoration. Never infer results from a dry run.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / 'appliance/validation/installer-boot-check.py'


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('iso', 'initramfs', 'rootfs', 'tool-root'):
        parser.add_argument('--' + option, type=Path, required=True)
    parser.add_argument('--legacy-iso', type=Path)
    parser.add_argument('--geo-csv', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout-seconds', type=int, default=7200)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    receipt_file = output / 'M23-NATIVE-RESULTS.json'
    paths = {k: getattr(args, k.replace('-', '_')) for k in ['iso', 'initramfs', 'rootfs', 'legacy-iso', 'geo-csv']}
    errors = []
    for label, path in paths.items():
        if path is not None and (path.is_symlink() or not path.is_file()):
            errors.append(label + ' must be a regular existing input file')
    if args.timeout_seconds < 300 or args.timeout_seconds > 28800:
        errors.append('invalid native test timeout')
    for command in ('qemu-system-x86_64', 'qemu-img', 'debugfs'):
        if not shutil.which(command):
            errors.append('missing native tool: ' + command)
    if not HARNESS.is_file():
        errors.append('missing pinned installer harness')
    identities = {label: sha(path) for label, path in paths.items() if path is not None and path.is_file() and not path.is_symlink()}
    result = {
        'schema': 1,
        'kind': 'AEGIS-M23-native-installed-disk-qualification',
        'status': 'NOT_RUN' if errors else 'RUNNING',
        'qualified': False,
        'built_iso': False,
        'input_sha256': identities,
        'requirements': ['BIOS isolated installation', 'UEFI isolated installation',
                         'cold disk-only reboot and persistence', 'network topology recovery',
                         'core protocol persistence', 'Geo/QoS persistence', 'legacy disk preservation',
                         'authenticated older backup generation 1-3 restoration on a separate new install'],
        'legacy_backup_restoration_qualified': False,
        'results': [], 'errors': errors,
    }
    def save():
        receipt_file.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    save()
    if errors:
        print('Native qualification NOT RUN:', '; '.join(errors), file=sys.stderr)
        return 2
    for firmware in ('bios', 'uefi'):
        output_directory = output / firmware
        command = [sys.executable, str(HARNESS),
                   '--tool-root', str(args.tool_root), '--image-dir', str(args.iso.parent),
                   '--iso', str(args.iso), '--initramfs', str(args.initramfs),
                   '--rootfs', str(args.rootfs), '--firmware', firmware,
                   '--output', str(output_directory), '--verify-state', '--verify-topology',
                   '--verify-core', '--verify-extensions']
        if args.geo_csv:
            command += ['--geo-csv', str(args.geo_csv)]
        if args.legacy_iso:
            command += ['--legacy-iso', str(args.legacy_iso)]
        started = time.monotonic()
        try:
            with (output / (firmware + '.log')).open('w') as log:
                outcome = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                         timeout=args.timeout_seconds, check=False)
            report_path = output_directory / ('installer-' + firmware + '-results.json')
            report = json.loads(report_path.read_text()) if report_path.is_file() else {}
            passed = (outcome.returncode == 0 and report.get('qualification_complete') is True
                      and report.get('inputs_unchanged') is True
                      and report.get('administrator_state_full_boot_checked') is True
                      and report.get('topology_full_boot_checked') is True
                      and report.get('core_full_boot_checked') is True
                      and report.get('extensions_full_boot_checked') is True
                      and (args.legacy_iso is None or report.get('legacy_storage_preservation_checked') is True))
            result['results'].append({'firmware': firmware, 'passed': passed,
                                      'returncode': outcome.returncode,
                                      'elapsed_seconds': round(time.monotonic() - started, 2),
                                      'report': str(report_path),
                                      'scope': 'install/reboot/persistence; legacy disk preservation only'})
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            result['results'].append({'firmware': firmware, 'passed': False,
                                      'error': type(error).__name__})
            passed = False
        if not passed:
            result['status'] = 'FAILED'
            result['errors'].append(firmware + ' native qualification failed')
            save()
            return 1
        save()
    # Native old-backup restore is distinct from the old-disk isolation gate.
    # Do not mark all migration acceptance complete until that extra test runs.
    result['status'] = 'PARTIAL' if args.legacy_iso else 'PARTIAL_NO_LEGACY_ISO'
    result['errors'].append('Generation 1/2/3 authenticated backup restoration not yet proven on native installed disks')
    result['qualified'] = False
    save()
    return 3

if __name__ == '__main__':
    sys.exit(main())
