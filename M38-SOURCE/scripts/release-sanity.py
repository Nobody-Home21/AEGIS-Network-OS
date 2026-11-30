#!/usr/bin/env python3
"""Non-destructive AEGIS source regression gate; no root or network required.

Usage: python3 -B scripts/release-sanity.py [--include-slow-image] [--report FILE]
Does not replace Rust compilation, Buildroot image checks, or VM/hardware tests.
Each command runs as its own bounded process group to avoid orphaned children.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def checked_process(args, *, timeout=40):
    process = subprocess.Popen(args, cwd=ROOT, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               start_new_session=True, text=True,
                               env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # A shell's children inherit its pipes. Killing only the parent can
        # leave the test suspended forever in communicate().
        os.killpg(process.pid, signal.SIGKILL)
        output, _ = process.communicate(timeout=5)
        return False, f'TIMEOUT after {timeout}s\n{output[-1600:]}'
    return process.returncode == 0, output[-2000:]


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--include-slow-image', action='store_true')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    rows = []
    started = time.monotonic()

    def item(name, argv=None, *, limit=40, validation=None):
        since = time.monotonic()
        try:
            if validation:
                validation()
                ok, message = True, 'source structure checked'
            else:
                ok, message = checked_process(argv, timeout=limit)
        except Exception as error:
            ok, message = False, str(error)
        rows.append({'check': name, 'passed': ok,
                     'seconds': round(time.monotonic() - since, 3),
                     'detail': message if not ok else message[-100:]})
        print(f"{'PASS' if ok else 'FAIL'} {name} ({rows[-1]['seconds']}s)", flush=True)

    def source_invariants():
        src = (ROOT/'src/utm.rs').read_text()
        utm_test = (ROOT/'tests/utm.rs').read_text()
        post_test = (ROOT/'tests/m38/test_post_image.py').read_text()
        required = {
            'lifecycle lock has bounded acquisition': 'fn operation_lock_with_grace' in src
                and 'UTM_LOCK_RETRY_INTERVAL' in src,
            'UTM live lock is not ignored': 'let _lock = operation_lock_with_grace(p, CONTAINMENT_LOCK_GRACE)?;' in src,
            'ACL does not change before the lifecycle lock': src.index('let _lock = operation_lock_with_grace(p, CONTAINMENT_LOCK_GRACE)?;')
                < src.index('proxy_reload::write_changed(&p.run.join("ai-acls.conf")'),
            'lock-conflict test retains fail-closed assertion': 'expect_err("expiry must never bypass a busy lifecycle lock")' in utm_test,
            'lock test has bounded EAGAIN handling': 'UTM lifecycle lock was not available after sync_actions' in utm_test,
            'post-image harness kills hung child process groups': 'os.killpg(process.pid, signal.SIGKILL)' in post_test,
        }
        bad = [key for key, passed in required.items() if not passed]
        if bad:
            raise AssertionError('; '.join(bad))

    def python_compiles():
        scripts = sorted(ROOT.rglob('*.py'))
        for path in scripts:
            compile(path.read_bytes(), str(path), 'exec')
        print(f'PASS: compiled {len(scripts)} Python sources')

    item('UTM lock and image-test invariants', validation=source_invariants)
    item('all Python files compile', validation=python_compiles)
    shell_paths = [p for base in ('scripts', 'appliance')
                   for p in (ROOT/base).rglob('*.sh') if p.is_file()]
    for path in sorted(shell_paths):
        rel = path.relative_to(ROOT).as_posix()
        first = path.open('rb').readline().lower()
        interpreter = 'sh' if first.startswith(b'#!/bin/sh') else 'bash'
        item(f'{interpreter} -n {rel}', [interpreter, '-n', rel], limit=8)
    for path in sorted((ROOT/'web').glob('*.js')):
        item(f'node --check {path.name}', ['node', '--check', str(path)], limit=8)

    for directory in ('m29','m30','m31','m32','m33','m34','m35','m36','m37'):
        item(f'Python tests {directory}', [sys.executable,'-B','-m','unittest',
             'discover','-s',f'tests/{directory}','-p','test_*.py','-q'], limit=40)
    for module in ('test_buildroot_startup.py', 'test_dhcp_client_controls.py',
                   'test_guest_probe.py','test_iso_storage.py','test_ux4_contract.py'):
        item(f'Python tests {module}', [sys.executable,'-B','-m','unittest',
             'discover','-s','tests/m38','-p',module,'-q'],limit=40)
    item('Installer consent tests', [sys.executable,'-B','-m','unittest',
         'discover','-s','tests','-p','test_m26_installer.py','-q'],limit=40)
    item('Node source/browser contracts', ['node','--test',
         'tests/m32-bond-ui.test.cjs','tests/m33-sdwan-ui.test.cjs',
         'tests/m34-sdwan-ui.test.cjs','tests/service-flow.test.cjs'], limit=40)
    if args.include_slow_image:
        item('Full M38 post-image interruption simulation',
             [sys.executable,'-B','-m','unittest','discover','-s','tests/m38',
              '-p','test_post_image.py','-q'],limit=90)
    summary = {'release_preflight':'PASS' if all(r['passed'] for r in rows) else 'FAIL',
               'checks':len(rows), 'passed':sum(r['passed'] for r in rows),
               'failed':sum(not r['passed'] for r in rows),
               'elapsed_seconds':round(time.monotonic()-started,1),
               'limitations':['Rust cargo test and native runtime not exercised',
                              'Buildroot ISO and physical hardware not exercised'],
               'results':rows}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(summary, indent=2)+'\n')
    print('RELEASE SOURCE PREFLIGHT:', summary['release_preflight'],
          summary['passed'], '/', summary['checks'])
    return 0 if summary['failed']==0 else 1

if __name__ == '__main__':
    sys.exit(run())
