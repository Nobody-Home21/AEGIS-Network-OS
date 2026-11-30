#!/usr/bin/env python3
"""Run the actual image/lifecycle Python tests against a pinned source snapshot."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


UNIT_MODULES = [
    'appliance/validation/test-network-announcements.py',
    'appliance/validation/test-arp-observations.py',
    'appliance/validation/test-services-resolver.py',
    'appliance/validation/test-services-readiness.py',
    'appliance/validation/test-services-ipv6-probe.py',
    'appliance/validation/test-core-image.py',
    'appliance/validation/test-detection-stats.py',
    'appliance/validation/test-diagnostic-console.py',
    'appliance/validation/test-installer-credentials.py',
    'appliance/validation/test-installer-ssh.py',
    'appliance/validation/test-update-lifecycle.py',
    'appliance/validation/test-core-services-stop.py',
    'appliance/validation/test-pack-update.py',
    'appliance/validation/test-milestone-image.py',
    'appliance/validation/test-native-squid-override.py',
    'appliance/validation/test-squid-support.py',
    'scripts/test-qualify-source.py',
    'appliance/validation/test-engineering-continuation.py',
]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--frozen-inputs', type=Path)
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    plan = {'unit_test_modules': UNIT_MODULES,
            'namespace_guard_entry_point': 'appliance/validation/test-services-namespace.py',
            'native_metadata_gate': 'appliance/validation/test-squashfs-ownership.py',
            'scope': 'Host file, archive, read-only stub and owned child-process checks; no host networking or appliance changes',
            'excluded': [{'module': 'appliance/validation/test-core-m06-namespace.py',
                          'reason': 'Executed once through its registered test-services-namespace.py entry point'},
                         {'module': 'appliance/validation/test-bootstrap-tls.py',
                          'reason': 'Requires a host TCP listener and both historical profile inputs; final real guest HTTPS/installer gates cover current image TLS separately'}]}
    if not args.execute:
        print(json.dumps(plan, indent=2))
        return
    if args.frozen_inputs is None:
        parser.error('--execute requires the final source runner frozen-input manifest')
    root = args.repo.resolve()
    output = args.output.resolve()
    if output == root or root in output.parents:
        parser.error('output must be a new directory outside the repository')
    spec = importlib.util.spec_from_file_location('aegis_source_gate', root / 'scripts/qualify-source.py')
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    frozen_document = json.loads(args.frozen_inputs.read_text())
    pinned = frozen_document.get('inputs') if isinstance(frozen_document, dict) else frozen_document
    if not isinstance(pinned, list):
        raise RuntimeError('Frozen source manifest must contain its explicit inputs array')
    before = source.snapshot(root)
    changed = source.changed_inputs(pinned, before)
    if changed:
        raise RuntimeError('Inputs differ from the final frozen source manifest: ' + ', '.join(changed))
    output.mkdir(parents=True, exist_ok=False)
    write(output / 'inputs-before.json', before)
    write(output / 'plan.json', plan)
    environment = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C', 'TZ': 'UTC',
                   'PYTHONDONTWRITEBYTECODE': '1', 'TMPDIR': '/tmp'}
    report = {'schema_version': 1, 'started_at': datetime.now(timezone.utc).isoformat(),
              'scope': plan['scope'], 'runner_sha256': sha(Path(__file__)),
              'frozen_input_manifest': {'path': str(args.frozen_inputs), 'sha256': sha(args.frozen_inputs)},
              'modules': [], 'excluded': plan['excluded'], 'result': 'RUNNING'}

    def run(label, command, timeout=240):
        log = output / (label + '.log')
        started = time.monotonic()
        error = None
        with log.open('wb') as stream:
            process = subprocess.Popen(command, cwd=root, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                code = process.wait()
                error = 'bounded test command timed out'
        if log.stat().st_size > 4 * 1024 * 1024:
            error = 'bounded test log exceeded 4 MiB'
        return {'command': [str(part) for part in command], 'exit_code': code, 'error': error,
                'seconds': round(time.monotonic() - started, 3),
                'log': {'path': log.name, 'bytes': log.stat().st_size, 'sha256': sha(log)}}

    try:
        for name in UNIT_MODULES:
            label = Path(name).stem
            entry = {'module': name, 'module_sha256': sha(root / name), 'kind': 'registered unittest methods'}
            entry.update(run(label, [sys.executable, name, '-v']))
            text = (output / entry['log']['path']).read_text(errors='replace')
            counts = re.findall(r'^Ran (\d+) tests? in .+$', text, re.MULTILINE)
            passed = re.findall(r'^test_\S+ \(.+\) \.\.\. ok$', text, re.MULTILINE)
            entry['registered_methods'] = int(counts[0]) if len(counts) == 1 else None
            entry['passed_methods'] = len(passed)
            entry['result'] = ('PASS' if entry['exit_code'] == 0 and entry['error'] is None
                               and entry['registered_methods'] == len(passed)
                               and re.search(r'^OK$', text, re.MULTILINE) else 'FAIL')
            report['modules'].append(entry)
            write(output / 'RESULTS.json', report)
            print(json.dumps({'module': name, 'result': entry['result'],
                              'methods': entry['registered_methods'], 'seconds': entry['seconds']}), flush=True)
        name = 'appliance/validation/test-services-namespace.py'
        entry = {'module': name, 'module_sha256': sha(root / name), 'kind': 'read-only shell guard cases'}
        entry.update(run('namespace-guards', [sys.executable, name, '--output', str(output / 'namespace-guards.json')]))
        if (output / 'namespace-guards.json').exists():
            native = json.loads((output / 'namespace-guards.json').read_text())
            entry['guard_cases'] = native.get('checks')
            entry['result'] = 'PASS' if entry['exit_code'] == 0 and entry['error'] is None and native.get('result') == 'PASS' else 'FAIL'
        else:
            entry['result'] = 'FAIL'
        report['modules'].append(entry)
        name = 'appliance/validation/test-squashfs-ownership.py'
        entry = {'module': name, 'module_sha256': sha(root / name), 'kind': 'actual native SquashFS metadata checks'}
        entry.update(run('squashfs-ownership', [sys.executable, name, '--tool-root', str(args.tool_root.resolve()),
                                               '--output', str(output / 'squashfs-ownership')]))
        receipt = output / 'squashfs-ownership/RESULTS.json'
        if receipt.exists():
            native = json.loads(receipt.read_text())
            entry['native_metadata_checks'] = native.get('checks')
            entry['result'] = 'PASS' if entry['exit_code'] == 0 and entry['error'] is None and native.get('result') == 'PASS' else 'FAIL'
        else:
            entry['result'] = 'FAIL'
        report['modules'].append(entry)
        report['result'] = 'PASS' if all(row['result'] == 'PASS' for row in report['modules']) else 'FAIL'
    except Exception as error:
        report.update(result='FAIL', error=str(error))
    finally:
        after = source.snapshot(root)
        write(output / 'inputs-after.json', after)
        report['changed_inputs'] = source.changed_inputs(before, after)
        report['all_inputs_unchanged'] = not report['changed_inputs']
        if report['changed_inputs']:
            report['result'] = 'FAIL'
        report['unit_methods_passed'] = sum(row.get('passed_methods', 0) for row in report['modules'])
        report['shell_guard_cases_passed'] = sum(row.get('guard_cases', 0) for row in report['modules'] if row['result'] == 'PASS')
        report['native_metadata_checks_passed'] = sum(row.get('native_metadata_checks', 0) for row in report['modules'] if row['result'] == 'PASS')
        report['finished_at'] = datetime.now(timezone.utc).isoformat()
        write(output / 'RESULTS.json', report)
        print(json.dumps({key: report[key] for key in ['result', 'all_inputs_unchanged', 'unit_methods_passed',
                                                      'shell_guard_cases_passed', 'native_metadata_checks_passed']}), flush=True)
    if report['result'] != 'PASS':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
