#!/usr/bin/env python3
"""Run the four existing DOM/API suites against one preserved controller."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import time

SUITES = [('browser-smoke-dom', 'dom-results.json', 106),
          ('console-m04-dom', 'dom-results.json', 53),
          ('core-m05-dom', 'dom-results.json', 43),
          ('security-m06-dom', 'results.json', 54)]


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def check_inputs(root, frozen):
    changed = []
    for record in frozen['inputs']:
        path = root / record['path']
        if (path.is_symlink() or not path.is_file()
                or path.stat().st_size != record['bytes']
                or path.stat().st_mtime_ns != record['mtime_ns']
                or stat.S_IMODE(path.stat().st_mode) != record['mode']
                or digest(path) != record['sha256']):
            changed.append(record['path'])
    if changed:
        raise RuntimeError('frozen source changed: ' + ', '.join(changed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-run', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--node-modules', type=Path, required=True)
    args = parser.parse_args()
    source = args.source_run.resolve(strict=True)
    frozen_path = source / 'frozen-inputs.json'
    frozen = json.loads(frozen_path.read_text())
    root = Path(frozen['repository'])
    controller_receipt = json.loads((source / 'controller.json').read_text())
    if controller_receipt['frozen_manifest_sha256'] != digest(frozen_path):
        raise RuntimeError('controller receipt is bound to a different frozen source manifest')
    controller = controller_receipt['controller']
    binary = Path(controller['path']).resolve(strict=True)
    if digest(binary) != controller['sha256'] or binary.stat().st_size != controller['bytes']:
        raise RuntimeError('preserved controller changed')
    check_inputs(root, frozen)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(frozen_path, out / 'frozen-inputs.json')
    shutil.copyfile(__file__, out / 'runner-as-used.py')
    node = Path(shutil.which('node')).resolve(strict=True)
    report = {'result': 'INCOMPLETE', 'controller_sha256': controller['sha256'],
              'controller_bytes': controller['bytes'],
              'frozen_manifest_sha256': digest(frozen_path),
              'source_run': str(source), 'runner_sha256': digest(Path(__file__)),
              'node': {'path': str(node), 'sha256': digest(node),
                       'version': subprocess.check_output([str(node), '--version'], text=True).strip()},
              'suites': [], 'logs': [],
              'scope': 'Exact embedded application, real local controller lab API and isolated worker.',
              'limitations': ['No rendered pixels or responsive geometry',
                              'No real-browser CSP or native file-picker validation',
                              'Native dialog methods are shimmed',
                              'Provider protocol fixtures do not measure model quality',
                              'Native packet enforcement and installed persistence are separate gates']}
    environment = {key: value for key in ('PATH', 'HOME', 'TMPDIR')
                   if (value := os.environ.get(key)) is not None}
    environment.update(NODE_PATH=str(args.node_modules.resolve(strict=True)),
                       AEGIS_BINARY=str(binary), LANG='C', LC_ALL='C', TZ='UTC')
    children = []
    try:
        for name, filename, expected in SUITES:
            log_path = out / (name + '.log')
            stream = log_path.open('xb')
            env = environment | {'AEGIS_UI_REPORT_DIR': str(out / name)}
            command = [str(node), 'tests/' + name + '.cjs']
            process = subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                       stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
            stream.close()
            children.append({'name': name, 'report': filename, 'expected': expected,
                             'process': process, 'started': time.monotonic(), 'log': log_path,
                             'command': command, 'finished': False})
        while any(not child['finished'] for child in children):
            for child in children:
                if child['finished']:
                    continue
                process = child['process']
                if process.poll() is None and time.monotonic() - child['started'] > 300:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    child['timeout'] = True
                if process.poll() is None:
                    continue
                child['finished'] = True
                path = out / child['name'] / child['report']
                entry = {'name': child['name'], 'command': child['command'],
                         'exit_code': process.returncode, 'timeout': child.get('timeout', False),
                         'seconds': round(time.monotonic() - child['started'], 3)}
                try:
                    data = json.loads(path.read_text())
                    rows = data.get('checks', data.get('results'))
                    if not isinstance(rows, list) or len(rows) != child['expected']:
                        raise ValueError('unexpected suite assertion inventory')
                    if data.get('binary_sha256') != controller['sha256']:
                        raise ValueError('suite used a different controller')
                    entry.update(path=str(path.relative_to(out)), sha256=digest(path),
                                 passed=sum(row.get('result') == 'PASS' for row in rows),
                                 failed=sum(row.get('result') != 'PASS' for row in rows))
                    entry['result'] = 'PASS' if (not entry['failed'] and not data.get('errors')
                        and not data.get('failure') and process.returncode == 0 and not entry['timeout']) else 'FAIL'
                except Exception as error:
                    entry.update(result='FAIL', error=str(error))
                report['suites'].append(entry)
                report['logs'].append({'path': child['log'].name, 'bytes': child['log'].stat().st_size,
                                       'sha256': digest(child['log']), 'exit_code': process.returncode})
                print(json.dumps(entry), flush=True)
            time.sleep(0.1)
        check_inputs(root, frozen)
        if digest(binary) != controller['sha256']:
            raise RuntimeError('controller changed during the DOM/API run')
        report['all_frozen_inputs_unchanged'] = True
        report['passed'] = sum(row.get('passed', 0) for row in report['suites'])
        report['failed'] = sum(row.get('failed', 0) for row in report['suites'])
        report['passed_suites'] = sum(row['result'] == 'PASS' for row in report['suites'])
        report['failed_suites'] = sum(row['result'] != 'PASS' for row in report['suites'])
        report['incomplete_suites'] = [row['name'] for row in report['suites']
                                      if 'passed' not in row or 'failed' not in row]
        report['result'] = 'PASS' if len(report['suites']) == 4 and all(
            row['result'] == 'PASS' for row in report['suites']) else 'FAIL'
    except Exception as error:
        report.update(result='FAIL', error=str(error))
    finally:
        for child in children:
            process = child['process']
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        (out / 'RESULTS.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report.get(key) for key in
                     ('result', 'passed', 'failed', 'passed_suites', 'failed_suites',
                      'incomplete_suites', 'error')}), flush=True)
    return 0 if report['result'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
