#!/usr/bin/env python3
"""Verify the external EVE diagnostic correction against retained native output."""
from pathlib import Path
import difflib
import hashlib
import json
import os
import subprocess
import tempfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
OUT = Path(__file__).resolve().parent
SCRIPT = REPO / 'appliance/validation/core-m05-inspection-selftest.sh'
TEST = REPO / 'appliance/validation/test-services-ipv6-probe.py'
BUSYBOX = BASE / 'aegis-tools/debian-root/usr/bin/busybox'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': digest}


def split_selector(text):
    prefix, marker = text.split('eve_marker() {', 1)
    middle, suffix = marker.split('\ncheck eve_marker ', 1)
    return prefix, 'eve_marker() {' + middle, '\ncheck eve_marker ' + suffix


def main():
    before = (OUT / 'before-core-m05-inspection-selftest.sh').read_text()
    after = SCRIPT.read_text()
    old = split_selector(before)
    new = split_selector(after)
    assert old[0] == new[0] and old[2] == new[2]
    old_checks = [line for line in before.splitlines() if line.lstrip().startswith('check ')]
    new_checks = [line for line in after.splitlines() if line.lstrip().startswith('check ')]
    assert old_checks == new_checks and len(new_checks) == 26
    # Three statements execute for each of three unchanged policy fixtures.
    assert sum(line.startswith('check ') for line in new_checks) == 23
    assert sum(line.startswith('    check ') for line in new_checks) == 3
    assert 'for fixture in 01-default 03-features-ips-closed 04-features-ips-bypass; do' in after
    (OUT / 'after-core-m05-inspection-selftest.sh').write_text(after)
    (OUT / 'after-test-services-ipv6-probe.py').write_bytes(TEST.read_bytes())
    (OUT / 'change.diff').write_text(''.join(difflib.unified_diff(
        before.splitlines(True), after.splitlines(True), fromfile='before', tofile='after')))
    actual_log = (OUT / 'failed-core-inspection6.log').read_text()
    tail = actual_log.split('AEGIS_INSPECTION_EVE_TAIL_BEGIN', 1)[1].split('\n', 1)[1].split(
        '\nAEGIS_INSPECTION_EVE_TAIL_END', 1)[0]
    lines = [line for line in tail.splitlines() if line.startswith('{')]
    assert len(lines) == 2
    assert all('"src_ip":"fd42:0050:0000:0000:0000:0000:0000:0100"' in line for line in lines)
    assert all('"dest_ip":"fd42:0000:0000:0000:0000:0000:0000:0002"' in line for line in lines)
    # Retain exported bytes, including the harness flow-ID redaction. This
    # selector review never pretends that those redacted lines are raw JSON.
    outcomes = []
    runs = []
    for label, shell, use_busybox in [('host', ['/bin/sh'], False),
                                      ('shipped-busybox', [str(BUSYBOX), 'sh'], True)]:
        syntax = subprocess.run(shell + ['-n', str(SCRIPT)], capture_output=True)
        assert syntax.returncode == 0, syntax.stderr
        env = dict(os.environ)
        if use_busybox:
            env.update(AEGIS_TEST_SHELL=str(BUSYBOX), AEGIS_TEST_AWK=str(BUSYBOX))
        else:
            env.pop('AEGIS_TEST_SHELL', None)
            env.pop('AEGIS_TEST_AWK', None)
        run = subprocess.run(['python3', str(TEST), '-v'], env=env, capture_output=True, timeout=15)
        log = run.stdout + run.stderr
        (OUT / (label + '-registered-tests.log')).write_bytes(log)
        assert run.returncode == 0 and b'Ran 8 tests' in log, log
        runs.append({'shell': label, 'registered_methods': 8, 'new_selector_methods': 6,
                     'exit': run.returncode, 'log': identity(OUT / (label + '-registered-tests.log'))})
        with tempfile.TemporaryDirectory(prefix='aegis-eve-selector-') as temporary:
            work = Path(temporary)
            (work / 'log').mkdir()
            env.update(work=str(work), inspection_family='ipv6')
            for source_name, selector in [('before', old[1]), ('after', new[1])]:
                for line, signature, action in [(lines[0], 1000001, 'allowed'),
                                                (lines[1], 1000002, 'blocked')]:
                    (work / 'log/eve.json').write_text(line + '\n')
                    script = 'set -eu\n'
                    if use_busybox:
                        script += 'awk() { "$AEGIS_TEST_AWK" awk "$@"; }\n'
                    script += selector + '\neve_marker ' + str(signature) + ' ' + action + '\n'
                    result = subprocess.run(shell, input=script, text=True, capture_output=True,
                                            env=env, timeout=5)
                    expected_pass = source_name == 'after'
                    assert (result.returncode == 0) == expected_pass, result.stderr
                    outcomes.append({'shell': label, 'source': source_name,
                                     'signature': signature, 'action': action,
                                     'exported_event_line_sha256': sha((line + '\n').encode()),
                                     'expected_match': expected_pass, 'exit': result.returncode})
    supplement = BASE / 'aegis-engineering06-candidate10/SUPPLEMENTARY-INPUTS.json'
    inputs = json.loads(supplement.read_text())['inputs']
    production = [item for item in inputs if item['path'].startswith(('src/', 'web/', 'config/'))
                  or item['path'] in ['Cargo.toml', 'Cargo.lock']]
    assert len(production) == 46
    for item in production:
        assert identity(REPO / item['path'])['sha256'] == item['sha256'], item['path']
    controller = identity(REPO / 'bin/aegis')
    image = identity(BASE / 'aegis-engineering06-candidate10/aegis-validation-x86_64-bios.iso')
    assert controller['sha256'] == 'aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b'
    assert image['sha256'] == 'acbfaad51a41506c8a9a23a95fe61572af474c4cd75c863698dba967613a9ae4'
    result = {'schema_version': 1, 'result': 'PASS',
              'scope': 'External diagnostic address-representation correction; original guest aggregate remains failed and a new native run is required.',
              'before': identity(OUT / 'before-core-m05-inspection-selftest.sh'),
              'after': identity(SCRIPT), 'registered_test_module': identity(TEST),
              'reviewer': identity(Path(__file__)), 'shipped_busybox': identity(BUSYBOX),
              'all_bytes_outside_eve_marker_unchanged': True,
              'all_26_static_check_statements_unchanged': True,
              'unchanged_expected_runtime_assertions': 32,
              'packet_commands_deadlines_guards_and_failure_capture_unchanged': True,
              'ipv4_branch_contract_unchanged': True,
              'shell_syntax': 'PASS on both shells', 'registered_runs': runs,
              'actual_exported_event_selector_controls': outcomes,
              'exported_event_note': 'Original bounded export has flow_id redaction placeholders; selectors consumed those exact exported lines without JSON rewriting. It is not represented as original unredacted JSON.',
              'production_inputs_unchanged': len(production),
              'supplementary_manifest': identity(supplement),
              'controller': controller, 'image': image,
              'original_source_591_and_console_218_receipts_rewritten': False,
              'native_ipv6_retry_pending': True,
              'evidence': [identity(path) for path in sorted(OUT.iterdir())
                           if path.is_file() and path.name != 'RESULTS.json']}
    (OUT / 'RESULTS.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'result': 'PASS', 'registered_methods_per_shell': 8,
                      'actual_event_controls': len(outcomes),
                      'receipt_sha256': identity(OUT / 'RESULTS.json')['sha256']}))


if __name__ == '__main__':
    main()
