#!/usr/bin/env python3
"""Serial, source-bound host checks; never starts native appliance services."""
import importlib.util
import json
import os
from pathlib import Path
import sys

ROOT = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
TOOLS = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-tools')
OUT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('qualifier', ROOT / 'scripts/qualify-source.py')
qualifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualifier)
if (OUT / 'RESULTS.json').exists():
    raise RuntimeError('fresh scope output required')
environment = {
    'PATH': str(TOOLS / 'rust/bin') + ':/usr/local/bin:/usr/bin:/bin',
    'HOME': os.environ['HOME'],
    'CARGO_HOME': str(TOOLS / 'cargo-home'),
    'RUSTC': str(TOOLS / 'rust/bin/rustc'),
    'RUSTDOC': str(TOOLS / 'rust/bin/rustdoc'),
    'TMPDIR': '/tmp',
    'CARGO_BUILD_JOBS': '1',
    'CARGO_INCREMENTAL': '0',
    'CARGO_TERM_COLOR': 'never',
    'RUST_TEST_THREADS': '1',
    'RUST_BACKTRACE': '1',
    'LC_ALL': 'C',
    'LANG': 'C',
}
before = qualifier.snapshot(ROOT, OUT / "source-inputs.tar.gz")
qualifier.write_json(OUT / 'inputs-before.json', {'inputs': before})
report = {
    'schema_version': 1, 'result': 'INCOMPLETE',
    'scope': 'Independent DHCP family, managed status and recovery changes; scoped host execution only',
    'started_at': qualifier.utc(), 'profile': 'release',
    'native_execution': False, 'full_source_qualification': False,
    'commands': [], 'environment': {k: v for k, v in environment.items() if k != 'HOME'},
    'inputs_before': qualifier.file_record(OUT / 'inputs-before.json'),
    'source_archive': qualifier.file_record(OUT / 'source-inputs.tar.gz'),
}
base = [str(TOOLS / 'rust/bin/cargo'), 'test', '--locked', '--offline', '--release']
stages = [('services-library', base + ['--lib', 'services::', '--', '--test-threads=1'])]
for target in (
    'services_independent', 'services_policy', 'advanced', 'advanced_ha_wg',
    'network_topology', 'runtime_defense', 'utm_policy_integration', 'utm', 'operational_api',
):
    stages.append((target, base + ['--test', target, '--', '--test-threads=1']))
stages.append(('native-family-compile-only', base + ['--test', 'native_advanced_services', '--no-run']))
try:
    for label, command in stages:
        result = qualifier.run_command(command, ROOT, environment, OUT, label, 1800)
        summaries = []
        for match in qualifier.SUMMARY.finditer((OUT / result['stdout']['path']).read_text()):
            summaries.append(dict(zip(('outcome', 'passed', 'failed', 'ignored', 'measured', 'filtered'),
                                      [match[1], *map(int, match.groups()[1:])])) )
        result['test_summaries'] = summaries
        report['commands'].append(result)
        qualifier.write_json(OUT / 'PROGRESS.json', report)
        qualifier.require_success(result)
        if label != 'native-family-compile-only' and len(summaries) != 1:
            raise RuntimeError('expected one unambiguous test summary per scope')
    report['result'] = 'PASS'
except Exception as error:
    report['result'] = 'FAIL'
    report['failure'] = str(error)
finally:
    after = qualifier.snapshot(ROOT)
    qualifier.write_json(OUT / 'inputs-after.json', {'inputs': after})
    report['changed_inputs'] = qualifier.changed_inputs(before, after)
    if report['changed_inputs']:
        report['result'] = 'FAIL'
    report['inputs_after'] = qualifier.file_record(OUT / 'inputs-after.json')
    report['completed_at'] = qualifier.utc()
    report['totals'] = {key: sum(s[key] for command in report['commands'] for s in command['test_summaries'])
                        for key in ('passed', 'failed', 'ignored', 'filtered')}
    qualifier.write_json(OUT / 'RESULTS.json', report)
    print(json.dumps({key: report[key] for key in ('result', 'totals', 'changed_inputs')}), flush=True)
sys.exit(0 if report['result'] == 'PASS' else 1)
