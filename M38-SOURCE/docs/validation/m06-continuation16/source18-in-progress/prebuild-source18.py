#!/usr/bin/env python3
"""Populate Cargo's cache with two bounded jobs; do not claim test qualification."""
import importlib.util
import json
import os
from pathlib import Path
import sys

BASE = Path('/workspace/scratch/b970c68c70bb')
REPO = BASE / 'aegis-checkpoint15/aegis-network-os'
OUTPUT = BASE / 'prebuild18'
CARGO = BASE / 'runtime/rust/bin/cargo'


def main():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('source_prebuild_gate', REPO / 'scripts/qualify-source.py')
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    application = json.loads((BASE / 'control-fix18/PATCH-APPLICATION.json').read_text())
    before = gate.snapshot(REPO)
    if application.get('result') != 'PASS' or before != application['after_inputs']:
        raise RuntimeError('Corrected source differs from the reviewed patch application')
    OUTPUT.mkdir(exist_ok=False)
    environment = {key: value for key in gate.SAFE_ENV if (value := os.environ.get(key)) is not None}
    environment.update(CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', CARGO_TERM_COLOR='never',
                       RUST_TEST_THREADS='1', RUST_BACKTRACE='1', LC_ALL='C', LANG='C',
                       RUSTC=str(CARGO.with_name('rustc')), RUSTDOC=str(CARGO.with_name('rustdoc')))
    configs = gate.external_configs(REPO, environment)
    gate.write_json(OUTPUT / 'INPUTS-BEFORE.json', before)
    report = {'result': 'INCOMPLETE', 'started_at': gate.utc(), 'scope': 'Cargo cache prebuild only',
              'tests_executed': False, 'qualification_claimed': False,
              'cargo_build_jobs': 2,
              'environment': {key: value for key, value in environment.items() if key != 'HOME'}}
    gate.write_json(OUTPUT / 'PREBUILD.json', report)
    print(json.dumps({'stage': 'all-target-release-cache', 'cargo_build_jobs': 2, 'tests_executed': False}), flush=True)
    command = gate.run_command([str(CARGO), 'test', '--locked', '--offline', '--release',
                                '--all-targets', '--no-run', '--message-format=json'],
                               REPO, environment, OUTPUT, 'cache-prebuild', 7200)
    after = gate.snapshot(REPO)
    gate.write_json(OUTPUT / 'INPUTS-AFTER.json', after)
    changed = gate.changed_inputs(before, after)
    config_changed = configs != gate.external_configs(REPO, environment)
    passed = command['exit_code'] == 0 and command['failure'] is None and not changed and not config_changed
    report.update(result='PASS' if passed else 'FAIL', finished_at=gate.utc(), command=command,
                  input_count=len(before), changed_paths=changed, external_cargo_config_changed=config_changed)
    gate.write_json(OUTPUT / 'PREBUILD.json', report)
    print(json.dumps({key: report[key] for key in ('result', 'input_count', 'changed_paths', 'tests_executed')}), flush=True)
    raise SystemExit(0 if passed else 1)


if __name__ == '__main__':
    main()
