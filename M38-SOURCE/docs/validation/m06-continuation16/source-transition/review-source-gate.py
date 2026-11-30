#!/usr/bin/env python3
"""Read-only continuation handoff review of a completed source qualification."""
import argparse
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--qualification', type=Path, required=True)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    repo, source = args.repo.resolve(), args.qualification.resolve()
    builder = module('reviewed_engineering_source_verifier', repo / 'appliance/validation/derive-engineering-continuation.py')
    frozen, results = builder.verify_source(repo, source, args.manifest_sha256, args.controller_sha256)
    qualifier = module('reviewed_source_qualifier', repo / 'scripts/qualify-source.py')
    require(len(frozen['inputs']) == 345, 'Unexpected frozen input count')
    require(json.loads((source / 'inputs-after.json').read_text()) == frozen['inputs'], 'Final input snapshot differs')
    require(results.get('finished_at'), 'Source qualification is still running')
    expected = builder.expected_targets_from_source(repo)
    require(len(expected) == 40, 'Unexpected source-derived target count')
    require(len(results['input_checks']) == 43, 'Missing per-stage frozen-input check')
    require(all(x['changed_paths'] == [] and x['external_cargo_config_changed'] is False for x in results['input_checks']), 'A source-stage input check failed')
    commands = {c['label']: c for c in results['commands']}
    require(len(commands) == len(results['commands']), 'Duplicate command label')
    for label, command in commands.items():
        require(json.loads((source / (label + '.command.json')).read_text()) == command, 'Command receipt differs: ' + label)
        require(command['exit_code'] == 0 and command['failure'] is None, 'Failed command: ' + label)
        for stream in ('stdout', 'stderr'):
            row = command[stream]
            require(qualifier.file_record(source / row['path']) == {k: row[k] for k in ('bytes', 'sha256', 'mode', 'mtime_ns')}, 'Command stream differs: ' + label + '/' + stream)
    logged = {row['path']: row for row in results['logs']}
    require(set(logged) == {path.name for path in source.glob('*.log')}, 'Source log inventory differs')
    for name, row in logged.items():
        require(qualifier.file_record(source / name) == {k: row[k] for k in ('bytes', 'sha256', 'mode', 'mtime_ns')}, 'Final log binding differs: ' + name)
    reviewed = []
    for target in results['targets']:
        key = target['target']
        if key.startswith('doc:'):
            require(target['command_receipt'] == 'doctests.command.json', 'Wrong doctest receipt')
            parsed = qualifier.parse_harness((source / 'doctests.stdout.log').read_text())
        else:
            slug = re.sub(r'[^A-Za-z0-9_-]', '-', key)
            require(target['command_receipt'] == slug + '-run.command.json', 'Wrong harness receipt: ' + key)
            listed = qualifier.listed_tests((source / (slug + '-list.stdout.log')).read_text())
            ignored = qualifier.listed_tests((source / (slug + '-ignored.stdout.log')).read_text())
            require(target['registered_tests'] == listed, 'Registered tests differ from actual list: ' + key)
            parsed = qualifier.parse_harness((source / (slug + '-run.stdout.log')).read_text(), listed, ignored)
            require(qualifier.file_record(Path(target['executable'])) == target['binary'], 'Test binary identity differs: ' + key)
            if ignored:
                row = target['preserved_diagnostic']
                require(builder.identity(Path(row['path'])) == {k: row[k] for k in ('bytes', 'sha256')}, 'Preserved ignored diagnostic differs: ' + key)
        require(all(target[k] == value for k, value in parsed.items()), 'Reparsed test observations disagree: ' + key)
        reviewed.append({'target': key, **{k: target[k] for k in ('result', 'passed', 'failed', 'ignored', 'filtered', 'measured')}})
    for name, record in results['toolchain'].items():
        require(qualifier.file_record(Path(record['path'])) == {k: record[k] for k in ('bytes', 'sha256', 'mode', 'mtime_ns')}, 'Toolchain identity changed: ' + name)
    print(json.dumps({
        'result': 'PASS',
        'recorded_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'scope': 'Read-only handoff review of every completed source target, command log, exact frozen input/archive inventory, preserved diagnostic, toolchain and controller binding',
        'qualification': str(source),
        'source_results_sha256': hashlib.sha256((source / 'source-results.json').read_bytes()).hexdigest(),
        'manifest_sha256': args.manifest_sha256,
        'controller_sha256': args.controller_sha256,
        'frozen_inputs_unchanged': len(frozen['inputs']),
        'commands_reviewed': len(commands),
        'logs_reviewed': len(logged),
        'source_targets_reviewed': len(reviewed),
        'target_results': reviewed,
        'passed': results['passed'],
        'failed': results['failed'],
        'ignored': results['ignored'],
        'native_execution': False,
        'ignored_checks_counted_as_passes': False,
    }, indent=2))


if __name__ == '__main__':
    main()
