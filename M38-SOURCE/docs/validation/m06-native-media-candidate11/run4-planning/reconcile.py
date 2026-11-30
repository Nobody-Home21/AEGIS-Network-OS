#!/usr/bin/env python3
"""Reconcile completed source artifacts with planned ignored cases; list only."""
import argparse
import hashlib
import json
import re
from pathlib import Path
import runpy
import stat
import subprocess

REPO = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')


def record(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('Expected ordinary file: ' + str(path))
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode):
        raise RuntimeError('Input changed while hashing: ' + str(path))
    return {'path': str(path), 'bytes': before.st_size, 'sha256': digest,
            'mode': stat.S_IMODE(before.st_mode)}


def read_json(path):
    return json.loads(path.read_text())


def write_new(path, value):
    with path.open('x') as output:
        json.dump(value, output, indent=2)
        output.write('\n')


def digest_argument(value):
    if not re.fullmatch(r'[0-9a-f]{64}', value):
        raise argparse.ArgumentTypeError('Expected a lowercase SHA256 digest')
    return value


def require_complete_source(report, completed, report_sha, frozen_sha, expected_frozen_sha):
    """Pure metadata gate; no executable or subprocess is touched here."""
    if (report.get('result') != 'PASS' or report.get('failed') != 0
            or report.get('all_inputs_unchanged') is not True
            or report.get('production_inputs_unchanged') is not True
            or report.get('native_execution') is not False
            or report.get('native_ignored_tests_are_passes') is not False
            or report.get('test_profile') != 'release'
            or completed.get('source_matrix_complete') is not True
            or completed.get('source_results_sha256') != report_sha
            or report.get('frozen_manifest_sha256') != frozen_sha
            or completed.get('frozen_manifest_sha256') != frozen_sha
            or frozen_sha != expected_frozen_sha or not report.get('finished_at')):
        raise RuntimeError('Complete unchanged release-profile source PASS required before any ELF listing')
    targets = report.get('targets', [])
    names = [target.get('target') for target in targets]
    expected = report.get('expected_targets', [])
    if (not names or len(set(names)) != len(names) or len(set(expected)) != len(expected)
            or set(names) != set(expected) or report.get('suite_results') != len(names)
            or any(target.get('result') != 'PASS' for target in targets)):
        raise RuntimeError('Complete successful target and doctest inventory required')
    if any(report.get(count) != sum(target.get(count, 0) for target in targets)
           for count in ('passed', 'failed', 'ignored')):
        raise RuntimeError('Source count accounting differs from its complete target matrix')


def require_plan_bindings(plan, frozen, frozen_sha):
    if plan['source_qualification']['frozen_manifest']['sha256'] != frozen_sha:
        raise RuntimeError('Case plan belongs to a different frozen input set')
    entries = {entry['path']: entry for entry in frozen['inputs']}
    if len(entries) != len(frozen['inputs']):
        raise RuntimeError('Duplicate frozen input path')
    bindings = plan['source_files'] + plan['implementation_source_bindings']
    bindings += [case['wrapper'] for case in plan['cases'] if case.get('wrapper')]
    for item in bindings:
        relative = Path(item['path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise RuntimeError('Case plan source path is not repository-relative')
        current = record(REPO / relative)
        frozen_item = entries.get(str(relative))
        if (frozen_item is None or any(item[key] != frozen_item[key]
                                     for key in ('bytes', 'sha256'))
                or any(current[key] != frozen_item[key] for key in ('bytes', 'sha256', 'mode'))):
            raise RuntimeError('Case plan source binding differs from qualified inputs: ' + str(relative))
    for case in plan['cases']:
        expected_file = 'tests/' + case['target'].removeprefix('test:') + '.rs'
        if case['source_file'] != expected_file:
            raise RuntimeError('Case source target mapping differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--source-dir', '--source-run', dest='source_dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', type=digest_argument, required=True)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--plan-sha256', type=digest_argument, required=True)
    parser.add_argument('--expected-controller-sha256', type=digest_argument, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = args.source_dir.resolve(strict=True)
    report_path, frozen_path = source/'source-results.json', source/'frozen-inputs.json'
    report_record, frozen_record = record(report_path), record(frozen_path)
    report, frozen, completed = read_json(report_path), read_json(frozen_path), read_json(source/'controller.json')
    completed_record = record(source/'controller.json')
    require_complete_source(report, completed, report_record['sha256'], frozen_record['sha256'],
                            args.source_manifest_sha256)
    controller = record(source/'bin/aegis')
    if (controller['sha256'] != args.expected_controller_sha256
            or controller['mode'] != 0o755
            or any(controller[key] != report['controller'][key] for key in ('sha256', 'bytes'))
            or any(controller[key] != completed['controller'][key] for key in ('sha256', 'bytes'))):
        raise RuntimeError('Controller identity mismatch')
    archive = record(source/'frozen-inputs.tar.gz')
    if any(archive[key] != frozen['snapshot'][key] for key in ('sha256', 'bytes', 'mode')):
        raise RuntimeError('Source archive identity mismatch')
    entries = {entry['path']: entry for entry in frozen['inputs']}
    qualifier = REPO/'scripts/qualify-source.py'
    if record(qualifier)['sha256'] != entries['scripts/qualify-source.py']['sha256']:
        raise RuntimeError('Qualified inventory implementation changed')
    helpers = runpy.run_path(str(qualifier), run_name='aegis_read_only_inventory')
    if helpers['snapshot'](REPO) != frozen['inputs']:
        raise RuntimeError('Qualified source input set differs from current frozen source')
    plan_record = record(args.plan)
    if plan_record['sha256'] != args.plan_sha256:
        raise RuntimeError('Reviewed case plan changed')
    plan = read_json(args.plan)
    require_plan_bindings(plan, frozen, frozen_record['sha256'])
    expected = {(case['target'], case['case']) for case in plan['cases']}
    reported = {(case['target'], case['name']) for case in report['ignored_checks']}
    if (len(plan['cases']) != 20 or len(expected) != 20 or len(report['ignored_checks']) != 20
            or expected != reported or report['ignored'] != 20
            or plan['native_cases'] != 16 or plan['preparation_or_import_cases'] != 4):
        raise RuntimeError('Completed ignored inventory differs from the exact 20-case plan')
    targets = {target['target']: target for target in report['targets'] if target.get('ignored_tests')}
    if (len(plan['required_preserved_harnesses']) != 12
            or set(targets) != set(plan['required_preserved_harnesses']) or len(targets) != 12):
        raise RuntimeError('Preserved native/preparation harness inventory differs')
    binaries = {}
    for name, target in targets.items():
        preserved = target['preserved_diagnostic']
        if Path(preserved['path']) != source/'diagnostics'/name.replace(':', '-'):
            raise RuntimeError('Diagnostic is not the final source run preserved copy: ' + name)
        item = record(Path(preserved['path']))
        if (target['result'] != 'PASS' or item['sha256'] != preserved['sha256']
                or item['bytes'] != preserved['bytes'] or item['mode'] != 0o755
                or any(item[key] != target['binary'][key] for key in ('sha256', 'bytes', 'mode'))
                or target['profile']['opt_level'] != 's'
                or target['profile']['debug_assertions'] is not False
                or target['profile']['test'] is not True):
            raise RuntimeError('Preserved release diagnostic mismatch: ' + name)
        binaries[name] = item
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    result = {'schema': 2, 'result': 'RUNNING', 'scope': 'Exact qualified ELF --list reconciliation only',
              'source_report': report_record, 'frozen_manifest': frozen_record, 'source_archive': archive,
              'controller': controller, 'completed_controller_receipt': completed_record, 'plan': plan_record, 'runner': record(Path(__file__).resolve()),
              'native_enforcement_executed': False, 'ordinary_tests_executed': False,
              'exporters_executed': False, 'harnesses': [], 'native_case_results': 'PENDING'}
    try:
        for name in sorted(targets):
            target, binary = targets[name], binaries[name]
            inventories = {}
            logs = {}
            for label, flags in [('all', []), ('ignored', ['--ignored'])]:
                argv = [binary['path'], *flags, '--list', '--format=pretty']
                run = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     timeout=20, env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TZ':'UTC'})
                slug = name.replace(':', '-') + '-' + label
                stdout, stderr = output/(slug+'.stdout.log'), output/(slug+'.stderr.log')
                stdout.write_bytes(run.stdout); stderr.write_bytes(run.stderr)
                if run.returncode != 0 or len(run.stdout) > 131072 or len(run.stderr) > 16384:
                    raise RuntimeError('Bounded libtest inventory failed: ' + name + ' ' + label)
                inventories[label] = helpers['listed_tests'](run.stdout.decode())
                logs[label] = {'argv': argv, 'exit_code': run.returncode,
                               'stdout': record(stdout), 'stderr': record(stderr)}
            if inventories['all'] != target['registered_tests']:
                raise RuntimeError('Registered tests differ from source qualification: ' + name)
            planned = sorted(case for owner, case in expected if owner == name)
            if (sorted(inventories['ignored']) != planned
                    or sorted(case['name'] for case in target['ignored_tests']) != planned):
                raise RuntimeError('Ignored names differ from source qualification/plan: ' + name)
            if record(Path(binary['path'])) != binary:
                raise RuntimeError('Diagnostic changed during listing: ' + name)
            result['harnesses'].append({'target': name, 'binary': binary, 'profile': target['profile'],
                                        'registered_count': len(inventories['all']),
                                        'ignored_case_names': planned, 'logs': logs, 'result': 'MATCH'})
        if (record(report_path) != report_record or record(frozen_path) != frozen_record
                or record(source/'controller.json') != completed_record
                or record(source/'bin/aegis') != controller or record(source/'frozen-inputs.tar.gz') != archive
                or record(args.plan) != plan_record
                or helpers['snapshot'](REPO) != frozen['inputs']):
            raise RuntimeError('Source/result inputs changed during reconciliation')
        result.update(result='PASS', ignored_case_count=20, harness_count=12,
                      native_named_cases=16, preparation_or_import_cases=4,
                      all_inputs_unchanged=True)
    except Exception as error:
        result.update(result='FAIL', failure=str(error))
        raise
    finally:
        write_new(output/'RESULTS.json', result)
    print(json.dumps({'result': result['result'], 'receipt': record(output/'RESULTS.json')}))


if __name__ == '__main__':
    main()
