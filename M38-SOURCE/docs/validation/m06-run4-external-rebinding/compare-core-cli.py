#!/usr/bin/env python3
"""Compare seven final-controller CLI outputs without rewriting frozen goldens."""
import argparse
import datetime
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

REPO = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
VALIDATOR = REPO / 'docs/validation/m06-image11-preparation/assemble-engineering-candidate11.py'
VALIDATOR_SHA256 = 'd284257066f8a190dfac86dda3e06dc4bc193cd556d41b9f9f28c1e1bc6e3d4e'


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def record(path):
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': sha(path)}


def write(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def case_paths():
    names = [('ipv4', '07-services-protocols')]
    names += [(family, name) for family in ('ipv4', 'ipv6')
              for name in ('01-default', '03-features-ips-closed', '04-features-ips-bypass')]
    result = []
    for family, name in names:
        parent = REPO / ('tests/policy-fixtures' if family == 'ipv4'
                         else 'appliance/validation/fixtures/inspection-ipv6')
        result.append((family, name, parent / (name + '.json'),
                       REPO / 'appliance/validation/fixtures/core-cli-composite' / family / (name + '.nft')))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    if any(re.fullmatch('[0-9a-f]{64}', value) is None
           for value in (args.source_manifest_sha256, args.controller_sha256)):
        parser.error('Exact manifest and controller SHA256 values are required')
    if not args.execute:
        print(json.dumps({'status': 'PLAN_ONLY_NO_COMPILER_EXECUTION', 'cases': 7,
                          'source_dir': str(args.source_dir), 'output': str(args.output),
                          'full_completed_source_pass_required': True,
                          'frozen_golden_writes': False}))
        return 0
    source = args.source_dir.resolve(strict=True)
    output = args.output.resolve()
    if output.exists() or output == REPO or REPO in output.parents or output == source or source in output.parents:
        raise RuntimeError('A fresh external output directory is required')
    if sha(VALIDATOR) != VALIDATOR_SHA256:
        raise RuntimeError('Reviewed complete-source validator changed')
    old_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location('core_cli_source_validator', VALIDATOR)
        validator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(validator)
    finally:
        sys.dont_write_bytecode = old_bytecode
    frozen, rows, source_result = validator.verify_source(
        source, args.source_manifest_sha256, args.controller_sha256)
    source_names = {row['path'] for row in rows}
    cases = case_paths()
    for _, _, policy, golden in cases:
        if any(path.relative_to(REPO).as_posix() not in source_names for path in (policy, golden)):
            raise RuntimeError('A comparison input is outside the complete frozen source inventory')
    controller = source / 'bin/aegis'
    output.mkdir(mode=0o700)
    report = {'schema_version': 1, 'result': 'IN_PROGRESS',
              'started_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'scope': 'Full byte comparison of final-controller CLI output against seven frozen native goldens; no native enforcement or guest.',
              'script': record(Path(__file__).resolve()), 'validator': record(VALIDATOR),
              'source_manifest': record(source / 'frozen-inputs.json'),
              'source_results': record(source / 'source-results.json'), 'controller': record(controller),
              'source_counts': {key: source_result[key] for key in ('passed', 'failed', 'ignored')},
              'cases': [], 'frozen_goldens_rewritten': False, 'native_execution': False,
              'old_passes_inherited': False}
    failure = None
    try:
        for family, name, policy, golden in cases:
            stem = family + '-' + name
            destination = output / (stem + '.nft')
            command = [str(controller), 'compile', '--config', str(policy), '--output', str(destination)]
            completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=15, check=False,
                                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'})
            if len(completed.stdout) + len(completed.stderr) > 65536:
                raise RuntimeError('Compiler diagnostic output exceeded its bound')
            command_record = {'argv': command, 'exit_code': completed.returncode,
                              'stdout': completed.stdout.decode(errors='replace'),
                              'stderr': completed.stderr.decode(errors='replace')}
            write(output / (stem + '.command.json'), command_record)
            if completed.returncode != 0:
                raise RuntimeError('Final controller refused comparison policy: ' + stem)
            produced = validator.identity(destination)
            expected = validator.identity(golden)
            if not 0 < produced['bytes'] <= 1048576:
                raise RuntimeError('Compiled comparison output exceeded its bound')
            equal = produced == expected and destination.read_bytes() == golden.read_bytes()
            report['cases'].append({'family': family, 'name': name, 'policy': record(policy),
                                    'golden': record(golden), 'actual': record(destination),
                                    'complete_bytes_equal': equal, 'command': str(output / (stem + '.command.json'))})
            if not equal:
                delta = ''.join(difflib.unified_diff(golden.read_text().splitlines(keepends=True),
                    destination.read_text().splitlines(keepends=True), fromfile=str(golden), tofile=str(destination)))
                with (output / (stem + '.diff')).open('x') as stream:
                    stream.write(delta)
        if len(report['cases']) != 7 or not all(row['complete_bytes_equal'] for row in report['cases']):
            raise RuntimeError('One or more complete CLI outputs differ; retain the exact diff and resolve before native execution')
    except Exception as error:
        failure = {'type': type(error).__name__, 'message': str(error)}
    try:
        validator.verify_source(source, args.source_manifest_sha256, args.controller_sha256)
        if sha(VALIDATOR) != VALIDATOR_SHA256:
            raise RuntimeError('Complete-source validator changed during comparison')
        report['all_source_inputs_unchanged'] = True
    except Exception as error:
        report['all_source_inputs_unchanged'] = False
        failure = {'type': type(error).__name__, 'message': str(error)}
    report['result'] = 'PASS_FULL_CLI_COMPARISON' if failure is None else 'FAIL'
    report['failure'] = failure
    report['finished_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    write(output / 'COMPARISON.json', report)
    print(json.dumps({'result': report['result'], 'cases': len(report['cases']),
                      'report': record(output / 'COMPARISON.json')}))
    return int(failure is not None)


if __name__ == '__main__':
    raise SystemExit(main())
