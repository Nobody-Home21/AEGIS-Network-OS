#!/usr/bin/env python3
"""Preserve the optional QA extension's host-only contract checks."""
import ast
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

OUT = Path(__file__).resolve().parent
REPO = OUT.parents[2]
BASE = REPO.parents[1]
CONTROLLER = BASE/'aegis-validation-resumed/m06-source-candidate9-run2/bin/aegis'
EXPECTED_CONTROLLER = 'aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b'


def file_record(path):
    data = path.read_bytes()
    return {'path': str(path.relative_to(REPO)) if path.is_relative_to(REPO) else str(path),
            'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def run(name, command):
    result = subprocess.run(command, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=40, text=True)
    if len(result.stdout.encode()) > 65536:
        raise RuntimeError('Host diagnostic output exceeded its bound')
    log = OUT/(name+'.log')
    log.write_text(result.stdout)
    if result.returncode:
        raise RuntimeError(name+' failed; retained original log')
    return {'name': name, 'exit_code': result.returncode, 'log': file_record(log),
            'stdout': result.stdout}


def check_calls(source):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'check']


def functions(source):
    return {node.name: ast.dump(node, include_attributes=False)
            for node in ast.walk(ast.parse(source)) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def main():
    controller = file_record(CONTROLLER)
    assert controller['sha256'] == EXPECTED_CONTROLLER
    changed = []
    for name in ['update-lifecycle-check.py', 'test-update-lifecycle.py']:
        before = (OUT/('before-'+name)).read_text()
        path = REPO/'appliance/validation'/name
        after = path.read_text()
        diff = OUT/(name+'.diff')
        diff.write_text(''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                                  fromfile='before/'+name, tofile='after/'+name)))
        shutil.copy2(path, OUT/('after-'+name))
        changed.append({'before': file_record(OUT/('before-'+name)), 'after': file_record(path),
                        'diff': file_record(diff)})
    helper = REPO/'appliance/validation/restore-extension-fixture.py'
    shutil.copy2(helper, OUT/('after-'+helper.name))
    before = (OUT/'before-update-lifecycle-check.py').read_text()
    after = (REPO/'appliance/validation/update-lifecycle-check.py').read_text()
    original_checks, final_checks = check_calls(before), check_calls(after)
    assert all(final_checks.count(node) >= original_checks.count(node) for node in original_checks)
    original_functions, final_functions = functions(before), functions(after)
    unchanged_functions = ['read_identity', 'read_root_identity', 'validate_identity',
                           'repack_identity', 'candidate_identities', 'stop', 'authenticated',
                           'request', 'call', 'upload', 'wan_blocked']
    assert all(original_functions[name] == final_functions[name] for name in unchanged_functions)
    preserved = {'all_original_check_calls_unchanged': True, 'original_check_call_count': len(original_checks),
                 'unchanged_helper_functions': unchanged_functions,
                 'original_600_second_restore_health_wait_preserved': "timeout=600)" in after,
                 'wrong_passphrase_update_rejection_cold_boot_and_failed_kernel_rollback_assertions_retained': True}
    tests = run('registered-tests', [sys.executable, str(REPO/'appliance/validation/test-update-lifecycle.py')])
    count = re.search(r'Ran (\d+) tests', tests['stdout'])
    assert count and int(count.group(1)) == 11 and tests['stdout'].rstrip().endswith('OK')
    tests.pop('stdout')
    tests['registered_methods'] = 11
    compile_result = run('syntax', [sys.executable, '-m', 'py_compile',
        str(REPO/'appliance/validation/update-lifecycle-check.py'), str(helper),
        str(REPO/'appliance/validation/test-update-lifecycle.py')])
    compile_result.pop('stdout')
    spec = importlib.util.spec_from_file_location('fixture_contract', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    pure = []
    with tempfile.TemporaryDirectory(prefix='aegis-qa-restore-contract-') as directory:
        temporary = Path(directory)
        for family, network in module.GEO_NETWORKS.items():
            data = module.geo_csv(network)
            assert data == (OUT/(family+'-synthetic.csv')).read_bytes()
            path = temporary/(family+'.csv'); path.write_bytes(data)
            result = run('pure-'+family+'-import', [str(CONTROLLER), 'geo-import', '--state-dir',
                str(temporary/'data'), '--file', str(path), '--family', family])
            summary = json.loads(result.pop('stdout'))
            assert summary['family'] == family and summary['row_count'] == 1 and summary['sha256'] == module.digest(data)
            result.update(summary=summary, csv=file_record(OUT/(family+'-synthetic.csv')))
            pure.append(result)
        result = run('pure-policy-check', [str(CONTROLLER), 'check', '--config', str(OUT/'synthetic-policy-shape.json')])
        result.pop('stdout')
        result['policy'] = file_record(OUT/'synthetic-policy-shape.json')
        pure.append(result)
    original_inputs = json.loads((BASE/'aegis-engineering06-candidate10/SUPPLEMENTARY-INPUTS.json').read_text())['inputs']
    production = [row for row in original_inputs if row['path'].startswith(('src/', 'web/', 'config/'))
                  or row['path'] in ['Cargo.toml', 'Cargo.lock']]
    for row in production:
        actual = file_record(REPO/row['path'])
        assert actual['sha256'] == row['sha256'] and actual['bytes'] == row['bytes']
    result = {'schema': 1, 'scope': 'optional external QA restore fixture; no guest/native networking execution',
        'status': 'HOST_PREPARATION_PASS_NATIVE_PENDING', 'controller': controller,
        'changed': changed, 'added_helper': file_record(helper), 'baseline_checks': preserved,
        'registered_unit_gate': tests, 'syntax': compile_result, 'pure_controller_cases': pure,
        'production_input_count': len(production), 'production_inputs_unchanged': True,
        'source_matrix_591_reexecuted': False, 'source_dom_image_claims_remain_bound_to_original_inputs': True,
        'source_only_restore_mapping': file_record(REPO/'docs/validation/m06-restore-source-coverage/RESULTS.json'),
        'native_restore_exclusions': ['provider secret value provisioning/use', 'nonempty adaptive memory persistence',
                                      'WireGuard peer handshake', 'UTM scanning in this lifecycle fixture'],
        'private_material_written_or_copied': False}
    (OUT/'RESULTS.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'result': file_record(OUT/'RESULTS.json'), 'registered_methods': 11,
                      'pure_controller_cases': len(pure), 'production_inputs_unchanged': len(production)}))


if __name__ == '__main__':
    main()
