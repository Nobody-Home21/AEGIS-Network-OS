#!/usr/bin/env python3
"""Read-only, no-Cargo verification of the optional test profile delta."""
import ast
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RemoveProfileOption(ast.NodeTransformer):
    def visit_Assign(self, node):
        if any(isinstance(t, ast.Name) and t.id == 'test_profile_flags' for t in node.targets):
            return None
        return self.generic_visit(node)

    def visit_Dict(self, node):
        pairs = [(key, value) for key, value in zip(node.keys, node.values)
                 if not (isinstance(key, ast.Constant) and key.value == 'test_profile')]
        node.keys, node.values = [p[0] for p in pairs], [p[1] for p in pairs]
        return self.generic_visit(node)

    def visit_List(self, node):
        node.elts = [e for e in node.elts if not (
            isinstance(e, ast.Starred) and isinstance(e.value, ast.Name)
            and e.value.id == 'test_profile_flags')]
        return self.generic_visit(node)

    def visit_Expr(self, node):
        call = node.value
        if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == 'add_argument' and call.args
                and isinstance(call.args[0], ast.Constant)
                and call.args[0].value == '--test-profile'):
            return None
        return self.generic_visit(node)


def main():
    before_path = HERE / 'qualify-source-before.py'
    current_path = REPO / 'scripts/qualify-source.py'
    assert sha(current_path) == '87cf1fce2fe3b4e5d9b7c783da3d752629a5a0f6f7ea74e05d5ffb50845df6b9'
    assert sha(current_path) == sha(HERE / 'qualify-source-as-used.py')
    before = ast.parse(before_path.read_text())
    current = ast.parse(current_path.read_text())
    old_functions = {n.name: n for n in before.body if isinstance(n, ast.FunctionDef)}
    new_functions = {n.name: n for n in current.body if isinstance(n, ast.FunctionDef)}
    assert old_functions.keys() == new_functions.keys()
    unchanged = []
    for name, old in old_functions.items():
        new = new_functions[name]
        if name in ('main', 'execute'):
            new = RemoveProfileOption().visit(copy.deepcopy(new))
        assert ast.dump(old) == ast.dump(new), name
        unchanged.append(name)
    test_commands = []
    for node in ast.walk(new_functions['execute']):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == 'command' and node.args
                and isinstance(node.args[0], ast.List)):
            continue
        elements = node.args[0].elts
        if not any(isinstance(e, ast.Constant) and e.value == 'test' for e in elements):
            continue
        assert sum(isinstance(e, ast.Starred) and isinstance(e.value, ast.Name)
                   and e.value.id == 'test_profile_flags' for e in elements) == 1
        test_commands.append(ast.unparse(node.args[0]))
    assert len(test_commands) == 2
    assert any('--all-targets' in c and '--no-run' in c for c in test_commands)
    assert any('--doc' in c for c in test_commands)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    results = []
    for label, extra, expected in [('default', [], 0), ('debug', ['--test-profile', 'debug'], 0),
                                    ('release', ['--test-profile', 'release'], 0),
                                    ('invalid', ['--test-profile', 'invalid'], 2)]:
        completed = subprocess.run([sys.executable, str(current_path), *extra], cwd=REPO,
                                   env=env, capture_output=True, timeout=15)
        assert completed.returncode == expected, label
        (HERE / ('independent-' + label + '.stdout.log')).write_bytes(completed.stdout)
        (HERE / ('independent-' + label + '.stderr.log')).write_bytes(completed.stderr)
        value = json.loads(completed.stdout) if expected == 0 else None
        if value is not None:
            assert value['test_profile'] == ('release' if label == 'release' else 'debug')
            assert value['commands_executed'] is False and value['mode'] == 'plan_only'
        results.append({'label': label, 'exit_code': completed.returncode,
                        'stdout_sha256': hashlib.sha256(completed.stdout).hexdigest(),
                        'stderr_sha256': hashlib.sha256(completed.stderr).hexdigest()})
    tests = subprocess.run([sys.executable, str(REPO / 'scripts/test-qualify-source.py')],
                           cwd=REPO, env=env, capture_output=True, timeout=30)
    assert tests.returncode == 0 and b'Ran 7 tests' in tests.stderr
    (HERE / 'independent-accounting.stdout.log').write_bytes(tests.stdout)
    (HERE / 'independent-accounting.stderr.log').write_bytes(tests.stderr)
    report = {
        'schema': 1, 'recorded_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'result': 'PASS', 'runner_before_sha256': sha(before_path),
        'runner_after_sha256': sha(current_path), 'review_runner_sha256': sha(Path(__file__)),
        'all_function_asts_equal_after_only_profile_option_removal': unchanged,
        'profile_is_applied_to_both_complete_test_build_and_doctests': test_commands,
        'plan_controls': results, 'independently_repeated_accounting_tests': 7,
        'accounting_log_sha256': hashlib.sha256(tests.stderr).hexdigest(),
        'findings': [
            'Default remains debug; release is explicit and recorded.',
            'Target metadata equality, per-target complete inventory, serial invocation and ignored-case inventory/preservation are unchanged.',
            'Both all-target no-run compilation and doctests receive the selected profile.',
            'No test filtering, case-count change, native execution or qualification reuse is introduced by this option.',
        ],
        'limits': 'Only runner mechanics and inert/accounting controls reviewed. The new release-profile full source matrix has not run here and must establish its own actual test inventory and result.',
        'cargo_executed': False, 'native_process_executed': False,
    }
    out = HERE / 'INDEPENDENT-REVIEW.json'
    out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': 'PASS', 'registered_tests': 7,
                      'functions': len(unchanged), 'receipt_sha256': sha(out)}))


if __name__ == '__main__':
    main()
