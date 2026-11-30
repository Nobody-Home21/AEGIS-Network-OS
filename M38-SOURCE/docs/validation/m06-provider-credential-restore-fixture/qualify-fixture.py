#!/usr/bin/env python3
"""Preserve the external-only credential restore change and its bounded host gate."""
import ast
import collections
import datetime
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
NAMES = ('restore-extension-fixture.py', 'update-lifecycle-check.py', 'test-update-lifecycle.py')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(path):
    return {'path': str(path.relative_to(REPO)), 'bytes': path.stat().st_size, 'sha256': digest(path)}


def main():
    rows, changes = [], []
    for name in NAMES:
        source, before = REPO / 'appliance/validation' / name, HERE / (name + '.before')
        target = HERE / (name + '.as-used')
        shutil.copy2(source, target)
        assert source.read_bytes() == target.read_bytes()
        rows.append({'before': record(before), 'after': record(source), 'preserved': record(target)})
        changes.extend(difflib.unified_diff(before.read_text().splitlines(True), source.read_text().splitlines(True),
                                           fromfile=name + '.before', tofile=name + '.after'))
    (HERE / 'CHANGE.diff').write_text(''.join(changes))
    before = ast.parse((HERE / 'update-lifecycle-check.py.before').read_text())
    after = ast.parse((REPO / 'appliance/validation/update-lifecycle-check.py').read_text())
    def calls(tree):
        return collections.Counter(ast.dump(n) for n in ast.walk(tree)
                                   if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                                   and n.func.id == 'check')
    assert calls(before) == calls(after) and sum(calls(before).values()) == 34
    helpers = ['read_identity', 'read_root_identity', 'validate_identity', 'repack_identity',
               'candidate_identities', 'stop', 'authenticated', 'request', 'call', 'upload', 'wan_blocked']
    for name in helpers:
        old = [n for n in ast.walk(before) if isinstance(n, ast.FunctionDef) and n.name == name]
        new = [n for n in ast.walk(after) if isinstance(n, ast.FunctionDef) and n.name == name]
        assert len(old) == len(new) == 1 and ast.dump(old[0]) == ast.dump(new[0]), name
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    test_path = REPO / 'appliance/validation/test-update-lifecycle.py'
    command = [sys.executable, '-B', str(test_path)]
    result = subprocess.run(command, cwd=REPO, env=env, capture_output=True, timeout=60)
    (HERE / 'registered-tests.stdout.log').write_bytes(result.stdout)
    (HERE / 'registered-tests.stderr.log').write_bytes(result.stderr)
    assert result.returncode == 0 and b'Ran 18 tests' in result.stderr
    assert all(digest(REPO / row['after']['path']) == row['after']['sha256'] for row in rows)
    tests_ast = ast.parse(test_path.read_text())
    extra_tests = [node.name for item in tests_ast.body
                   if isinstance(item, ast.ClassDef) and item.name == 'CredentialRestoreObserverTests'
                   for node in item.body if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')]
    import cryptography
    report = {
        'schema': 1, 'recorded_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'result': 'PASS_SCOPED_HOST_CONTROLS_NATIVE_RESTORE_PENDING', 'inputs': rows,
        'diff': record(HERE / 'CHANGE.diff'), 'gate_runner': record(Path(__file__).resolve()),
        'registered_host_gate': {'argv': command, 'exit_code': result.returncode, 'methods': 18,
                                'new_methods': extra_tests,
                                'stdout': record(HERE / 'registered-tests.stdout.log'),
                                'stderr': record(HERE / 'registered-tests.stderr.log')},
        'baseline': {'original_check_call_ast_count': 34, 'all_check_call_asts_unchanged': True,
                     'all_11_original_core_helper_asts_unchanged': helpers,
                     'wrong_passphrase_negative_and_600s_restore_health_bound_preserved': True,
                     'signed_AB_activation_coldboot_rollback_sequence_floor_checks_preserved': True},
        'observer': {'format': 'AEGISBAK NUL 0x01', 'header_bytes': 42,
                     'kdf': 'PBKDF2-HMAC-SHA256', 'iterations': 600000,
                     'cipher': 'AES-256-GCM; entire 42-byte header is additional authenticated data',
                     'synthetic_archive_limit_bytes': 16777216, 'provider_store_limit_bytes': 65536,
                     'duplicate_json_members_refused': True, 'exact_entry_digest_verified': True,
                     'exact_value_or_removed_tombstone_and_revision_compared': True,
                     'python_version': sys.version.split()[0], 'cryptography_version': cryptography.__version__,
                     'plaintext_or_passphrase_in_retained_receipts': False},
        'api_contract_confirmed_by_owner': {
            'metadata_get': '/api/providers/credentials',
            'write_only_put': '/api/providers/credentials',
            'explicit_removal_post': '/api/providers/credentials/remove',
            'expected_generation_and_credential_revision_required': True,
            'secret_only_mutation_keeps_generation': True,
            'credential_revision_advances_on_store_remove': True,
            'mutation_requires_applied_and_audit_recorded_true': True,
            'removed_state_suppresses_environment_fallback': True,
        },
        'planned_native_observations': [
            'API initial provision and exact encrypted export comparison',
            'Distinct API rotation and exact encrypted export comparison',
            'Exact encrypted archive used as the restore source independently authenticated and compared',
            'Explicit API removal and exact removed tombstone export before restore',
            'Exact restored value after controlled restore restart',
            'Exact value after signed image activation',
            'Exact value after confirmed disk-only cold boot',
            'Exact value after failed-kernel rollback to the last-good image',
        ],
        'scope_limits': [
            'No native guest, new controller, image, or installation was executed by this preparation gate.',
            'Actual API-only lifecycle execution requires the forthcoming matching controller10/image11.',
            'Value custody/persistence is tested through supported encrypted exports, not external provider authentication or inference.',
            'No private runtime bank is opened or seeded and no plaintext backup/credential is written to disk.',
            'Removal is observed before restoration; this sequence does not separately cold-boot the removed state.',
            'Nonempty adaptive-memory restoration remains separate source evidence; no synthetic live learning is claimed.',
            'Existing WireGuard selected-key identity and SSH pin-continuity scope limits are unchanged.',
        ],
        'production_sources_edited_by_this_gate': False,
        'current_product_source_freeze_claimed': False,
    }
    target = HERE / 'RESULTS.json'
    target.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': report['result'], 'registered_methods': 18,
                      'checks_preserved': 34, 'core_helpers_preserved': len(helpers),
                      'receipt_sha256': digest(target)}))


if __name__ == '__main__':
    main()
