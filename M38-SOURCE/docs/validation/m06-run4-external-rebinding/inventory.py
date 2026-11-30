#!/usr/bin/env python3
"""Record pending qualification rebinding without changing any input or gate."""
import ast
import datetime
import hashlib
import json
import stat
from pathlib import Path

REPO = Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
OUT = Path(__file__).resolve().parent
OLD = Path('/tmp/aegis-source-candidate10-run3')
OLD_MANIFEST = '9cc49c73d68ea091dd6a81455a3f1675d8d692038855cffb8aa4134f69059e40'
OLD_CONTROLLER = '45ee2a38c00d4a73c745861cdc836eed513da875aa739b1bbfc940f0bf3907dc'


def record(path):
    path = Path(path)
    data = path.read_bytes()
    metadata = path.stat()
    return {'path': str(path), 'bytes': len(data), 'mode': stat.S_IMODE(metadata.st_mode),
            'mtime_ns': metadata.st_mtime_ns, 'sha256': hashlib.sha256(data).hexdigest()}


def relative_record(name):
    result = record(REPO / name)
    result['path'] = name
    return result


COMPONENTS = [
    ('Image11 assembly', 'qualification_review',
     ['docs/validation/m06-image11-preparation/assemble-engineering-candidate11.py'],
     ['docs/validation/m06-image11-preparation/PREPARATION.json',
      'docs/validation/m06-image11-preparation/FAMILY-DELTA-REVIEW.json',
      'docs/validation/m06-engineering-release-isolation/INDEPENDENT-REVIEW.json'],
     'Supply actual completed run4 directory, manifest and controller; retain full source/archive/PASS checks and exactly three allowed runtime paths. Earlier preparation hashes are historical; the release-isolation review binds the current wrapper.'),
    ('QA11 construction', 'qualification_review',
     ['docs/validation/m06-image11-preparation/derive-final11-qa.py'],
     ['docs/validation/m06-image11-preparation/QA11-DERIVER-PREPARATION.json'],
     'Derive fresh base/601/602 only from the actual image11 manifest and final controller, retaining protected engineering11 versions and public-only trust. Preserve the old preparation describing the earlier wrapper.'),
    ('Native batch and Advanced media', 'geo_qos_implementation',
     ['docs/validation/m06-native-media-candidate11/prepare.py'],
     ['docs/validation/m06-native-media-candidate11/REBUILD-PLAN.json',
      'docs/validation/m06-native-media-candidate11/CASE-INVENTORY-PLAN.json',
      'docs/validation/m06-native-media-candidate11/PLAN-READINESS.json'],
     'Create new plan revisions, reconcile actual run4 harness lists and all preserved release ELFs, regenerate granular export and expected-controller, then build/read back fresh media. Record the new native Advanced DNS case and final test source hashes. Do not inherit old case counts or outcomes.'),
    ('Shared UTM/coexistence/SSH media', 'proxy_tls_review', [],
     ['docs/validation/m06-native11-preparation/PLAN.json'],
     'Retain the run1/provisional-controller plan; create a new actual run4/image11 binding using all three newly qualified ELFs, final expected hashes, exact current wrappers and unchanged complete signed CVDs. Preserve the supervisor-first order and every separate selector.'),
    ('Core and actual S40 family lifecycle', 'qualification_review',
     ['docs/validation/m06-managed-family-lifecycle-supplement/run-managed-family-core.py',
      'docs/validation/m06-managed-family-lifecycle-supplement/managed-family-lifecycle.py'],
     ['docs/validation/m06-managed-family-lifecycle-supplement/PREPARATION.json'],
     'Use fresh run4/source/image bindings and unchanged helper identity. Retain all original core assertions plus separate family observations. Verify seven full CLI goldens against the final controller before guest execution.'),
    ('Two-way engineering optical isolation', 'qualification_review',
     ['docs/validation/m06-engineering-optical-supplement/revision2/run-installer-optical-isolation.py',
      'docs/validation/m06-engineering-optical-supplement/revision2/optical-isolation.py'],
     ['docs/validation/m06-engineering-optical-supplement/PREPARATION.json',
      'docs/validation/m06-engineering-optical-supplement/revision2/PREPARATION.json',
      'docs/validation/m06-engineering-optical-supplement/revision2/INDEPENDENT-REVIEW.json'],
     'Bind final run4 and actual image11 in new execution receipts. Keep exact old image10 and old0.4 identities as intentional test inputs; retain both mismatch directions, all four added optical boots and full same-inode disk comparison.'),
    ('Installed family persistence', 'qualification_review',
     ['docs/validation/m06-installed-family-persistence/run-installer-lifecycle-supplements.py',
      'docs/validation/m06-installed-family-persistence/installed-family-persistence.py'],
     ['docs/validation/m06-installed-family-persistence/PREPARATION.json',
      'docs/validation/m06-installed-family-persistence/SOURCE-UNCHANGED.json'],
     'Write a new preparation/execution binding after independent review and final run4 identity. Keep exact original callbacks once, both firmware profiles, the existing cold boot and separate family observations; no protocol claim. Explicit fixture DNS leaves this helper behavior unchanged.'),
    ('Six-gate lifecycle queue', 'qualification_review', [],
     ['docs/validation/m06-lifecycle-queue-candidate11/PREPARATION.json'],
     'Preserve this plan; create a new revision replacing old source/manifest/controller and pending image placeholder only with actual final artifacts. Verify every bound lightweight input and exact QA11 derivatives. All six gates remain pending.'),
    ('Immutable root and QA restore execution', 'qualification_review',
     ['appliance/validation/squashfs-rejection-check.py',
      'appliance/validation/installer-boot-check.py',
      'appliance/validation/update-lifecycle-check.py',
      'appliance/validation/restore-extension-fixture.py'], [],
     'Use actual image11/QA11 payloads and the final frozen harness bytes. Retain every existing assertion, BIOS/UEFI pair, synthetic credential value/tombstone check and scope limit.'),
    ('Python regression gate', 'qualification_review',
     ['docs/validation/m06-python-candidate10/run-final-python-regressions.py'], [],
     'Execute into a fresh output against the actual run4 frozen manifest; report observed registered methods, namespace controls and SquashFS checks. Earlier 138/219/4 results remain tied to their original source snapshot.'),
]


def main():
    destination = OUT / 'INVENTORY.json'
    if destination.exists():
        raise RuntimeError('Refusing to replace the preserved rebinding inventory')
    old_manifest_record = record(OLD / 'frozen-inputs.json')
    if old_manifest_record['sha256'] != OLD_MANIFEST:
        raise RuntimeError('Unexpected historical source manifest')
    frozen = json.loads((OLD / 'frozen-inputs.json').read_text())
    old_result = json.loads((OLD / 'source-results.json').read_text())
    before = [relative_record(row['path']) for row in frozen['inputs']]
    before_by_path = {row['path']: row for row in before}
    changed = [{'path': row['path'], 'historical_sha256': row['sha256'],
                'current_sha256': before_by_path[row['path']]['sha256']}
               for row in frozen['inputs'] if row['sha256'] != before_by_path[row['path']]['sha256']]
    components, old_hits = [], []
    needles = [OLD_MANIFEST, OLD_CONTROLLER, 'candidate10-run1', 'candidate10-run2',
               'candidate10-run3', '2d1194071636d56c3ab2a6b199f0d141301978a49e372a3409cd116ce6ab5d05']
    needles += [row['historical_sha256'] for row in changed]
    for title, owner, code, plans, action in COMPONENTS:
        item = {'component': title, 'owner': owner, 'action_after_final_inputs': action,
                'executable_inputs': [], 'historical_plans_and_reviews': []}
        for relative in code:
            path = REPO / relative
            tree = ast.parse(path.read_text())
            entry = relative_record(relative)
            entry['argument_names'] = sorted({argument.value for node in ast.walk(tree)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == 'add_argument' for argument in node.args
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str)
                and argument.value.startswith('--')})
            entry['old_run_literal_matches'] = sorted({needle for needle in needles if needle in path.read_text()})
            item['executable_inputs'].append(entry)
        for relative in plans:
            path = REPO / relative
            item['historical_plans_and_reviews'].append(relative_record(relative))
            for number, line in enumerate(path.read_text().splitlines(), 1):
                matches = sorted({needle for needle in needles if needle in line})
                if matches:
                    old_hits.append({'path': relative, 'line': number, 'matches': matches})
        components.append(item)
    golden_paths = ['appliance/validation/fixtures/core-cli-composite/GENERATION.json',
                    'docs/validation/m06-core-composite-generation/generator-as-used.py']
    golden_paths += [str(path.relative_to(REPO)) for path in sorted(
        (REPO / 'appliance/validation/fixtures/core-cli-composite').glob('*/*.nft'))]
    after = [relative_record(row['path']) for row in frozen['inputs']]
    if before != after:
        raise RuntimeError('A repository source input changed during this read-only inventory')
    result = {
        'schema_version': 1,
        'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'status': 'INVENTORY_COMPLETE_REBINDING_BLOCKED_PENDING_ACTUAL_RUN4',
        'scope': 'Read-only inventory and future binding plan; no validation gate changed or executed.',
        'script': record(Path(__file__)),
        'historical_source_manifest': old_manifest_record,
        'historical_source_result': {key: old_result[key] for key in
            ('result', 'passed', 'failed', 'ignored', 'all_inputs_unchanged')},
        'historical_result_record': record(OLD / 'source-results.json'),
        'current_source_observation': {'input_count': len(before),
            'changes_since_failed_run3': changed, 'unchanged_during_this_inventory': True,
            'note': 'These seven authorized changes are the current focused-scope inputs, not a final run4 snapshot. The pending native DNS proposal is not applied yet.'},
        'components': components,
        'old_identity_mentions_in_preserved_plans': old_hits,
        'core_cli_comparison_inputs': {'inputs': [relative_record(path) for path in golden_paths],
            'required_followup': 'Run the exact final qualified controller against all seven unchanged policies into new external output and compare complete bytes with each frozen composite. Keep child cmp assertions intact. If any differs, preserve diff and resolve a reviewed fixture/source transition before native execution; never rewrite frozen inputs silently.',
            'historical_generator_may_be_rerun_unchanged': False,
            'reason': 'The as-used generator hardcodes controller9 and writes original repository fixtures; retain it as historical provenance.'},
        'unchanged_semantic_contracts': ['S40 process, UID, argv and family lease identities',
            'Configured versus enabled versus eligible role observations',
            'Protected engineering11 release and separate crate health version',
            'Two optical mismatch directions and full disk equality',
            'All original core, installer, restore, deadline and rollback assertions'],
        'changed_scope_requiring_fresh_native_proof': 'Native Advanced empty-list DHCPv6 DNS and RA RDNSS default/suppression coverage, plus final compiled library identity.',
        'rebind_sequence': ['Receive actual final frozen run4 manifest; run a new matching Python gate.',
            'Require full run4 PASS, unchanged complete input scope, controller/archive and all diagnostic readback.',
            'Create new native inventory/preparation revisions and final-controller CLI comparison receipt.',
            'Construct image11 with exact three-path root delta and protected release; derive and verify fresh QA11.',
            'Create new exact queue/media bindings; complete independent reviews and resource/lease check.',
            'Execute every separately reported native and firmware lifecycle gate on those exact bytes.'],
        'run4_manifest_sha256': None, 'run4_controller_sha256': None,
        'image11_manifest_sha256': None, 'qa11_derivative_hashes': None,
        'historical_records_changed': False, 'compiled_or_native_execution': False,
        'old_passes_inherited': False,
    }
    destination.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'output': str(destination), **{key: record(destination)[key] for key in ('bytes', 'sha256')},
                      'components': len(components), 'old_identity_mentions': len(old_hits),
                      'authorized_source_changes_observed': len(changed), 'source_inputs_changed_during_inventory': False}))


if __name__ == '__main__':
    main()
