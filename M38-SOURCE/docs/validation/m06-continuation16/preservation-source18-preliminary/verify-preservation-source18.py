#!/usr/bin/env python3
"""Read-only preservation audit of checkpoint15 and the frozen continuation.

This script writes only a new external evidence directory. It does not run
vendor programs, tests, native engines, guests, git mutations, or upload tools.
It does not traverse runtime caches or read any signing/private credential file.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import zipfile


BASELINE_SHA = 'b2c44367fc51260e93576ce85e7c1705de01d2212db1fdc219b8756bbe077e9f'
BASELINE_FROZEN_SHA = '4da465ead14d4533f36764346c042539944951b49e0470dd25c184f3085327ea'
SOURCE_MANIFEST_SHA = '2ee311975902052a2d4d99dc4cd82349cb6e369ccbac601e6725aa967e87ad81'
PRIOR_MANIFEST_SHA = '0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9'
REVIEWED_SOURCE_COMMIT = 'e508f0ad56e7257948f299805af44c08857e1402'
EXPECTED_SOURCE_COUNTS = {'passed': 669, 'failed': 0, 'ignored': 21, 'suite_results': 40}
PRIOR_RESULTS_SHA = '4ded6280a18c83a61adcf9f5bc9f8ae4ed2c0b932279903c63115acde66e52f7'
PRIOR_CONTROLLER_SHA = '5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6'
CHANGES = {
    'src/provider_credentials.rs': 'Reserve the union of configured and historical credential references before mutation.',
    'src/backup.rs': 'Reject backup/export/restore reference-capacity overcommit before persistent changes.',
    'tests/provider_credentials.rs': 'Regression coverage for credential reference capacity and authenticated restore.',
    'web/security-ui.js': 'Retain disabled virtual-service rows and distinguish intent from native observations and inconsistencies.',
    'tests/security-m06-dom.cjs': 'Preserve the security workflow tests and add fourteen scoped service-status rendering assertions.',
    'tests/browser-smoke-dom.cjs': 'Wait for the rendered Rules revision following rollback before the next test mutation.',
    'bin/aegis': 'Retain the exact qualified source17 controller during preliminary review; complete mode requires the exact qualified source18 controller.',
    'docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md': 'Extend and correct the audit while preserving the original report in checkpoint15.',
}
NEW_CHANGES = {
    'src/control.rs': 'Run full dispatch away from async workers while retaining one shared admission lease through physical work and response I/O.',
    'src/server.rs': 'Run whole EVE and autonomous maintenance iterations away from async workers without overlapping iterations.',
    'src/assessment.rs': 'Run the complete detached provider assessment away from async workers while preserving its inference permit and cancellation/deadline logic.',
    'tests/control_boundary.rs': 'Append an actual-transport responsiveness regression with bounded below-capacity outstanding requests and one post-release confirmation.',
    'appliance/validation/control-boundary-native-selftest.sh': 'Retain the five prior native selectors and append the sixth responsiveness selector.',
}
CHANGES.update(NEW_CHANGES)
ADDED_SOURCE = {
    'appliance/validation/derive-engineering-continuation.py',
    'appliance/validation/test-engineering-continuation.py',
}


def utc():
    return datetime.now(timezone.utc).isoformat()


def safe_name(value):
    if not isinstance(value, str) or not value or '\\' in value or '\x00' in value:
        raise ValueError('Invalid relative manifest path')
    parts = PurePosixPath(value)
    if parts.is_absolute() or parts.as_posix() != value or any(p in ('', '.', '..') for p in parts.parts):
        raise ValueError('Unsafe or noncanonical relative manifest path: ' + value)
    return value


def file_info(path):
    """Hash an ordinary file without following a final symlink; detect changes."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('Not an ordinary file: ' + str(path))
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after):
        raise ValueError('File changed during inspection: ' + str(path))
    return {'bytes': before.st_size, 'mode': stat.S_IMODE(before.st_mode),
            'sha256': digest, 'mtime_ns': before.st_mtime_ns}


def contained_file(root, name):
    safe_name(name)
    path = root
    for component in PurePosixPath(name).parts[:-1]:
        path = path / component
        observed = path.lstat()
        if not stat.S_ISDIR(observed.st_mode) or stat.S_ISLNK(observed.st_mode):
            raise ValueError('Non-directory or symlink in manifest path: ' + str(path))
    return root / name


def json_bytes(path):
    observed = file_info(path)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != observed['sha256']:
        raise ValueError('JSON changed after inspection: ' + str(path))
    return raw, json.loads(raw), observed


def require(condition, message):
    if not condition:
        raise ValueError(message)


def content_fields(row):
    return {k: row[k] for k in ('bytes', 'mode', 'sha256')}


def record_map(rows, count=None):
    require(isinstance(rows, list), 'Manifest records must be an array')
    result = {}
    for row in rows:
        name = safe_name(row['path'])
        require(name not in result, 'Duplicate manifest path: ' + name)
        require(isinstance(row['bytes'], int) and row['bytes'] >= 0, 'Invalid manifest length')
        require(isinstance(row['mode'], int) and 0 <= row['mode'] <= 0o7777, 'Invalid file mode')
        require(len(row['sha256']) == 64 and all(c in '0123456789abcdef' for c in row['sha256']), 'Invalid file digest')
        result[name] = row
    if count is not None:
        require(len(result) == count, 'Unexpected manifest record count')
    return result


def source_paths(repo):
    """Independently derive the source qualifier's explicit input scope."""
    root_files = ('Cargo.toml', 'Cargo.lock', 'build.rs', 'rust-toolchain',
                  'rust-toolchain.toml', 'package.json', 'package-lock.json', 'Makefile')
    trees = ('src', 'web', 'tests', 'config', 'scripts', '.cargo', 'examples',
             'appliance/buildroot', 'appliance/validation')
    found = set()
    for name in root_files:
        path = repo / name
        if path.exists() or path.is_symlink():
            found.add(name)
    for name in trees:
        parent = repo / name
        require(not parent.is_symlink(), 'Source input tree is a symlink')
        if not parent.exists():
            continue
        for directory, subdirs, files in os.walk(parent, followlinks=False):
            subdirs[:] = sorted(n for n in subdirs if n != '__pycache__')
            for child in subdirs:
                require(not (Path(directory) / child).is_symlink(), 'Source input directory is a symlink')
            for child in files:
                if not child.endswith(('.pyc', '.pyo')):
                    found.add((Path(directory) / child).relative_to(repo).as_posix())
    return found


def write_json(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def run(args):
    repo = args.repo.resolve(strict=True)
    source = args.source_dir.resolve(strict=True)
    archive = args.baseline_archive.resolve(strict=True)
    prior = args.prior_source_dir.resolve(strict=True)
    out = args.output.resolve()
    require(not out.exists() and not out.is_symlink(), 'Fresh evidence output directory required')
    require(out != repo and not out.is_relative_to(repo), 'Evidence output must be outside the repository')
    require(out != source and not out.is_relative_to(source), 'Evidence output must be outside the frozen source result')
    require(out != archive and not archive.is_relative_to(out), 'Evidence output must not contain the baseline archive')
    require(out != prior and not out.is_relative_to(prior), 'Evidence output must be outside prior source evidence')
    out.mkdir(parents=True, exist_ok=False)
    report = {'schema_version': 1, 'started_at': utc(), 'result': 'INCOMPLETE',
              'scope': 'Complete checkpoint15 archive/readback and current original-file preservation, plus frozen source18 input binding',
              'qualification_mode': args.qualification_mode, 'source18_qualified': False,
              'reviewed_source_commit': REVIEWED_SOURCE_COMMIT,
              'baseline_archive': str(archive), 'repository': str(repo), 'source_directory': str(source),
              'script_sha256': file_info(Path(__file__))['sha256'], 'failures': [],
              'baseline_bytes_preserved': False, 'runtime_execution': False,
              'library_version_state_verified': False,
              'limits': ['This receipt verifies local bytes. It does not query Library version history.',
                         'Unchanged files require exact content, size and mode. Original archive timestamps are not treated as source timestamps.',
                         'Current frozen source inputs additionally require their exact qualification18 nanosecond timestamps.',
                         'No original path is exempted from the comparison. Expected intentional changes are listed with before and after identities.',
                         'This is preservation evidence, not a new test pass or release qualification.']}
    try:
        baseline_info = file_info(archive)
        require(baseline_info['sha256'] == BASELINE_SHA, 'Baseline ZIP digest mismatch')
        report['baseline_archive_identity'] = baseline_info
        with zipfile.ZipFile(archive) as z:
            infos = z.infolist()
            names = [i.filename for i in infos]
            require(len(names) == len(set(names)), 'Duplicate ZIP member name')
            raw_manifest = z.read('CHECKPOINT-MANIFEST.json')
            original = json.loads(raw_manifest)
            rows = record_map(original['files'], 5019)
            wanted = {'aegis-network-os/' + n for n in rows} | {
                'CHECKPOINT-MANIFEST.json', 'CHECKPOINT-STATUS.json', 'CHECKPOINT-PACKAGER.py'}
            require(set(names) == wanted, 'ZIP contains omitted or unexpected archive members')
            status = json.loads(z.read('CHECKPOINT-STATUS.json'))
            require(status.get('checkpoint_revision') == 15 and status.get('release_qualified') is False,
                    'Original checkpoint identity mismatch')
            require(status['frozen_source_manifest_sha256'] == BASELINE_FROZEN_SHA,
                    'Original frozen source identity mismatch')
            original_frozen_name = 'docs/validation/m06-source-candidate10-run4-early-checkpoint/frozen-inputs.json'
            require(rows[original_frozen_name]['sha256'] == BASELINE_FROZEN_SHA, 'Original frozen manifest not bound')
            old_frozen = record_map(json.loads(z.read('aegis-network-os/' + original_frozen_name))['inputs'], 343)
            for name, row in old_frozen.items():
                require(name in rows and content_fields(row) == content_fields(rows[name]),
                        'Original frozen input does not match checkpoint manifest: ' + name)
            compared = []
            current_initial = {}
            for name in sorted(rows):
                original_row = rows[name]
                member = z.getinfo('aegis-network-os/' + name)
                archived_mode = member.external_attr >> 16
                require(not member.is_dir() and stat.S_ISREG(archived_mode), 'ZIP member is not an ordinary file: ' + name)
                require(stat.S_IMODE(archived_mode) == original_row['mode'], 'Archived file mode mismatch: ' + name)
                require(member.file_size == original_row['bytes'], 'Archived file size mismatch: ' + name)
                with z.open(member, 'r') as stream:
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                require(digest == original_row['sha256'], 'Archived file digest mismatch: ' + name)
                item = {'path': name, 'before': content_fields(original_row)}
                try:
                    now = file_info(contained_file(repo, name))
                    item['after'] = now
                    current_initial[name] = now
                    if content_fields(now) == content_fields(original_row):
                        item['classification'] = 'unchanged'
                    elif name in CHANGES and now['mode'] == original_row['mode']:
                        item.update(classification='intentional_change', reason=CHANGES[name])
                    else:
                        item['classification'] = 'unexpected_change'
                        report['failures'].append('Unexpected original file change: ' + name)
                except FileNotFoundError:
                    item['classification'] = 'missing'
                    report['failures'].append('Original file is missing: ' + name)
                except Exception as error:
                    item.update(classification='invalid_current_input', error=str(error))
                    report['failures'].append('Invalid original path: ' + name)
                compared.append(item)
            report['baseline_bytes_preserved'] = True
            report['original_archive_members_verified'] = len(infos)
            report['original_manifest_sha256'] = hashlib.sha256(raw_manifest).hexdigest()
            (out / 'BASELINE-CHECKPOINT-MANIFEST.json').write_bytes(raw_manifest)
        classes = {}
        for row in compared:
            classes[row['classification']] = classes.get(row['classification'], 0) + 1
        report['original_file_counts'] = classes
        report['original_files_verified_in_archive'] = len(compared)
        changed = [r for r in compared if r['classification'] == 'intentional_change']
        if {r['path'] for r in changed} != set(CHANGES):
            report['failures'].append('Exact expected intentional original-file change set differs')
        report['intentional_changes'] = changed
        write_json(out / 'ORIGINAL-FILE-COMPARISON.json', {'records': compared})

        _, manifest, manifest_info = json_bytes(source / 'frozen-inputs.json')
        require(manifest_info['sha256'] == SOURCE_MANIFEST_SHA, 'Current frozen source manifest digest mismatch')
        final_inputs = record_map(manifest['inputs'], 345)
        require(source_paths(repo) == set(final_inputs), 'Current source path set differs from qualification18')
        source_now = []
        for name in sorted(final_inputs):
            now = file_info(contained_file(repo, name))
            require(now == {k: final_inputs[name][k] for k in ('bytes', 'mode', 'sha256', 'mtime_ns')},
                    'Current frozen source input changed: ' + name)
            source_now.append({'path': name, **now})
        source_added = sorted(final_inputs.keys() - old_frozen.keys())
        source_removed = sorted(old_frozen.keys() - final_inputs.keys())
        source_changed = sorted(n for n in old_frozen.keys() & final_inputs.keys()
                                if content_fields(old_frozen[n]) != content_fields(final_inputs[n]))
        require(not source_removed and set(source_added) == ADDED_SOURCE, 'Unexpected source input additions or removals')
        require(set(source_changed) == set(CHANGES) - {'bin/aegis', 'docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md'},
                'Unexpected frozen source changes relative to checkpoint15')
        # Source17 remains independently bound; preliminary mode must not imply
        # that the compiling source18 matrix has completed.
        _, old_manifest, old_manifest_info = json_bytes(prior / 'frozen-inputs.json')
        require(old_manifest_info['sha256'] == PRIOR_MANIFEST_SHA, 'Prior source manifest digest mismatch')
        prior_inputs = record_map(old_manifest['inputs'], 345)
        require(set(prior_inputs) == set(final_inputs), 'Unexpected source18 path additions/removals relative to source17')
        changed_since_prior = sorted(n for n in prior_inputs
                                    if content_fields(prior_inputs[n]) != content_fields(final_inputs[n]))
        require(set(changed_since_prior) == set(NEW_CHANGES), 'Exact reviewed source17-to-source18 change set differs')
        require(all(prior_inputs[n]['mode'] == final_inputs[n]['mode'] for n in prior_inputs),
                'Source mode changed relative to source17')
        commit_bindings = []
        for name in sorted(NEW_CHANGES):
            committed = subprocess.run(['git', '-C', str(repo), 'show', REVIEWED_SOURCE_COMMIT + ':' + name],
                                       check=True, capture_output=True, timeout=30).stdout
            require(hashlib.sha256(committed).hexdigest() == final_inputs[name]['sha256'] and
                    len(committed) == final_inputs[name]['bytes'], 'Reviewed commit file differs: ' + name)
            commit_bindings.append({'path': name, 'bytes': len(committed),
                                    'sha256': hashlib.sha256(committed).hexdigest()})
        _, prior_results, prior_results_info = json_bytes(prior / 'source-results.json')
        require(prior_results_info['sha256'] == PRIOR_RESULTS_SHA, 'Prior complete source result digest mismatch')
        require(prior_results.get('result') == 'PASS' and prior_results.get('all_inputs_unchanged') is True,
                'Prior complete unchanged source PASS required')
        require({k: prior_results[k] for k in ('passed', 'failed', 'ignored', 'suite_results')} ==
                {'passed': 664, 'failed': 0, 'ignored': 20, 'suite_results': 40}, 'Prior source result counts mismatch')
        require(prior_results.get('frozen_manifest_sha256') == PRIOR_MANIFEST_SHA,
                'Prior source result is bound to another manifest')
        _, prior_binding, prior_binding_info = json_bytes(prior / 'controller.json')
        require(prior_binding.get('source_matrix_complete') is True and
                prior_binding.get('source_results_sha256') == PRIOR_RESULTS_SHA,
                'Prior controller binding lacks the complete source result')
        require(prior_binding.get('frozen_manifest_sha256') == PRIOR_MANIFEST_SHA,
                'Prior controller binding has another source identity')
        prior_built = file_info(prior / 'bin/aegis')
        require(prior_built['sha256'] == PRIOR_CONTROLLER_SHA and
                prior_binding['controller']['sha256'] == PRIOR_CONTROLLER_SHA and
                prior_built['bytes'] == 9301560, 'Prior qualified production controller differs')
        checked_receipts = [(prior / 'frozen-inputs.json', old_manifest_info),
                            (prior / 'source-results.json', prior_results_info),
                            (prior / 'controller.json', prior_binding_info),
                            (prior / 'bin/aegis', prior_built)]
        repo_binary = file_info(contained_file(repo, 'bin/aegis'))
        report['prior_qualified_source'] = {
            'manifest_sha256': old_manifest_info['sha256'], 'result_sha256': prior_results_info['sha256'],
            'controller_binding_sha256': prior_binding_info['sha256'], 'controller_sha256': prior_built['sha256'],
            'source_matrix': {k: prior_results[k] for k in ('result', 'passed', 'failed', 'ignored', 'suite_results')}}
        report['current_source'] = {
            'manifest_sha256': manifest_info['sha256'],
            'frozen_inputs_verified': len(source_now), 'original_frozen_inputs_verified': len(old_frozen),
            'added_paths': source_added, 'removed_paths': source_removed, 'changed_original_source_paths': source_changed,
            'changed_since_source17': changed_since_prior, 'reviewed_commit_bindings': commit_bindings}
        final_arguments = (args.source_results_sha256, args.controller_binding_sha256,
                           args.controller_sha256, args.controller_bytes)
        if args.qualification_mode == 'preliminary':
            require(all(value is None for value in final_arguments),
                    'Preliminary mode must not receive final qualification pins')
            require(repo_binary['sha256'] == PRIOR_CONTROLLER_SHA and repo_binary['bytes'] == 9301560,
                    'Preliminary repository binary must remain the exact qualified source17 controller')
            report['current_source'].update({
                'source_matrix': {'result': 'NOT_CHECKED', 'complete': False},
                'repository_controller_source': 'qualification17', 'repository_controller': repo_binary,
                'scope_note': 'Source18 input preservation only. Source18 build/test results are not read or claimed.'})
        else:
            require(all(value is not None for value in final_arguments),
                    'Complete mode requires explicit source-result, controller-binding and controller SHA-256 pins and controller size')
            for value in final_arguments[:3]:
                require(len(value) == 64 and all(c in '0123456789abcdef' for c in value), 'Invalid final SHA-256 pin')
            require(args.controller_bytes > 0, 'Invalid final controller length')
            _, results, results_info = json_bytes(source / 'source-results.json')
            require(results_info['sha256'] == args.source_results_sha256, 'Final source-results receipt digest mismatch')
            require(results.get('result') == 'PASS' and results.get('all_inputs_unchanged') is True,
                    'Complete unchanged source18 PASS required')
            require({k: results[k] for k in ('passed', 'failed', 'ignored', 'suite_results')} ==
                    EXPECTED_SOURCE_COUNTS, 'Final source18 result counts mismatch')
            require(results.get('frozen_manifest_sha256') == SOURCE_MANIFEST_SHA, 'Source result is bound to another manifest')
            _, binding, binding_info = json_bytes(source / 'controller.json')
            require(binding_info['sha256'] == args.controller_binding_sha256, 'Final controller-binding receipt digest mismatch')
            require(binding.get('source_matrix_complete') is True and
                    binding.get('source_results_sha256') == args.source_results_sha256,
                    'Controller binding does not contain the complete final source result')
            require(binding.get('frozen_manifest_sha256') == SOURCE_MANIFEST_SHA, 'Controller binding has another source identity')
            built = file_info(source / 'bin/aegis')
            require(built['sha256'] == args.controller_sha256 and repo_binary['sha256'] == args.controller_sha256 and
                    binding['controller']['sha256'] == args.controller_sha256 and built['bytes'] == args.controller_bytes and
                    repo_binary['bytes'] == args.controller_bytes, 'Current production controller identity mismatch')
            checked_receipts += [(source / 'source-results.json', results_info), (source / 'controller.json', binding_info),
                                 (source / 'bin/aegis', built)]
            report['current_source'].update({
                'result_sha256': results_info['sha256'], 'controller_binding_sha256': binding_info['sha256'],
                'controller_sha256': built['sha256'],
                'source_matrix': {k: results[k] for k in ('result', 'passed', 'failed', 'ignored', 'suite_results')},
                'scope_note': 'The twenty-one ignored registrations remain separate from the 669 ordinary source passes.'})
            report['source18_qualified'] = True
        write_json(out / 'FROZEN-SOURCE-READBACK.json', {'inputs': source_now})
        write_json(out / 'INTENTIONAL-CHANGE-ALLOWLIST.json', {
            'prior_eight_paths': sorted(set(CHANGES) - set(NEW_CHANGES)),
            'five_additional_reviewed_paths': sorted(NEW_CHANGES),
            'all_thirteen_paths': dict(sorted(CHANGES.items())),
            'reviewed_source_commit': REVIEWED_SOURCE_COMMIT})

        changed_during = []
        for name, before in current_initial.items():
            try:
                after = file_info(contained_file(repo, name))
                if before != after:
                    changed_during.append(name)
            except Exception:
                changed_during.append(name)
        for name in sorted(final_inputs):
            if file_info(contained_file(repo, name)) != {k: final_inputs[name][k] for k in ('bytes', 'mode', 'sha256', 'mtime_ns')}:
                changed_during.append(name)
        require(file_info(archive) == baseline_info, 'Original ZIP changed during inspection')
        require(file_info(source / 'frozen-inputs.json') == manifest_info, 'Current frozen manifest changed during inspection')
        require(all(file_info(path) == observed for path, observed in checked_receipts),
                'Source receipts or qualified controllers changed during inspection')
        report['changed_during_inspection'] = sorted(set(changed_during))
        if changed_during:
            report['failures'].append('Inputs changed during preservation inspection')
        report['all_original_paths_present'] = all(r['classification'] not in ('missing', 'invalid_current_input') for r in compared)
        report['all_original_modes_preserved'] = all(r.get('after', {}).get('mode') == r['before']['mode'] for r in compared)
        report['all_current_source_inputs_exact'] = not changed_during
        report['result'] = 'PASS' if not report['failures'] else 'FAIL'
    except Exception as error:
        report['result'] = 'FAIL'
        report['failures'].append(str(error))
    finally:
        if report['result'] != 'PASS':
            report['source18_qualified'] = False
        report['finished_at'] = utc()
        write_json(out / 'PRESERVATION-RESULT.json', report)
        files = [{'path': p.name, **file_info(p)} for p in sorted(out.iterdir()) if p.is_file()]
        write_json(out / 'EVIDENCE-MANIFEST.json', {'files': files, 'result': report['result']})
    print(json.dumps({k: report.get(k) for k in ('result', 'original_files_verified_in_archive',
          'original_file_counts', 'all_original_paths_present', 'all_original_modes_preserved',
          'all_current_source_inputs_exact', 'failures')}, indent=2))
    return 0 if report['result'] == 'PASS' else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-archive', type=Path, required=True)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--prior-source-dir', type=Path, required=True)
    parser.add_argument('--qualification-mode', choices=('preliminary', 'complete'), required=True)
    parser.add_argument('--source-results-sha256')
    parser.add_argument('--controller-binding-sha256')
    parser.add_argument('--controller-sha256')
    parser.add_argument('--controller-bytes', type=int)
    parser.add_argument('--output', type=Path, required=True)
    sys.exit(run(parser.parse_args()))
