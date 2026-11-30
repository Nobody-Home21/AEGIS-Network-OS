#!/usr/bin/env python3
"""Prepare fresh, source-bound diagnostic media after a complete source PASS.

This orchestrator does not run any guest or mutate product source. Ignored
fixture exporters and the separately labeled full CSV importer run on the host.
Native execution is a later, explicitly recorded operation.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def ordinary_identity(path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('Expected ordinary file: ' + str(path))
    return {'bytes': path.stat().st_size, 'sha256': digest(path)}


def tree_records(root, prefix):
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError('Expected ordinary input directory: ' + str(root))
    records = []
    for directory, subdirs, files in os.walk(root, followlinks=False):
        for name in sorted(subdirs + files):
            path = Path(directory) / name
            relative = prefix + '/' + path.relative_to(root).as_posix() if prefix else path.relative_to(root).as_posix()
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                records.append({'path': relative, 'kind': 'symlink', 'target': os.readlink(path)})
            elif stat.S_ISREG(metadata.st_mode):
                records.append({'path': relative, 'kind': 'file', 'mode': oct(metadata.st_mode & 0o7777),
                                **ordinary_identity(path)})
            elif not stat.S_ISDIR(metadata.st_mode):
                raise RuntimeError('Special file is not a diagnostic input: ' + str(path))
        subdirs[:] = [name for name in subdirs if not (Path(directory) / name).is_symlink()]
    return sorted(records, key=lambda row: row['path'])


def verify_peers(repo, runtime):
    selections = [
        ('kea', runtime / 'dhcp-peers/engines-root',
         'm06-native-case-coverage/advanced-image10/DIAGNOSTIC-MANIFEST.json',
         '0fe3e5b774e7c51892ab16111e2b65dba978642d204a4d07c0b57f0920442591'),
        ('dnssec-engines', runtime / 'dnssec-peers/engines-root',
         'm06-native-case-coverage/batch-image10/DIAGNOSTIC-MANIFEST.json',
         '7ab45a308efdab88fdc66862552c355515e3926deb735c3b3b6fbb2a520c017a'),
        ('signatures', runtime / 'native-inputs/signatures',
         'm06-utm-supervisor-candidate10/wrapper-r5/aegis-native10-utm-fixture5.manifest.json',
         '674d85f36eb12a7b2c59551654f0bd4d1606b5a637c301ac0c42ce8c46a6c92d')]
    receipt = []
    for prefix, root, relative, expected_manifest in selections:
        manifest = repo / 'docs/validation' / relative
        if digest(manifest) != expected_manifest:
            raise RuntimeError('Historical peer/signature manifest changed: ' + prefix)
        expected = sorted([row for row in json.loads(manifest.read_text())['inputs']
                           if row['path'].startswith(prefix + '/')], key=lambda row: row['path'])
        actual = tree_records(root, prefix)
        if not expected or actual != expected:
            raise RuntimeError('Complete peer/signature input tree differs: ' + prefix)
        receipt.append({'name': prefix, 'records': len(actual), 'historical_manifest_sha256': expected_manifest,
                        'canonical_records_sha256': hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest()})
    return receipt


def verify_diagnostics(source):
    result = json.loads((source / 'source-results.json').read_text())
    names = ['advanced', 'utm', 'granular_firewall', 'geo_qos', 'native_utm', 'native_coexistence',
             'native_advanced_services', 'native_dnssec', 'native_geo_management', 'native_geo_qos_advanced',
             'native_ssh', 'control_boundary']
    receipts = []
    for name in names:
        matches = [target for target in result['targets'] if target['target'] == 'test:' + name]
        if len(matches) != 1 or 'preserved_diagnostic' not in matches[0]:
            raise RuntimeError('A complete preserved diagnostic binding is missing: ' + name)
        expected = matches[0]['preserved_diagnostic']
        path = source / 'diagnostics' / ('test-' + name)
        if path.parent.is_symlink() or str(path) != expected['path'] or ordinary_identity(path) != {
                key: expected[key] for key in ['bytes', 'sha256']}:
            raise RuntimeError('Preserved diagnostic differs from completed source result: ' + name)
        if path.stat().st_mode & 0o7777 != 0o755:
            raise RuntimeError('Diagnostic executable mode changed: ' + name)
        receipts.append({'target': 'test:' + name, **expected})
    return receipts


def verify_dataset(path, expected_sha256, original):
    identity = ordinary_identity(path)
    if identity['sha256'] != expected_sha256:
        raise RuntimeError('CSV differs from its explicit input digest')
    if original and identity != {
        'bytes': 13825304, 'sha256': '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'}:
        raise RuntimeError('Original-input label requires the exact historical CSV identity')
    return identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--geo-csv', type=Path, required=True)
    parser.add_argument('--geo-sha256', required=True)
    parser.add_argument('--geo-is-original', action='store_true')
    args = parser.parse_args()
    repo, source, output = args.repo.resolve(), args.source_dir.resolve(), args.output.resolve()
    spec = importlib.util.spec_from_file_location('bound_engineering_derivation',
        repo / 'appliance/validation/derive-engineering-continuation.py')
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    guard.verify_source(repo, source, args.source_manifest_sha256, args.controller_sha256)
    verify_dataset(args.geo_csv, args.geo_sha256, args.geo_is_original)
    diagnostic_bindings = verify_diagnostics(source)
    peer_bindings = verify_peers(repo, args.runtime)
    output.mkdir(parents=True, exist_ok=False)
    report = {'schema_version': 1, 'result': 'INCOMPLETE', 'native_execution': False,
              'source_manifest_sha256': args.source_manifest_sha256,
              'source_results_sha256': digest(source / 'source-results.json'),
              'controller_sha256': args.controller_sha256,
              'orchestrator_sha256': digest(Path(__file__)), 'cases': [],
              'diagnostic_bindings': diagnostic_bindings, 'peer_signature_bindings': peer_bindings,
              'csv': {'path': str(args.geo_csv), 'bytes': args.geo_csv.stat().st_size,
                      'sha256': args.geo_sha256, 'original_dataset_reproduced': args.geo_is_original}}
    def run(command, label, environment=None, timeout=600):
        started = time.monotonic()
        with (output / (label + '.log')).open('xb') as log:
            result = subprocess.run([str(x) for x in command], cwd=repo, env=environment,
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=timeout)
        record = {'label': label, 'command': [str(x) for x in command],
                  'exit_code': result.returncode, 'seconds': round(time.monotonic() - started, 3),
                  'log_sha256': digest(output / (label + '.log'))}
        report['cases'].append(record)
        if result.returncode:
            raise RuntimeError('Preparation failed: ' + label)
        print(json.dumps(record), flush=True)
    try:
        exporters = [
            ('advanced', 'export_native_parser_fixtures', 'AEGIS_ADVANCED_FIXTURES'),
            ('utm', 'export_native_qa_fixture', 'AEGIS_UTM_QA_DIR'),
            ('granular_firewall', 'export_native_fixture', 'AEGIS_GRANULAR_QA_DIR')]
        for target, test, variable in exporters:
            destination = output / (target + '-export')
            binary = source / 'diagnostics' / ('test-' + target)
            run([binary, '--ignored', '--exact', test, '--nocapture', '--test-threads=1'],
                target + '-export', dict(os.environ, **{variable: str(destination)}))
        run([source / 'diagnostics/test-geo_qos', '--ignored', '--exact',
             'supplied_ip2location_database_full_import', '--nocapture', '--test-threads=1'],
            'geo-full-import', dict(os.environ, AEGIS_GEO_CSV=str(args.geo_csv)))
        if not args.geo_is_original:
            run(['python3', '-B', repo / 'docs/validation/m06-continuation16/derive-native-geo-current-dataset.py',
                 '--csv', args.geo_csv, '--historical-script', repo / 'tests/native-geo-full-database.sh',
                 '--write-profile', '--output', output / 'current-capacity-profile'], 'derive-current-capacity')
        mappings = {}
        for name, target in [('native-utm', 'native_utm'), ('native-coexistence', 'native_coexistence'),
            ('native-advanced-services', 'native_advanced_services'), ('native-dnssec', 'native_dnssec'),
            ('native-geo-management', 'native_geo_management'), ('native-geo-qos-advanced', 'native_geo_qos_advanced'),
            ('native-ssh', 'native_ssh'), ('native-control', 'control_boundary')]:
            mappings[name] = source / 'diagnostics' / ('test-' + target)
        wrappers = {'run.sh': 'utm-native-selftest.sh',
            'utm-supervisor.sh': 'utm-supervisor-selftest.sh', 'utm-packets.sh': 'utm-native-selftest.sh',
            'utm-coldload.sh': 'utm-clamd-coldload-selftest.sh', 'utm-tls.sh': 'utm-tls-identity-selftest.sh',
            'coexistence.sh': 'coexistence-native-selftest.sh', 'advanced.sh': 'advanced-services-native-selftest.sh',
            'dnssec.sh': 'dnssec-native-selftest.sh', 'geo-qos.sh': 'geo-qos-native-selftest.sh',
            'geo-management.sh': 'geo-management-native-selftest.sh', 'ssh.sh': 'ssh-native-selftest.sh',
            'control.sh': 'control-boundary-native-selftest.sh', 'granular.sh': 'granular-native-selftest.sh'}
        wrappers.update({name + '.sh': 'advanced-services-native-selftest.sh'
                         for name in ['dhcp', 'pd', 'nts', 'routing', 'ha', 'audit']})
        for name, filename in wrappers.items():
            mappings[name] = repo / 'appliance/validation' / filename
        mappings.update({'native-advanced-alias.sh': repo / 'tests/native-advanced-alias.sh',
            'granular.nft': output / 'granular_firewall-export/granular.nft',
            'bound-country-dataset.csv': args.geo_csv,
            'signatures': args.runtime / 'native-inputs/signatures',
            'kea': args.runtime / 'dhcp-peers/engines-root',
            'dnssec-engines': args.runtime / 'dnssec-peers/engines-root'})
        if not args.geo_is_original:
            for name in ['LICENSE-CC-BY-SA-4.0.TXT', 'README_LITE.TXT']:
                mappings[name] = args.geo_csv.parent / name
            mappings['native-geo-full-database-current-dataset.sh'] = output / 'current-capacity-profile/native-geo-full-database-current-dataset.sh'
            mappings['current-capacity-profile.json'] = output / 'current-capacity-profile/PROFILE.json'
            mappings['current-capacity.sh'] = repo / 'docs/validation/m06-continuation16/native-media/current-capacity.sh'
        for name in ['granular-packets.sh', 'batch.sh']:
            mappings[name] = repo / 'docs/validation/m06-continuation16/native-media' / name
        for filename, value in [('expected-controller.sha256', args.controller_sha256),
            ('expected-coexistence.sha256', digest(mappings['native-coexistence']))]:
            path = output / filename
            path.write_text(value + '\n')
            mappings[filename] = path
        if args.geo_is_original:
            mappings.update({'country-db.csv': args.geo_csv,
                'native-geo-full-database.sh': repo / 'tests/native-geo-full-database.sh',
                'capacity.sh': repo / 'appliance/validation/geo-full-database-native-selftest.sh',
                'geo-capacity.sh': repo / 'appliance/validation/geo-capacity-native-selftest.sh'})
        iso = output / 'aegis-engineering12-native-diagnostics.iso'
        command = ['python3', '-B', repo / 'appliance/validation/build-native-fixture.py',
                   '--tool-root', args.tool_root, '--output', iso]
        for name, path in mappings.items():
            command += ['--input', name + '=' + str(path.resolve())]
        run(command, 'build-diagnostic-iso')
        manifest = json.loads(iso.with_suffix('.manifest.json').read_text())
        tool_env = dict(os.environ, LD_LIBRARY_PATH=str(args.tool_root / 'usr/lib/x86_64-linux-gnu'))
        with tempfile.TemporaryDirectory(prefix='aegis-native-readback-', dir=output) as temporary:
            extracted = Path(temporary)
            run([args.tool_root / 'usr/bin/xorriso', '-osirrox', 'on', '-indev', iso,
                 '-extract', '/', extracted], 'diagnostic-readback', tool_env)
            expected = sorted(manifest['inputs'], key=lambda row: row['path'])
            if tree_records(extracted, '') != expected:
                raise RuntimeError('Complete ISO file/symlink inventory, mode or content differs from its manifest')
        guard.verify_source(repo, source, args.source_manifest_sha256, args.controller_sha256)
        if verify_diagnostics(source) != diagnostic_bindings or verify_peers(repo, args.runtime) != peer_bindings:
            raise RuntimeError('Bound diagnostics or peer/signature trees changed during preparation')
        if digest(args.geo_csv) != args.geo_sha256:
            raise RuntimeError('CSV changed during preparation')
        report.update(result='PASS', all_source_inputs_unchanged=True, csv_unchanged=True,
                      iso_sha256=digest(iso), iso_bytes=iso.stat().st_size,
                      iso_manifest_sha256=digest(iso.with_suffix('.manifest.json')),
                      iso_records_verified=len(manifest['inputs']))
    except Exception as error:
        report.update(result='FAIL', error=str(error))
        raise
    finally:
        (output / 'PREPARATION.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ['result', 'iso_sha256', 'iso_bytes', 'iso_records_verified']}))


if __name__ == '__main__':
    main()
