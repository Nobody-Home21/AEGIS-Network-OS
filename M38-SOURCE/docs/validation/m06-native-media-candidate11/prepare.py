#!/usr/bin/env python3
"""Prepare fresh, source-bound diagnostic mappings; never build or run a guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import time

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
VALIDATION = REPO / 'appliance/validation'
HISTORICAL = BASE / 'aegis-engineering06-candidate9'
CSV_SHA = '4e1633a45a3cd4d800a5308da2807bf41d4ee05d3a8548f614ba235c6fbf9428'


def record(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError('Expected an ordinary, non-symlink input: ' + str(path))
    with path.open('rb') as source:
        digest = hashlib.file_digest(source, 'sha256').hexdigest()
    after = path.lstat()
    if (info.st_ino, info.st_size, info.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        raise RuntimeError('Input changed while hashing: ' + str(path))
    return {'path': str(path), 'bytes': info.st_size, 'mode': stat.S_IMODE(info.st_mode), 'sha256': digest}


def write(path, value):
    with path.open('x') as output:
        json.dump(value, output, indent=2)
        output.write('\n')


def verify_payload(name, directory, prior_manifest, expected_manifest_sha256):
    manifest_bytes = prior_manifest.read_bytes()
    if hashlib.sha256(manifest_bytes).hexdigest() != expected_manifest_sha256:
        raise RuntimeError('Historical peer manifest differs from its independently reviewed identity: ' + name)
    prior = json.loads(manifest_bytes)
    expected = sorted((row for row in prior['inputs'] if row['path'].startswith(name + '/')), key=lambda row: row['path'])
    actual = []
    for path in sorted(directory.rglob('*')):
        entry = {'path': name + '/' + path.relative_to(directory).as_posix()}
        if path.is_symlink():
            entry.update(kind='symlink', target=os.readlink(path))
        elif path.is_file():
            item = record(path)
            entry.update(kind='file', bytes=item['bytes'], mode=oct(item['mode']), sha256=item['sha256'])
        elif path.is_dir():
            continue
        else:
            raise RuntimeError('Unsupported diagnostic peer payload: ' + str(path))
        actual.append(entry)
    if not actual or actual != expected:
        raise RuntimeError('Signed diagnostic peer closure differs from its retained exact manifest: ' + name)
    manifest_record = record(prior_manifest)
    if manifest_record['sha256'] != expected_manifest_sha256:
        raise RuntimeError('Historical peer manifest changed during closure readback: ' + name)
    return {'directory': str(directory), 'records': actual, 'unchanged_payload_reference': manifest_record}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-run', type=Path, required=True)
    parser.add_argument('--staging', type=Path, required=True)
    parser.add_argument('--media-directory', type=Path, required=True)
    parser.add_argument('--expected-controller-sha256', required=True)
    args = parser.parse_args()
    source = args.source_run.resolve(strict=True)
    report_path, frozen_path = source / 'source-results.json', source / 'frozen-inputs.json'
    report, frozen = json.loads(report_path.read_text()), json.loads(frozen_path.read_text())
    completed = json.loads((source / 'controller.json').read_text())
    if (report['result'] != 'PASS' or report['failed'] != 0 or not report['all_inputs_unchanged']
            or report['test_profile'] != 'release' or report['native_execution'] is not False
            or completed['source_matrix_complete'] is not True
            or completed['source_results_sha256'] != record(report_path)['sha256']
            or report['frozen_manifest_sha256'] != record(frozen_path)['sha256']):
        raise RuntimeError('A completed, unchanged release-profile source qualification is required')
    controller = record(source / 'bin/aegis')
    if controller['sha256'] != args.expected_controller_sha256 or controller['sha256'] != report['controller']['sha256']:
        raise RuntimeError('New source controller identity differs from the explicitly selected controller')
    frozen_entries = {row['path']: row for row in frozen['inputs']}
    qualifier = REPO / 'scripts/qualify-source.py'
    if record(qualifier)['sha256'] != frozen_entries['scripts/qualify-source.py']['sha256']:
        raise RuntimeError('Source inventory implementation changed')
    inventory = runpy.run_path(str(qualifier), run_name='aegis_reviewed_inventory_only')
    if inventory['snapshot'](REPO) != frozen['inputs']:
        raise RuntimeError('Current complete source inventory differs from the qualified input set')
    archive = record(source / 'frozen-inputs.tar.gz')
    if archive['sha256'] != frozen['snapshot']['sha256']:
        raise RuntimeError('Frozen source archive changed')
    targets = {entry['target']: entry for entry in report['targets']}
    selected = {
        'native-control': 'control_boundary', 'native-utm': 'native_utm',
        'native-geo-qos-advanced': 'native_geo_qos_advanced',
        'native-geo-management': 'native_geo_management', 'native-dnssec': 'native_dnssec',
        'native-advanced-services': 'native_advanced_services',
        'granular-exporter': 'granular_firewall',
    }
    binaries = {}
    for name, target in selected.items():
        entry = targets['test:' + target]
        preserved = entry['preserved_diagnostic']
        path = Path(preserved['path'])
        item = record(path)
        if (entry['result'] != 'PASS' or item['sha256'] != preserved['sha256']
                or item['bytes'] != preserved['bytes'] or item['mode'] != 0o755
                or entry['profile']['opt_level'] != 's' or entry['profile']['debug_assertions']):
            raise RuntimeError('Fresh release diagnostic identity/profile mismatch: ' + target)
        binaries[name] = {'target': entry['target'], 'profile': entry['profile'],
                          'registered_tests': entry['registered_tests'],
                          'ignored_tests': entry['ignored_tests'], **item}
    peers = {
        'dnssec-engines': verify_payload('dnssec-engines', BASE / 'aegis-tools/dnssec-peers/engines-root',
                                        HISTORICAL / 'aegis-native09-batch-fixture1.manifest.json',
                                        '7ab45a308efdab88fdc66862552c355515e3926deb735c3b3b6fbb2a520c017a'),
        'kea': verify_payload('kea', BASE / 'aegis-tools/dhcp-peers/engines-root',
                             HISTORICAL / 'aegis-native09-advanced-fixture1.manifest.json',
                             '0fe3e5b774e7c51892ab16111e2b65dba978642d204a4d07c0b57f0920442591'),
    }
    csv = record(BASE / 'aegis-inputs/IP2LOCATION-LITE-DB.CSV')
    if csv['sha256'] != CSV_SHA or csv['bytes'] != 13825304:
        raise RuntimeError('Explicitly supplied external CSV identity changed')
    staging = args.staging.absolute()
    staging.mkdir(parents=True, exist_ok=False, mode=0o700)
    with (staging / 'expected-controller.sha256').open('x') as output:
        output.write(controller['sha256'] + '\n')
    qualification = {'scope': 'Fresh source10 release diagnostic mappings for image11; execution remains separate',
                     'source_results': record(report_path), 'frozen_manifest': record(frozen_path),
                     'source_archive': archive, 'controller': controller,
                     'ordinary_source_counts': {key: report[key] for key in ('passed', 'failed', 'ignored')},
                     'host_test_profile': report['test_profile'], 'diagnostics': binaries,
                     'native_execution': False, 'historical_image_passes_inherited': False}
    write(staging / 'SOURCE-QUALIFICATION.json', qualification)
    export_path = staging / 'granular'
    export_command = [binaries['granular-exporter']['path'], '--ignored', '--exact',
                      'export_native_fixture', '--nocapture', '--test-threads=1']
    started = time.monotonic()
    environment = dict(os.environ, AEGIS_GRANULAR_QA_DIR=str(export_path))
    with (staging / 'granular-export.log').open('xb') as log:
        result = subprocess.run(export_command, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=30)
    log_data = (staging / 'granular-export.log').read_bytes()
    if result.returncode != 0 or len(log_data) > 65536 or b'test result: ok. 1 passed; 0 failed;' not in log_data:
        raise RuntimeError('Fresh pure granular compiler export did not pass')
    export = {'command': export_command, 'seconds': round(time.monotonic() - started, 3),
              'result': 'PASS', 'scope': 'Pure compiler output; no native enforcement or host network changes',
              'log': record(staging / 'granular-export.log'),
              'rules': record(export_path / 'granular.nft'),
              'typed_rules': record(export_path / 'granular-rules.json')}
    common = {'expected-controller.sha256': staging / 'expected-controller.sha256',
              'source-qualification.json': staging / 'SOURCE-QUALIFICATION.json'}
    batch = {**common,
             'batch.sh': VALIDATION / 'final-native-batch.sh',
             'control.sh': VALIDATION / 'control-boundary-native-selftest.sh',
             'native-control': Path(binaries['native-control']['path']),
             'granular.sh': VALIDATION / 'granular-native-selftest.sh',
             'granular.nft': export_path / 'granular.nft',
             'native-utm': Path(binaries['native-utm']['path']),
             'geo-qos.sh': VALIDATION / 'geo-qos-native-selftest.sh',
             'native-advanced-alias.sh': REPO / 'tests/native-advanced-alias.sh',
             'native-geo-qos-advanced': Path(binaries['native-geo-qos-advanced']['path']),
             'geo-management.sh': VALIDATION / 'geo-management-native-selftest.sh',
             'native-geo-management': Path(binaries['native-geo-management']['path']),
             'dnssec.sh': VALIDATION / 'dnssec-native-selftest.sh',
             'native-dnssec': Path(binaries['native-dnssec']['path']),
             'dnssec-engines': Path(peers['dnssec-engines']['directory']),
             'capacity.sh': VALIDATION / 'geo-full-database-native-selftest.sh',
             'native-geo-full-database.sh': REPO / 'tests/native-geo-full-database.sh',
             'country-db.csv': Path(csv['path'])}
    advanced = {**common, 'native-advanced-services': Path(binaries['native-advanced-services']['path']),
                'kea': Path(peers['kea']['directory'])}
    for name in ('advanced', 'nts', 'routing', 'dhcp', 'pd', 'ha', 'audit'):
        advanced[name + '.sh'] = VALIDATION / 'advanced-services-native-selftest.sh'
    media = []
    for kind, mapping in (('batch', batch), ('advanced', advanced)):
        output = args.media_directory.absolute() / ('aegis-native11-' + kind + '-fixture1.iso')
        command = [sys.executable, str(VALIDATION / 'build-native-fixture.py'), '--tool-root',
                   str(BASE / 'aegis-tools/debian-root'), '--output', str(output)]
        inputs = []
        for name, path in mapping.items():
            command.extend(['--input', name + '=' + str(path)])
            if path.is_dir():
                payload_file = staging / (name + '-payload.json')
                write(payload_file, peers[name])
                inputs.append({'media_path': name, 'kind': 'signed_diagnostic_peer_tree',
                               'directory': str(path), 'payload': record(payload_file),
                               'entry_count': len(peers[name]['records'])})
            else:
                inputs.append({'media_path': name, **record(path)})
        media.append({'kind': kind, 'builder_argv': command, 'inputs': inputs,
                      'iso_built': False, 'native_execution': False, 'native_result': 'PENDING'})
    if inventory['snapshot'](REPO) != frozen['inputs']:
        raise RuntimeError('Frozen source changed during diagnostic preparation')
    result = {'schema_version': 1, 'result': 'PREPARED_NOT_BUILT',
              'script': record(Path(__file__).resolve()), 'source': qualification,
              'current_frozen_inputs_unchanged': len(frozen['inputs']), 'granular_export': export,
              'builder': record(VALIDATION / 'build-native-fixture.py'), 'media': media,
              'limits': ['Only the pure granular exporter ran; no network tool, native service, guest or ISO builder was executed.',
                         'Fresh preserved release ELFs replace every historical linked Aegis diagnostic in these mappings.',
                         'Peer-tree identity reuse proves unchanged diagnostic package bytes, not product behavior.',
                         'The supplied CSV is an external diagnostic input, not a production image input.',
                         'The image11 controller/root/ISO identity must be bound by the later constructor and actual native reports.',
                         'The exact granular mark-copy selector is the only native_utm case in this batch; proxy owns full UTM/TLS/SSH/coexistence media.']}
    write(staging / 'PREPARATION.json', result)
    print(json.dumps(record(staging / 'PREPARATION.json')))


if __name__ == '__main__':
    main()
