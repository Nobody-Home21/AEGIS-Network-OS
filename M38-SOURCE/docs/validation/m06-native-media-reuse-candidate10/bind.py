#!/usr/bin/env python3
"""Bind existing immutable diagnostic media to image10 without executing them."""
from pathlib import Path
import hashlib
import json
import stat
import tarfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
SOURCE = Path('/tmp/aegis-source-candidate9-run3')
RETAINED = BASE / 'aegis-validation-resumed/m06-source-candidate9-run2/diagnostics'
IMAGE = BASE / 'aegis-engineering06-candidate10'
MEDIA = BASE / 'aegis-engineering06-candidate9'
STAGING = Path('/tmp/aegis-native09-fixture-inputs')
HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': digest}


def main():
    frozen = json.loads((SOURCE / 'frozen-inputs.json').read_text())
    source = json.loads((SOURCE / 'source-results.json').read_text())
    supplement = json.loads((IMAGE / 'SUPPLEMENTARY-INPUTS.json').read_text())
    image = json.loads((IMAGE / 'IMAGE-MANIFEST.json').read_text())
    frozen_hash = identity(SOURCE / 'frozen-inputs.json')['sha256']
    assert frozen_hash == '3cb14d8d160584ac94774605cd3ed6ffffc58374fc4ce8e7fb91c25692d54a7c'
    assert source['result'] == 'PASS' and source['passed'] == 591
    assert source['failed'] == 0 and source['ignored'] == 20 and source['all_inputs_unchanged']
    assert source['frozen_manifest_sha256'] == frozen_hash
    assert supplement['base_frozen_manifest_sha256'] == frozen_hash
    controller = identity(SOURCE / 'bin/aegis')
    assert controller['sha256'] == image['controller_sha256'] == \
        'aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b'
    indexed = {row['path']: row for row in frozen['inputs']}
    new_indexed = {row['path']: row for row in supplement['inputs']}
    production = [row for row in frozen['inputs'] if row['path'].startswith(('src/', 'web/', 'config/'))
                  or row['path'] in ['Cargo.toml', 'Cargo.lock']]
    assert len(production) == 46
    for row in production:
        current = identity(REPO / row['path'])
        assert (current['bytes'], current['sha256']) == (row['bytes'], row['sha256'])
        assert new_indexed[row['path']]['sha256'] == row['sha256']
    provenance = json.loads((STAGING / 'SOURCE-QUALIFICATION.json').read_text())
    assert provenance['controller_sha256'] == controller['sha256']
    assert provenance['source_results_sha256'] == identity(SOURCE / 'source-results.json')['sha256']
    assert provenance['frozen_manifest_sha256'] == frozen_hash
    expected = (STAGING / 'expected-controller.sha256').read_bytes()
    assert expected == (controller['sha256'] + '\n').encode()
    targets = {row['target']: row for row in source['targets']}
    diagnostics = {
        'native-control': 'control_boundary', 'native-utm': 'native_utm',
        'native-geo-qos-advanced': 'native_geo_qos_advanced',
        'native-geo-management': 'native_geo_management', 'native-dnssec': 'native_dnssec',
        'native-advanced-services': 'native_advanced_services',
    }
    source_files = {
        'batch.sh': 'appliance/validation/final-native-batch.sh',
        'control.sh': 'appliance/validation/control-boundary-native-selftest.sh',
        'granular.sh': 'appliance/validation/granular-native-selftest.sh',
        'geo-qos.sh': 'appliance/validation/geo-qos-native-selftest.sh',
        'native-advanced-alias.sh': 'tests/native-advanced-alias.sh',
        'geo-management.sh': 'appliance/validation/geo-management-native-selftest.sh',
        'dnssec.sh': 'appliance/validation/dnssec-native-selftest.sh',
        'capacity.sh': 'appliance/validation/geo-full-database-native-selftest.sh',
        'native-geo-full-database.sh': 'tests/native-geo-full-database.sh',
        **{name + '.sh': 'appliance/validation/advanced-services-native-selftest.sh'
           for name in ['advanced', 'nts', 'routing', 'dhcp', 'pd', 'ha', 'audit']},
    }
    extras = {
        'expected-controller.sha256': STAGING / 'expected-controller.sha256',
        'source-qualification.json': STAGING / 'SOURCE-QUALIFICATION.json',
        'granular.nft': STAGING / 'granular/granular.nft',
        'country-db.csv': BASE / 'aegis-inputs/IP2LOCATION-LITE-DB.CSV',
    }
    media_rows = []
    for label in ['batch', 'advanced']:
        name = 'aegis-native09-' + label + '-fixture1'
        manifest_path = MEDIA / (name + '.manifest.json')
        manifest = json.loads(manifest_path.read_text())
        medium = identity(MEDIA / (name + '.iso'))
        assert (medium['bytes'], medium['sha256']) == (manifest['iso_bytes'], manifest['iso_sha256'])
        assert manifest['builder_sha256'] == indexed['appliance/validation/build-native-fixture.py']['sha256']
        assert identity(REPO / 'appliance/validation/build-native-fixture.py')['sha256'] == manifest['builder_sha256']
        checked = []
        for item in manifest['inputs']:
            path = item['path']
            if '/' in path:
                continue  # signed diagnostic peer closure remains bound by the whole immutable ISO/manifest
            if path in diagnostics:
                target = diagnostics[path]
                preserved = targets['test:' + target]['preserved_diagnostic']
                actual = identity(RETAINED / ('test-' + target))
                assert stat.S_IMODE(Path(actual['path']).stat().st_mode) == int(item['mode'], 8)
                assert (actual['bytes'], actual['sha256']) == (item['bytes'], item['sha256'])
                assert (actual['bytes'], actual['sha256']) == (preserved['bytes'], preserved['sha256'])
                checked.append({'media_path': path, 'target': 'test:' + target,
                                'profile': targets['test:' + target]['profile'],
                                'retained_executable': actual, 'mode': item['mode']})
            elif path in source_files:
                src = source_files[path]
                actual = identity(REPO / src)
                assert (actual['bytes'], actual['sha256']) == (item['bytes'], item['sha256'])
                assert actual['sha256'] == indexed[src]['sha256']
                checked.append({'media_path': path, 'frozen_source_path': src, **actual,
                                'unchanged_from_source_run3': True})
            else:
                assert path in extras, path
                actual = identity(extras[path])
                assert (actual['bytes'], actual['sha256']) == (item['bytes'], item['sha256'])
                checked.append({'media_path': path, **actual})
        media_rows.append({'kind': label, 'medium': medium, 'manifest': identity(manifest_path),
                           'manifest_input_count': len(manifest['inputs']),
                           'reviewed_top_level_mapping': checked,
                           'native_result': 'PENDING', 'new_native_execution': False})

    with tarfile.open(SOURCE / 'frozen-inputs.tar.gz') as archive:
        names = [name for name in archive.getnames() if name.endswith('tests/native_utm.rs')]
        assert len(names) == 1
        old_utm = archive.extractfile(names[0]).read()
    assert sha(old_utm) == indexed['tests/native_utm.rs']['sha256']
    current_utm = (REPO / 'tests/native_utm.rs').read_bytes()
    marker = b'fn geo_origin_counter()'
    old_prefix, _ = old_utm.split(marker, 1)
    current_prefix, _ = current_utm.split(marker, 1)
    assert old_prefix == current_prefix
    start = old_utm.index(b'fn guest_granular_mark_copy_gate()')
    end = old_utm.index(b'\nfn latest(', start)
    selected = old_utm[start:end]
    assert selected in current_utm
    batch = (REPO / source_files['batch.sh']).read_text()
    assert 'guest_granular_mark_copy_gate --exact --ignored --nocapture --test-threads=1' in batch
    assert 'guest_utm_tls_antivirus_redis_gate' not in batch and 'guest_utm_tls_identity_gate' not in batch
    advanced = (REPO / 'tests/native_advanced_services.rs').read_bytes()
    assert sha(advanced) == indexed['tests/native_advanced_services.rs']['sha256']
    result = {
        'schema_version': 1, 'result': 'PASS',
        'scope': 'Read-only reuse eligibility and identity binding for unchanged seven-component batch and Advanced diagnostic media on engineering image10; no native pass asserted',
        'review_script': identity(Path(__file__).resolve()),
        'source': {'frozen_manifest': identity(SOURCE / 'frozen-inputs.json'),
                   'source_results': identity(SOURCE / 'source-results.json'),
                   'source_archive': identity(SOURCE / 'frozen-inputs.tar.gz'),
                   'ordinary_checks': {'passed': 591, 'failed': 0, 'ignored': 20},
                   'original_receipts_unchanged': True},
        'exact_controller': controller,
        'current_image': {name: identity(IMAGE / name) for name in [
            'IMAGE-MANIFEST.json', 'aegis-validation-x86_64-bios.iso', 'rootfs.squashfs',
            'vmlinuz', 'SUPPLEMENTARY-INPUTS.json', 'PACKAGED-ROOT-DELTA.json']},
        'production_inputs_unchanged_count': len(production),
        'production_inputs_unchanged': production,
        'image_delta': 'Only usr/sbin/bridge added to image9 root; its parent directory encoded size changes. Exact controller, kernel, Squid and all other root bytes are unchanged.',
        'media': media_rows,
        'composition_script': identity(BASE / 'aegis-tools/build-final-native09-media.py'),
        'provenance_mapping': identity(STAGING / 'SOURCE-QUALIFICATION.json'),
        'granular_export_provenance': identity(STAGING / 'INPUT-REUSE.json'),
        'original_diagnostic_restoration': identity(REPO / 'docs/validation/m06-native-case-coverage/artifacts/REDUNDANT-DIAGNOSTIC-RESTORATION.json'),
        'batch_native_utm_scope': {
            'selected_case': 'guest_granular_mark_copy_gate', 'filter': '--exact --ignored',
            'selected_case_bytes': len(selected), 'selected_case_sha256': sha(selected),
            'unchanged_prefix_bytes': len(old_prefix), 'unchanged_prefix_sha256': sha(old_prefix),
            'includes_all_helpers_before_selected_case': True,
            'superseded_geo_proxy_case_selected': False,
            'reason_old_elf_retained': 'Only the separate Geo-dependent full UTM/coexistence selectors changed. The batch invokes the unchanged granular mark-copy case with an exact filter; all linked production sources remain identical.',
        },
        'advanced_scope': {'case': 'guest_operational_services_peer_gate',
                           'default_full_sequence_entrypoint': 'advanced.sh',
                           'source_bytes': len(advanced), 'source_sha256': sha(advanced),
                           'source_unchanged': True,
                           'selectors_do_not_replace_full_sequence': True},
        'limits': [
            'A candidate9 directory/filename is an artifact locator, not the appliance identity. Every subsequent actual report must bind image10 ISO/root and its unchanged exact controller.',
            'Whole media hashes are reverified against their retained composition manifests; no medium is rebuilt or mounted by this review.',
            'Signed Kea/BIND diagnostic peer payloads are bound by the unchanged complete medium/manifests; they are not production services or release-image contents.',
            'All not-yet-executed batch and Advanced native cases remain PENDING. Original source/DOM/Python receipts and earlier image failures remain unchanged historical facts.',
            'UTM full-pipeline and coexistence retries use their separately bound release-profile R2 executables; this binding does not substitute the old debug whole-file UTM case for those retries.',
        ],
    }
    (HERE / 'RESULTS.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'result': result['result'], 'native_execution': False,
                      'receipt': identity(HERE / 'RESULTS.json')}))


if __name__ == '__main__':
    main()
