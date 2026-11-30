#!/usr/bin/env python3
"""Independent source-level IPv6 EVE selector and dependency review."""
from pathlib import Path
import difflib
import hashlib
import ipaddress
import json
import shutil
import subprocess
import tempfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
HERE = Path(__file__).resolve().parent
CAPTURE = BASE / 'aegis-ipv6-eve-canonical-fix'
IMAGE = BASE / 'aegis-engineering06-candidate10'
SOURCE = Path('/tmp/aegis-source-candidate9-run3')
TARGET = 'appliance/validation/core-m05-inspection-selftest.sh'


def identity(path):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': digest}


def function(text, name):
    start = text.index(name + '() {\n')
    end = text.index('\n}\n', start) + 3
    return text[start:end]


def main():
    before = (CAPTURE / 'before.sh').read_bytes()
    after = (REPO / TARGET).read_bytes()
    assert hashlib.sha256(before).hexdigest() == \
        '900a4c09dee6581e23553e92bba9fbeea0991de6d5c6d509637dbb5bd306eb92'
    assert hashlib.sha256(after).hexdigest() == \
        '9b263397d1549612cade2e4aab167fadaf4381c0f28a7a6feaa70247a844f8f9'
    assert after == (CAPTURE / 'after.sh').read_bytes()
    old, new = before.decode(), after.decode()
    block = '''        if [ -f "$work/log/eve.json" ]; then
            echo "AEGIS_INSPECTION_EVE_TAIL_BEGIN family=$inspection_family max_bytes=16384"
            "$bb" tail -c 16384 "$work/log/eve.json" || :
            printf '\\nAEGIS_INSPECTION_EVE_TAIL_END\\n'
        fi
'''
    assert new.count(block) == 1
    assert new.replace(block, '').replace(
        '"dest_ip"[[:space:]]*:[[:space:]]*"fd42::2"',
        '"dest_ip"[[:space:]]*:[[:space:]]*"fd42:0::2"') == old
    assert function(old, 'namespace_baseline') == function(new, 'namespace_baseline')
    assert [line for line in old.splitlines() if line.startswith('check ')] == \
        [line for line in new.splitlines() if line.startswith('check ')]
    assert ipaddress.ip_address('fd42:0::2') == ipaddress.ip_address('fd42::2')
    assert str(ipaddress.ip_address('fd42:0::2')) == 'fd42::2'
    original = function(old, 'eve_marker')
    corrected = function(new, 'eve_marker')
    assert corrected == original.replace('"fd42:0::2"', '"fd42::2"')
    base = {'event_type': 'alert', 'src_ip': 'fd42:50::100', 'dest_ip': 'fd42::2',
            'proto': 'TCP', 'alert': {'signature_id': 1000001, 'action': 'allowed'}}
    cases = [
        ('canonical-equivalent-destination', {}, 'ipv6', 1, 0),
        ('original-noncanonical-text', {'dest_ip': 'fd42:0::2'}, 'ipv6', 0, 1),
        ('wrong-source', {'src_ip': 'fd42:50::101'}, 'ipv6', 1, 1),
        ('wrong-destination', {'dest_ip': 'fd42::3'}, 'ipv6', 1, 1),
        ('wrong-protocol', {'proto': 'UDP'}, 'ipv6', 1, 1),
        ('wrong-signature', {'alert': {'signature_id': 1000002}}, 'ipv6', 1, 1),
        ('wrong-action', {'alert': {'action': 'blocked'}}, 'ipv6', 1, 1),
        ('unchanged-ipv4-branch', {'src_ip': '10.20.0.2', 'dest_ip': '192.0.2.2'}, 'ipv4', 0, 0),
    ]
    controls = []
    with tempfile.TemporaryDirectory(prefix='aegis-eve-independent-') as temporary:
        work = Path(temporary)
        (work / 'log').mkdir()
        for name, patch, family, old_exit, new_exit in cases:
            event = json.loads(json.dumps(base))
            event.update({key: value for key, value in patch.items() if key != 'alert'})
            event['alert'].update(patch.get('alert', {}))
            (work / 'log/eve.json').write_text(json.dumps(event) + '\n')
            observations = []
            for label, body, expected in [('before', original, old_exit), ('actual_after', corrected, new_exit)]:
                result = subprocess.run(['/bin/sh', '-c', body + '\neve_marker 1000001 allowed'],
                    env={'PATH': '/usr/bin:/bin', 'inspection_family': family, 'work': str(work)},
                    capture_output=True, timeout=3)
                assert result.returncode == expected and not result.stdout and not result.stderr
                observations.append({'selector': label, 'exit': result.returncode,
                                     'matches': result.returncode == 0})
            controls.append({'case': name, 'synthetic_event': event, 'family': family,
                             'observations': observations})

        # Execute only the extracted cleanup function with inert process stubs.
        # The exact shipped static BusyBox supplies tail; no PID is signalled,
        # namespace command called, service launched, or guest started.
        busybox = BASE / 'aegis-tools/debian-root/usr/bin/busybox'
        inventory = json.loads((IMAGE / 'candidate10-root-inventory.json').read_text())
        assert identity(busybox)['sha256'] == inventory['bin/busybox']['sha256']
        cleanup = function(new, 'cleanup')
        assert cleanup.index('stop_owned "$sensor_pid"') < cleanup.index('AEGIS_INSPECTION_EVE_TAIL_BEGIN')
        seed = b''.join((json.dumps({'diagnostic_synthetic': True, 'index': i}) + '\n').encode()
                        for i in range(1800))
        assert len(seed) > 16384
        capture_controls = []
        for label, present, initial in [('bounded-failure-tail', True, 7),
                                        ('absent-eve-preserves-failure', False, 7),
                                        ('success-does-not-export-eve', True, 0)]:
            path = work / 'log/eve.json'
            if present:
                path.write_bytes(seed)
            elif path.exists():
                path.unlink()
            trace = work / 'stop-order'
            trace.write_text('')
            prefix = 'stop_owned() { printf "stopped\\n" >>"$trace"; return 0; }\n'
            command = prefix + cleanup + f'\n(exit {initial})\ncleanup\n'
            environment = {'PATH': '/usr/bin:/bin', 'work': str(work), 'bb': str(busybox),
                           'trace': str(trace), 'inspection_family': 'ipv6',
                           'client_created': '0', 'remote_created': '0',
                           'sensor_pid': '', 'sensor_exe': '', 'sensor_args': '', 'sensor_start': '',
                           'http_pid': '', 'http_exe': '', 'http_args': '', 'http_start': '',
                           'inspection_complete': '1', 'checks': '32'}
            result = subprocess.run(['/bin/sh', '-c', command], env=environment,
                                    capture_output=True, timeout=3)
            assert result.returncode == initial and trace.read_text() == 'stopped\nstopped\n'
            begin = b'AEGIS_INSPECTION_EVE_TAIL_BEGIN family=ipv6 max_bytes=16384\n'
            end = b'\nAEGIS_INSPECTION_EVE_TAIL_END\n'
            if initial and present:
                assert result.stdout == begin + seed[-16384:] + end
            else:
                assert begin not in result.stdout and b'AEGIS_INSPECTION_EVE_TAIL_END' not in result.stdout
            capture_controls.append({'case': label, 'exit': result.returncode,
                                     'raw_eve_bytes': 16384 if initial and present else 0,
                                     'initial_status_preserved': True,
                                     'process_stubs_called_first': True})

    frozen = json.loads((SOURCE / 'frozen-inputs.json').read_text())
    production = [row for row in frozen['inputs'] if row['path'].startswith(('src/', 'web/', 'config/'))
                  or row['path'] in ['Cargo.toml', 'Cargo.lock']]
    assert len(production) == 46
    for row in production:
        current = identity(REPO / row['path'])
        assert (current['bytes'], current['sha256']) == (row['bytes'], row['sha256'])
    dependency = REPO / 'docs/validation/m06-core-media-path-binding/release-aegis.d'
    assert b'appliance/' not in dependency.read_bytes() and TARGET.encode() not in dependency.read_bytes()
    found_references = []
    for directory, endings in [('src', ('.rs',)), ('web', ('.js', '.css', '.html')),
                               ('tests', ('.rs', '.cjs'))]:
        for path in (REPO / directory).rglob('*'):
            if path.is_file() and path.suffix in endings and Path(TARGET).name.encode() in path.read_bytes():
                found_references.append(str(path.relative_to(REPO)))
    assert not found_references
    for row in inventory.values():
        assert row.get('sha256') not in [hashlib.sha256(before).hexdigest(), hashlib.sha256(after).hexdigest()]
    assert not any('core-m05-inspection-selftest' in path for path in inventory)
    assert not (REPO / 'build.rs').exists()
    mapper = REPO / 'appliance/validation/services-topology-check.py'
    assert "'core-m05-inspection-selftest.sh': HERE / 'core-m05-inspection-selftest.sh'" in mapper.read_text()
    assert "--include='/src/***' --include='/web/***' --exclude='*'" in \
        (REPO / 'appliance/buildroot/package/aegis/aegis.mk').read_text()
    for path in ['appliance/validation/build-initramfs.py', 'appliance/buildroot/board/x86_64/post-build.sh']:
        assert Path(TARGET).name not in (REPO / path).read_text()

    for name in ['before.sh', 'after.sh', 'change.diff', 'original-ipv6-child.log', 'original-core-result.json']:
        data = (CAPTURE / name).read_bytes()
        destination = HERE / name
        if destination.exists():
            assert destination.read_bytes() == data
        else:
            destination.write_bytes(data)
    original_log = (HERE / 'original-ipv6-child.log').read_text()
    assert 'AEGIS_CORE_M05_INSPECTION_FAIL: eve_marker 1000001 allowed' in original_log
    assert 'Verdict: Accepted 33, Dropped 6, Replaced 0' in original_log
    assert 'AEGIS_INSPECTION_EVE_TAIL_BEGIN' not in original_log
    (HERE / 'source-controls.json').write_text(json.dumps(controls, indent=2) + '\n')
    (HERE / 'capture-controls.json').write_text(json.dumps(capture_controls, indent=2) + '\n')
    report = {
        'schema_version': 1, 'result': 'PASS',
        'scope': 'Independent diagnostic-only canonical IPv6 EVE selector correction, synthetic source/capture controls and unchanged runtime dependency binding; not an appliance retry',
        'review_script': identity(Path(__file__).resolve()),
        'before': identity(HERE / 'before.sh'), 'after': identity(HERE / 'after.sh'),
        'exact_delta': 'One EVE destination spelling fd42:0::2 to fd42::2; one bounded16KiB raw EVE failure export block. Reversing precisely those edits reproduces every original byte.',
        'numeric_address_equivalence': True, 'canonical_expected_destination': 'fd42::2',
        'exact_function_synthetic_controls': {'observations': 16, 'passed': 16, 'failed': 0,
                                            'receipt': identity(HERE / 'source-controls.json')},
        'failure_capture_controls': {'cases': 3, 'passed': 3, 'failed': 0,
                                    'maximum_raw_eve_bytes': 16384,
                                    'receipt': identity(HERE / 'capture-controls.json'),
                                    'exact_image_busybox': identity(busybox)},
        'unchanged_namespace_guard_packet_commands_check_calls_and_deadlines': True,
        'expected_native_assertions_unchanged': 32,
        'original_failed_guest': {'result': 'FAIL', 'report': identity(HERE / 'original-core-result.json'),
                                  'ipv6_child_log': identity(HERE / 'original-ipv6-child.log'),
                                  'completed_ipv6_assertions': 25, 'native_eve_json_retained': False,
                                  'engine_packet_observation': {'treated': 39, 'accepted': 33, 'dropped': 6}},
        'cause_scope': 'The literal selector rejects a numerically equivalent canonical address; this is reproduced with explicitly synthetic EVE JSON. Original guest event contents were not exported and are not reconstructed or claimed present.',
        'dependency_binding': {'production_inputs_verified_unchanged': len(production),
                               'production_inputs': production,
                               'release_dep_info': identity(dependency),
                               'compiled_or_ui_reference_found': False,
                               'runtime_inventory_path_or_complete_byte_match_found': False,
                               'runtime_inventory': identity(IMAGE / 'candidate10-root-inventory.json'),
                               'external_diagnostic_mapper': identity(mapper),
                               'buildroot_local_source_allowlist': identity(REPO / 'appliance/buildroot/package/aegis/aegis.mk'),
                               'engineering_copy_recipe': identity(REPO / 'appliance/validation/build-initramfs.py'),
                               'buildroot_post_build_copy_recipe': identity(REPO / 'appliance/buildroot/board/x86_64/post-build.sh')},
        'unchanged_image': {name: identity(IMAGE / name) for name in [
            'IMAGE-MANIFEST.json', 'aegis-validation-x86_64-bios.iso', 'rootfs.squashfs', 'vmlinuz']},
        'unchanged_controller': identity(SOURCE / 'bin/aegis'),
        'native_retry': 'PENDING; new diagnostic medium/harness identity required, unchanged image10/controller',
        'source_591_dom218_and_original_python_receipts_rewritten': False,
        'native_guest_run_by_this_review': False, 'host_network_mutated': False,
        'limits': ['Synthetic JSON controls do not replace actual sensor EVE evidence.',
                   'The original failed core aggregate stays failed.',
                   'The source distribution/checkpoint hashes change because the diagnostic script changes, while compiled Rust/UI and runtime image bytes do not.',
                   'The next native failure path now retains a bounded raw EVE tail after the owned sensor stops.'],
    }
    (HERE / 'RESULTS.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': 'PASS', 'source_controls': 16, 'capture_controls': 3,
                      'receipt': identity(HERE / 'RESULTS.json')}))


if __name__ == '__main__':
    main()
