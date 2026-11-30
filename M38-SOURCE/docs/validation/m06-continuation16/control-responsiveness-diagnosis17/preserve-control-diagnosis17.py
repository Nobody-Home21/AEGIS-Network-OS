#!/usr/bin/env python3
"""Additive preservation of completed source17 diagnosis; executes no guest."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
from datetime import datetime, timezone

BASE = Path('/workspace/scratch/b970c68c70bb')
REPO = BASE / 'aegis-checkpoint15/aegis-network-os'
DEST = REPO / 'docs/validation/m06-continuation16/control-responsiveness-diagnosis17'
SOURCE17_SHA = '0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9'
SOURCE18_SHA = '2ee311975902052a2d4d99dc4cd82349cb6e369ccbac601e6725aa967e87ad81'


def identity(path: Path) -> dict:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('Only ordinary public evidence files may be copied: ' + str(path))
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    after = path.lstat()
    signature = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_size, value.st_mtime_ns)
    if signature(before) != signature(after):
        raise RuntimeError('Evidence changed while being read: ' + str(path))
    return {'bytes': before.st_size, 'mode': stat.S_IMODE(before.st_mode), 'sha256': digest}


def write_json(path: Path, value: object) -> None:
    with path.open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def process_inventory() -> list[dict]:
    rows = []
    for directory in Path('/proc').iterdir():
        if not directory.name.isdecimal():
            continue
        try:
            executable = os.readlink(directory / 'exe')
            args = [part.decode('utf8', 'replace') for part in (directory / 'cmdline').read_bytes().split(b'\0') if part]
            matched = [arg for arg in args if arg.endswith(('/run-bound-guest.py', '/native-engine-guest-check.py', '/reproduce', '/qemu-system-x86_64'))]
            if matched or Path(executable).name in {'qemu-system-x86_64', 'reproduce'}:
                state = next(line.split(':', 1)[1].strip() for line in (directory / 'status').read_text().splitlines() if line.startswith('State:'))
                rows.append({'pid': int(directory.name), 'executable': executable, 'matched_paths': matched, 'state': state})
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return rows


def main() -> None:
    sys.dont_write_bytecode = True
    source17 = BASE / 'qualification17'
    frozen_path = source17 / 'frozen-inputs.json'
    assert identity(frozen_path)['sha256'] == SOURCE17_SHA
    frozen = json.loads(frozen_path.read_text())
    archive = source17 / 'frozen-inputs.tar.gz'
    assert identity(archive)['sha256'] == frozen['snapshot']['sha256']
    frozen_rows = {row['path']: row for row in frozen['inputs']}
    before = {}
    copied = []
    extracted = []
    DEST.mkdir(parents=False, exist_ok=False)

    def copy(source: Path, relative: str) -> None:
        if any(part in {'qa12-private', 'signing-key.json'} for part in source.parts):
            raise RuntimeError('Private material is outside the preservation allowlist')
        expected = identity(source)
        before[str(source)] = expected
        target = DEST / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raise RuntimeError('Refusing to overwrite preserved evidence: ' + str(target))
        shutil.copy2(source, target)
        assert identity(target) == expected
        copied.append({'source': str(source), 'preserved': relative, **expected})

    for case, build_name, prefix in [
        ('short', 'control-starvation-repro17', 'control-repro17'),
        ('long', 'control-starvation-long-repro17', 'control-repro17-long'),
    ]:
        for source in sorted((BASE / 'runtime' / build_name).iterdir()):
            if source.name != 'reproduce' and source.is_file():
                copy(source, f'{case}/build/{source.name}')
        for source in sorted((BASE / (prefix + '-inputs')).iterdir()):
            if source.is_file():
                copy(source, f'{case}/inputs/{source.name}')
        for source in sorted((BASE / (prefix + '-media')).iterdir()):
            if source.is_file() and source.name != 'diagnostic.iso':
                copy(source, f'{case}/media/{source.name}')
        for source in sorted((BASE / (prefix + '-guest')).iterdir()):
            if source.is_file():
                copy(source, f'{case}/guest/{source.name}')

    for name in ['frozen-inputs.json', 'source-results.json', 'controller.json', 'release-build.command.json', 'release-build.stdout.log', 'release-build.stderr.log']:
        copy(source17 / name, 'qualification17/' + name)
    copy(BASE / 'engineering12/IMAGE-MANIFEST.json', 'engineering12/IMAGE-MANIFEST.json')
    copy(BASE / 'runtime/post-source17-builds.json', 'engineering12/post-source17-builds.json')
    copy(BASE / 'qa12-preparation-run17/INDEPENDENT-SOURCE-IMAGE-REVIEW.json', 'engineering12/INDEPENDENT-SOURCE-IMAGE-REVIEW.json')
    copy(Path(__file__), 'preserve-control-diagnosis17.py')

    selected = [
        'Cargo.toml', 'Cargo.lock', 'src/main.rs', 'src/control.rs', 'src/server.rs',
        'src/runtime.rs', 'src/maintenance.rs', 'src/frontend.rs', 'tests/native_utm.rs',
        'appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-supervise',
        'appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-monitor',
        'appliance/validation/utm-supervisor-selftest.sh',
        'appliance/validation/build-native-fixture.py',
        'appliance/validation/native-engine-guest-check.py',
        'appliance/validation/boot-check.py',
        'appliance/validation/origin-boot-check.py',
    ]
    with tarfile.open(archive, 'r:gz') as source_archive:
        for name in selected:
            row = frozen_rows[name]
            member = source_archive.getmember(name)
            assert member.isfile() and member.size == row['bytes'] and member.mode == row['mode']
            data = source_archive.extractfile(member).read()
            assert hashlib.sha256(data).hexdigest() == row['sha256']
            target = DEST / 'frozen-source17' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open('xb') as stream:
                stream.write(data)
            target.chmod(row['mode'])
            os.utime(target, ns=(row['mtime_ns'], row['mtime_ns']))
            expected = {key: row[key] for key in ['bytes', 'mode', 'sha256']}
            assert identity(target) == expected
            extracted.append({'archive_member': name, 'preserved': str(target.relative_to(DEST)), **expected})

    external = []
    for relative, purpose in [
        ('runtime/control-starvation-repro17/reproduce', 'completed short diagnosis standalone ELF'),
        ('runtime/control-starvation-long-repro17/reproduce', 'completed long diagnosis standalone ELF'),
        ('control-repro17-media/diagnostic.iso', 'completed short diagnosis readback-verified media'),
        ('control-repro17-long-media/diagnostic.iso', 'completed long diagnosis readback-verified media'),
        ('qualification17/frozen-inputs.tar.gz', 'complete historical frozen source17 snapshot'),
        ('engineering12/aegis-validation-x86_64-bios.iso', 'unchanged qualified engineering12 baseline appliance'),
        ('engineering12-native/utm-supervisor.json', 'original native UTM failure report; not replaced by lab results'),
        ('engineering12-native/utm-supervisor.guest.log', 'original native UTM failure guest log'),
    ]:
        source = BASE / relative
        record = identity(source)
        before[str(source)] = record
        external.append({'path': str(source), 'purpose': purpose, **record})
    write_json(DEST / 'EXTERNAL-INPUTS.json', {
        'schema_version': 1, 'artifacts': external,
        'short_long_binary_media_paths_sent_to_parent_for_durable_input_bundle': True,
        'durable_upload_confirmation_recorded_here': False,
        'no_private_key_or_live_state_included': True,
    })

    source18_manifest = BASE / 'qualification18/frozen-inputs.json'
    assert identity(source18_manifest)['sha256'] == SOURCE18_SHA
    source18 = json.loads(source18_manifest.read_text())
    spec = importlib.util.spec_from_file_location('diagnosis_preservation_source_guard', REPO / 'scripts/qualify-source.py')
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    current = guard.snapshot(REPO)
    assert current == source18['inputs']
    for path, expected in before.items():
        assert identity(Path(path)) == expected, 'Preservation changed an input: ' + path

    write_json(DEST / 'HANDOFF.json', {
        'schema_version': 1,
        'recorded_at_utc': datetime.now(timezone.utc).isoformat(),
        'task': 'preserve completed source17 diagnosis and stop candidate replay',
        'source17_complete_qualification': {'passed': 664, 'failed': 0, 'ignored': 20, 'targets': 40, 'frozen_inputs': 345},
        'source17_unchanged_receipt': 'long/guest/SOURCE17-UNCHANGED-AFTER.json',
        'current_source18_manifest_sha256': SOURCE18_SHA,
        'all345_current_source18_inputs_unchanged_by_preservation': True,
        'source18_qualification_status': 'pending; no source18 PASS claimed',
        'candidate_diagnosis_compiled_by_this_agent': False,
        'candidate_diagnosis_media_created_by_this_agent': False,
        'candidate_guest_or_probe_started_by_this_agent': False,
        'candidate_actions_performed': ['read source18 frozen manifest', 'read prebuild artifact log'],
        'candidate_actions_not_executed': ['copy candidate dependency libraries', 'compile candidate reproducer', 'create candidate diagnosis ISO', 'launch candidate guest', 'execute candidate short or170-second probe loop'],
        'candidate_work_stopped_on_parent_instruction_after_reported_safety_review_rejection': True,
        'no_retry_or_alternative_candidate_execution': True,
        'diagnosis_related_processes_at_handoff': process_inventory(),
        'original_source17_native_ConfirmPolicy_reset_reproduced_by_lab': False,
        'connection_slot_occupancy_measured': False,
        'public_evidence_sources_copied_unchanged': True,
        'historical_source_files_extracted_only_from_verified_source17_archive': True,
        'production_credentials_or_private_QA_key_read_or_copied': False,
        'new_guest_or_test_executed_during_preservation': False,
    })
    write_json(DEST / 'COPY-RECEIPT.json', {
        'schema_version': 1,
        'result': 'PASS',
        'copied_files': copied,
        'extracted_historical_source_files': extracted,
        'source17_archive': {'path': str(archive), **identity(archive)},
        'source17_manifest_sha256': SOURCE17_SHA,
        'all_preservation_inputs_unchanged_after': True,
        'private_material_included': False,
    })
    print(json.dumps({'result': 'PASS', 'directory': str(DEST), 'copied_files': len(copied), 'historical_source_members': len(extracted), 'no_guest_execution': True}))


if __name__ == '__main__':
    main()
