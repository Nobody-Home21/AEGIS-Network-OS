#!/usr/bin/env python3
"""Build image11 only from a new, completely matching qualified source snapshot.

The default is a nonexecuting plan. There are no source-delta allowances.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
PREVIOUS = BASE / 'aegis-engineering06-candidate10'
TOOLS = BASE / 'aegis-tools/debian-root'
KERNEL = BASE / 'aegis-kernel06/completed-r4'
SQUID = Path('/tmp/aegis-squid-native-build-san2')
RELEASE_OVERRIDE = REPO / 'docs/validation/m06-engineering-release-isolation/release-engineering11.json'
RELEASE_OVERRIDE_SHA256 = 'ae534d73ab998b437f87b89709b631572bf8cea700adefe21bbac8b6b7db4b7f'
PREVIOUS_MANIFEST = 'bcb549cf3150fce59f6368cd114664ae1e2253f2e3e89a2bf9b4d3d19d0ef84a'
FOUNDATION = {
    KERNEL / 'BUILD-MANIFEST.json': '3b23459c0c57d329cd7e9776e4fd95ae9174e33de190563bab36943864cd883c',
    KERNEL / 'vmlinuz': '81374e4d29b8a1c500fa8cd6c191fdf3f4a4d7aea849ff0e2ec1db064af1e675',
    BASE / 'aegis-tools/engine-package-provenance.json': 'aa2f96a67b45acdfc8f9d119cd807d26af818b10a9cb91e42f1bf72bad68c815',
    BASE / 'aegis-tools/ssh-native/engine-package-provenance.json': '980d5743f6c7b57807dac464b24cf5d140380b3808614f4abb9130b25908d33d',
    SQUID / 'utm-squid-override.json': 'dd2bfd554348fa39cc0bcb3c704cb4c1e0d4e77984c201dc2fffd8c890538782',
}
BRIDGE_SHA256 = '34f7420a2b3f83983099e327fe7940fc2ed1ed3cd8b3c72f81d2052272b34257'


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def identity(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('An ordinary input file is required: ' + str(path))
    value = {'bytes': before.st_size, 'sha256': digest(path)}
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise RuntimeError('Input changed while being read: ' + str(path))
    return value


def write_json(path, value):
    with path.open('x') as destination:
        json.dump(value, destination, indent=2)
        destination.write('\n')
        destination.flush()
        os.fsync(destination.fileno())


def verify_release_override():
    record = identity(RELEASE_OVERRIDE)
    if record != {'bytes': 206, 'sha256': RELEASE_OVERRIDE_SHA256}:
        raise RuntimeError('Engineering11 public release override bytes changed')
    expected = {'schema_version': 1, 'product': 'aegis-network-os', 'architecture': 'x86_64',
                'compatibility': 'aegis-x86_64-grub-v1', 'version': '0.6.0-engineering11',
                'sequence': 600, 'state_schema': 4}
    if json.loads(RELEASE_OVERRIDE.read_text()) != expected:
        raise RuntimeError('Engineering11 public release semantics changed')
    return {'source': str(RELEASE_OVERRIDE), **record, 'release': expected,
            'reason': 'Distinguish this engineering image from older0.6 media before persistent state is mounted',
            'is_controller_or_root_hash': False}


def frozen_rows(manifest):
    rows = manifest.get('inputs')
    if not isinstance(rows, list) or not rows:
        raise RuntimeError('A nonempty complete frozen source manifest is required')
    names = set()
    for row in rows:
        name = row.get('path')
        if (not isinstance(name, str) or not name or Path(name).is_absolute()
                or '..' in Path(name).parts or name in names):
            raise RuntimeError('Invalid or duplicate frozen input path')
        names.add(name)
    if not {'Cargo.toml', 'Cargo.lock', 'src/main.rs', 'scripts/qualify-source.py'} <= names:
        raise RuntimeError('Frozen input inventory omits required source bindings')
    return rows


def verify_frozen(rows):
    # Verify the enumerator itself before using its exact frozen input scope.
    for row in rows:
        source = REPO / row['path']
        actual = identity(source)
        info = source.lstat()
        if (actual['bytes'] != row['bytes'] or actual['sha256'] != row['sha256']
                or stat.S_IMODE(info.st_mode) != row['mode'] or info.st_mtime_ns != row['mtime_ns']):
            raise RuntimeError('Frozen source input changed: ' + row['path'])
    spec = importlib.util.spec_from_file_location('image11_frozen_source_scope', REPO / 'scripts/qualify-source.py')
    module = importlib.util.module_from_spec(spec)
    old_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = old_bytecode
    current_names = {path.relative_to(REPO).as_posix() for path in module.input_paths(REPO)}
    if current_names != {row['path'] for row in rows}:
        raise RuntimeError('Current source inventory contains added or missing inputs')


def verify_source(source, expected_manifest, expected_controller):
    if identity(source / 'frozen-inputs.json')['sha256'] != expected_manifest:
        raise RuntimeError('Source manifest identity changed')
    frozen = json.loads((source / 'frozen-inputs.json').read_text())
    if frozen.get('repository') != str(REPO):
        raise RuntimeError('Frozen repository path differs from the actual build source')
    rows = frozen_rows(frozen)
    verify_frozen(rows)
    archive = identity(source / 'frozen-inputs.tar.gz')
    if any(archive[key] != frozen['snapshot'][key] for key in ('bytes', 'sha256')):
        raise RuntimeError('Exact source archive differs from the frozen manifest')
    controller = source / 'bin/aegis'
    if identity(controller)['sha256'] != expected_controller:
        raise RuntimeError('Preserved optimized controller identity changed')
    bound = json.loads((source / 'controller.json').read_text())
    results = json.loads((source / 'source-results.json').read_text())
    if (bound.get('frozen_manifest_sha256') != expected_manifest
            or bound.get('controller', {}).get('sha256') != expected_controller
            or bound.get('source_matrix_complete') is not True
            or bound.get('source_results_sha256') != digest(source / 'source-results.json')
            or results.get('result') != 'PASS' or results.get('all_inputs_unchanged') is not True
            or results.get('final_changed_paths') != []
            or results.get('frozen_manifest_sha256') != expected_manifest
            or results.get('controller', {}).get('sha256') != expected_controller
            or results.get('test_profile') != 'release'):
        raise RuntimeError('A completed matching release-profile source matrix is required')
    return frozen, rows, results


def verify_foundation():
    if identity(PREVIOUS / 'IMAGE-MANIFEST.json')['sha256'] != PREVIOUS_MANIFEST:
        raise RuntimeError('Previous image composition receipt changed')
    prior = json.loads((PREVIOUS / 'IMAGE-MANIFEST.json').read_text())
    for name in ('BUILD-INPUTS.json', 'BUILD-INVOCATION.json', 'candidate10-root-inventory.json',
                 'rootfs.squashfs', 'vmlinuz'):
        if identity(PREVIOUS / name) != prior['files'][name]:
            raise RuntimeError('Previous actual image input changed: ' + name)
    for path, expected in FOUNDATION.items():
        if identity(path)['sha256'] != expected:
            raise RuntimeError('Unchanged native foundation identity changed: ' + str(path))
    verify_release_override()
    return prior


def build_commands(source, output):
    return [
        [sys.executable, str(REPO / 'appliance/validation/build-initramfs.py'),
         '--deb-root', str(TOOLS), '--kernel-version', '6.12.117-aegis06.1',
         '--kernel-image', str(KERNEL / 'vmlinuz'),
         '--module-root', str(KERNEL / 'modules/lib/modules/6.12.117-aegis06.1'),
         '--kernel-provenance', str(KERNEL / 'BUILD-MANIFEST.json'),
         '--binary', str(source / 'bin/aegis'), '--suricata',
         '--release-identity', str(RELEASE_OVERRIDE),
         '--engine-root', str(BASE / 'aegis-tools/engines-root'),
         '--engine-provenance', str(BASE / 'aegis-tools/engine-package-provenance.json'),
         '--engine-source-origins', str(REPO / 'appliance/validation/native-engine-source-origins.json'),
         '--squid-override-root', str(SQUID / 'override-root'),
         '--squid-override-manifest', str(SQUID / 'utm-squid-override.json'),
         '--ssh-engine-root', str(BASE / 'aegis-tools/ssh-native/engines-root'),
         '--ssh-engine-provenance', str(BASE / 'aegis-tools/ssh-native/engine-package-provenance.json'),
         '--output', str(output)],
        ['bash', str(REPO / 'appliance/validation/build-iso.sh'), str(TOOLS), str(output)],
    ]


def root_inventory(image, label, output, environment):
    tool = str(TOOLS / 'usr/bin/unsquashfs')
    listing = subprocess.run([tool, '-lln', '-full', '-UTC', str(image)], env=environment,
                             capture_output=True, timeout=60, check=True)
    (output / (label + '-root-metadata.txt')).write_bytes(listing.stdout)
    entries = {}
    for line in listing.stdout.decode().splitlines():
        if 'squashfs-root' not in line:
            continue
        before, name = line.split('squashfs-root', 1)
        metadata = before.split()
        if len(metadata) not in (5, 6):
            raise RuntimeError('Unexpected SquashFS metadata row')
        path, sep, link = name.partition(' -> ')
        path = path.lstrip('/')
        if path in entries:
            raise RuntimeError('Duplicate actual packaged path')
        entries[path] = {'mode': metadata[0], 'owner': metadata[1],
                         'size_or_device': ' '.join(metadata[2:-2]), 'timestamp': ' '.join(metadata[-2:]),
                         **({'target': link} if sep else {})}
    if not entries or '' not in entries:
        raise RuntimeError('Packaged root inventory is empty')
    specials = {path for path, row in entries.items() if row['mode'][0] not in '-dl'}
    if specials != {'dev/console', 'dev/null'}:
        raise RuntimeError('Unexpected special inode requires explicit extraction review')
    with tempfile.TemporaryDirectory(prefix='aegis-image11-root-inventory-') as temporary:
        destination = Path(temporary) / 'root'
        command = [tool, '-strict-errors', '-no-xattrs', '-no-progress', '-processors', '1',
                   '-data-queue', '16', '-frag-queue', '16', '-dest', str(destination),
                   '-excludes', str(image), 'dev/console', 'dev/null']
        result = subprocess.run(command, env=environment, capture_output=True, timeout=120, check=True)
        (output / (label + '-root-readback.log')).write_bytes(result.stdout + result.stderr)
        extracted = {'': destination}
        extracted.update({path.relative_to(destination).as_posix(): path for path in destination.rglob('*')})
        if set(extracted) != set(entries) - specials:
            raise RuntimeError('Readback paths differ from the complete metadata inventory')
        for name, path in extracted.items():
            row, info = entries[name], path.lstat()
            if stat.filemode(info.st_mode) != row['mode']:
                raise RuntimeError('Extracted mode differs: ' + name)
            if stat.S_ISREG(info.st_mode):
                if info.st_size != int(row['size_or_device']):
                    raise RuntimeError('Extracted size differs: ' + name)
                row['sha256'], row['links'] = digest(path), info.st_nlink
            elif stat.S_ISLNK(info.st_mode) and os.readlink(path) != row['target']:
                raise RuntimeError('Extracted symlink differs: ' + name)
    write_json(output / (label + '-root-inventory.json'), entries)
    return entries


def compare_roots(previous, current, expected_controller, expected_init, expected_release):
    added, removed = sorted(set(current) - set(previous)), sorted(set(previous) - set(current))
    changed = [{'path': path, 'before': previous[path], 'after': current[path]}
               for path in sorted(set(previous) & set(current)) if previous[path] != current[path]]
    expected_paths = ['etc/aegis/release.json', 'etc/init.d/S40aegis', 'usr/bin/aegis']
    expected_only = not added and not removed and [item['path'] for item in changed] == expected_paths
    for name in ('', 'etc', 'etc/aegis', 'etc/init.d', 'usr', 'usr/bin'):
        row = current[name]
        if row['mode'] != 'drwxr-xr-x' or row['owner'] != '0/0':
            raise RuntimeError('Unsafe immutable controller ancestry: ' + name)
    controller = current['usr/bin/aegis']
    if (controller['sha256'] != expected_controller or controller['owner'] != '0/0'
            or controller['mode'] != '-rwxr-xr-x'):
        raise RuntimeError('Packaged controller identity or authority is incorrect')
    init = current['etc/init.d/S40aegis']
    if (init['sha256'] != expected_init or init['owner'] != '0/0'
            or init['mode'] != '-rwxr-xr-x'):
        raise RuntimeError('Packaged family-service launcher identity or authority is incorrect')
    release = current['etc/aegis/release.json']
    if (release['sha256'] != expected_release or release['owner'] != '0/0'
            or release['mode'] != '-rw-r--r--' or release['size_or_device'] != '206'):
        raise RuntimeError('Packaged engineering release identity or authority is incorrect')
    bridge = current['usr/sbin/bridge']
    if bridge['sha256'] != BRIDGE_SHA256 or bridge['owner'] != '0/0' or bridge['mode'] != '-rwxr-xr-x':
        raise RuntimeError('Signed bridge closure changed')
    return {'added': added, 'removed': removed, 'changed': changed,
            'previous_entries': len(previous), 'current_entries': len(current),
            'expected_changed_paths': expected_paths,
            'expected_sha256': {'usr/bin/aegis': expected_controller,
                                'etc/init.d/S40aegis': expected_init,
                                'etc/aegis/release.json': expected_release},
            'only_expected_runtime_files_changed': expected_only}


def verify_bootstrap_pin(output):
    builder = REPO / 'appliance/validation/build-squashfs-root.py'
    spec = importlib.util.spec_from_file_location('engineering11_bootstrap_readback', builder)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    archive = output / 'aegis-validation-initramfs.cpio.gz'
    archive_identity = identity(archive)
    records = module.load_records(archive, archive_identity['sha256'])
    root_identity = identity(output / 'rootfs.squashfs')
    pin = records.get('etc/aegis/rootfs.sha256')
    if (pin is None or pin['data'] != (root_identity['sha256'] + '\n').encode()
            or pin['fields'][1] != stat.S_IFREG | 0o644 or pin['fields'][2:4] != [0, 0]
            or 'etc/aegis/release.json' in records):
        raise RuntimeError('Bootstrap does not pin exactly the new protected root')
    return {'scope': 'Actual hash-bound bootstrap archive readback; release identity lives inside the pinned SquashFS root',
            'parser_sha256': digest(builder), 'bootstrap': archive_identity, 'rootfs': root_identity,
            'pin_path': 'etc/aegis/rootfs.sha256', 'pin_bytes': 65,
            'pin_uid': 0, 'pin_gid': 0, 'pin_mode': '0644',
            'release_in_bootstrap': False, 'result': 'PASS'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    for value in (args.source_manifest_sha256, args.controller_sha256):
        if re.fullmatch(r'[0-9a-f]{64}', value) is None:
            parser.error('Expected input identities must be exactly 64 lowercase hexadecimal characters')
    source, output = args.source_dir.resolve(), args.output.resolve()
    if output == REPO or REPO in output.parents or output == source or source in output.parents:
        parser.error('Build output must be a fresh directory outside the repository and source qualification')
    commands = build_commands(source, output)
    if not args.execute and not args.check_only:
        print(json.dumps({'mode': 'plan_only', 'commands_executed': False,
                          'source_delta_allowances': [], 'requires_complete_release_profile_source_gate': True,
                          'explicit_engineering_release_override_sha256': RELEASE_OVERRIDE_SHA256,
                          'commands': commands, 'runtime_qualified': False}, indent=2))
        return 0
    if args.output.exists() or args.output.is_symlink() or output.exists() or output.is_symlink():
        raise RuntimeError('A new image11 output directory is required')
    frozen, rows, source_result = verify_source(source, args.source_manifest_sha256, args.controller_sha256)
    previous = verify_foundation()
    if args.check_only:
        print(json.dumps({'mode': 'read_only_input_check', 'result': 'PASS',
                          'frozen_inputs': len(rows), 'controller_sha256': args.controller_sha256,
                          'source_delta_allowances': [], 'builder_executed': False}))
        return 0
    output.mkdir(mode=0o755)
    release_override = verify_release_override()
    shutil.copyfile(RELEASE_OVERRIDE, output / 'ENGINEERING-RELEASE.json')
    if identity(output / 'ENGINEERING-RELEASE.json') != identity(RELEASE_OVERRIDE):
        raise RuntimeError('Engineering release evidence copy differs')
    captured = {}
    old_build = json.loads((PREVIOUS / 'BUILD-INPUTS.json').read_text())
    names = {row['path'] for row in rows}
    for name in sorted(old_build['source_files_sha256']):
        if name not in names:
            raise RuntimeError('A build source is missing from the new freeze: ' + name)
        target = output / 'build-sources' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, target)
        captured[name] = digest(target)
        if captured[name] != digest(REPO / name):
            raise RuntimeError('Build source copy differs')
    for original, name in [('frozen-inputs.json', 'SOURCE-INPUTS.json'),
                           ('controller.json', 'CONTROLLER-INPUT.json'),
                           ('source-results.json', 'SOURCE-RESULTS.json')]:
        shutil.copyfile(source / original, output / name)
        if digest(source / original) != digest(output / name):
            raise RuntimeError('Source qualification receipt copy differs')
    write_json(output / 'BUILD-INPUTS.json', {
        'scope': 'Fresh controller10 source qualification; no inherited source-delta allowances',
        'source_files_sha256': captured, 'frozen_source_manifest_sha256': args.source_manifest_sha256,
        'all_frozen_inputs_verified_before_build': len(rows), 'controller_sha256': args.controller_sha256,
        'source_delta_allowances': [], 'source_test_profile': source_result['test_profile']})
    write_json(output / 'BUILD-INVOCATION.json', {'commands': commands,
        'orchestrator_sha256': digest(Path(__file__).resolve()),
        'native_squid_manifest_sha256': FOUNDATION[SQUID / 'utm-squid-override.json'],
        'engineering_release_override': release_override,
        'runtime_qualified': False})
    started = time.monotonic()
    for phase, command in zip(('root', 'iso'), commands):
        print('Building image11 ' + phase, flush=True)
        with (output / (phase + '-build.log')).open('xb') as log:
            subprocess.run(command, cwd=REPO, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=900)
        verify_frozen(rows)
        verify_release_override()
        if digest(source / 'bin/aegis') != args.controller_sha256:
            raise RuntimeError('Controller changed during image construction')
    environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC',
                   'LD_LIBRARY_PATH': str(TOOLS / 'usr/lib/x86_64-linux-gnu')}
    old_inventory = root_inventory(PREVIOUS / 'rootfs.squashfs', 'candidate10', output, environment)
    saved_inventory = json.loads((PREVIOUS / 'candidate10-root-inventory.json').read_text())
    if old_inventory != saved_inventory:
        raise RuntimeError('Reconstructed image10 inventory differs from its preserved receipt')
    new_inventory = root_inventory(output / 'rootfs.squashfs', 'candidate11', output, environment)
    init_source = 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis'
    expected_init = next(row['sha256'] for row in rows if row['path'] == init_source)
    delta = compare_roots(old_inventory, new_inventory, args.controller_sha256, expected_init,
                          RELEASE_OVERRIDE_SHA256)
    write_json(output / 'PACKAGED-ROOT-DELTA.json', {
        'scope': 'Full actual SquashFS inode metadata and regular-byte readback',
        'previous_image_manifest_sha256': PREVIOUS_MANIFEST,
        'previous_root_sha256': digest(PREVIOUS / 'rootfs.squashfs'),
        'new_root_sha256': digest(output / 'rootfs.squashfs'), **delta})
    if not delta['only_expected_runtime_files_changed']:
        raise RuntimeError('Actual packaged change exceeds the exact controller, family-service launcher and public engineering release replacements; review retained full delta')
    if (identity(output / 'root/usr/bin/aegis')['sha256'] != args.controller_sha256
            or identity(output / 'root/etc/aegis/release.json')['sha256'] != RELEASE_OVERRIDE_SHA256
            or digest(output / 'vmlinuz') != FOUNDATION[KERNEL / 'vmlinuz']):
        raise RuntimeError('Expanded controller or packaged kernel changed')
    write_json(output / 'BOOTSTRAP-PIN-READBACK.json', verify_bootstrap_pin(output))
    verify_source(source, args.source_manifest_sha256, args.controller_sha256)
    verify_foundation()
    paths = ['aegis-validation-x86_64-bios.iso', 'vmlinuz', 'aegis-validation-initramfs.cpio.gz',
             'rootfs.squashfs', 'BUILD-MANIFEST.json', 'BUILD-INPUTS.json', 'BUILD-INVOCATION.json',
             'SOURCE-INPUTS.json', 'CONTROLLER-INPUT.json', 'SOURCE-RESULTS.json',
             'ENGINEERING-RELEASE.json',
             'BOOTSTRAP-PIN-READBACK.json',
             'immutable-root/BUILD-MANIFEST.json', 'PACKAGED-ROOT-DELTA.json',
             'candidate10-root-inventory.json', 'candidate11-root-inventory.json']
    report = {'schema_version': 4, 'kind': 'aegis-0.6-engineering-candidate11-image-composition',
        'scope': 'Fresh qualified controller and family-service launcher with explicit engineering release identity, unchanged signed native closure, local kernel r4 and source-built Squid SAN2',
        'provenance': 'Engineering image; not a completed expanded Buildroot source-userland build',
        'files': {name: identity(output / name) for name in paths},
        'controller_sha256': args.controller_sha256,
        'source_qualification_frozen_manifest_sha256': args.source_manifest_sha256,
        'source_results_sha256': digest(source / 'source-results.json'),
        'source_archive_sha256': digest(source / 'frozen-inputs.tar.gz'),
        'source_test_profile': source_result['test_profile'], 'source_delta_allowances': [],
        'engineering_release_override': release_override,
        'source_counts': {key: source_result[key] for key in ('passed', 'failed', 'ignored', 'suite_results')},
        'unchanged_foundation_sha256': {str(path): value for path, value in FOUNDATION.items()},
        'native_engine_packages': previous['native_engine_packages'],
        'native_ssh_packages': previous['native_ssh_packages'],
        'native_squid_override_manifest_sha256': FOUNDATION[SQUID / 'utm-squid-override.json'],
        'build_and_boot_sources_sha256': captured, 'build_sources_unchanged': True,
        'all_frozen_inputs_verified_after_build': len(rows),
        'layout': 'verified-read-only-squashfs', 'secure_boot_qualified': False,
        'continuous_block_verification': False, 'user_country_csv_embedded': False,
        'disposable_qa_trust_embedded': False,
        'runtime_qualification': 'Pending new exact-image native, installation and QA11 lifecycle receipts',
        'elapsed_seconds': round(time.monotonic() - started, 3)}
    write_json(output / 'IMAGE-MANIFEST.json', report)
    print(json.dumps({'result': 'BUILT', 'image_manifest_sha256': digest(output / 'IMAGE-MANIFEST.json'),
                      'controller_sha256': args.controller_sha256, 'runtime_qualified': False}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
