#!/usr/bin/env python3
"""Derive engineering12 from exact preserved image10 and qualified new source.

No native dependency is rebuilt or substituted. Every packaged inode is checked
against the preserved image10 inventory, and the sole allowed replacements are
the source-qualified controller, its family-service launcher and public release
identity. The default is a nonexecuting plan. Native/installation qualification
remains a separate operation on the resulting exact image.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
HISTORY = Path('docs/validation/m06-image-candidate10')
BASE_MANIFEST_SHA256 = 'bcb549cf3150fce59f6368cd114664ae1e2253f2e3e89a2bf9b4d3d19d0ef84a'
BASE_INVENTORY_SHA256 = '85c8a2be9de9e016d0c485e64d4d12d968669c6017bffdbb14a6d0be988f13c4'
BASE_ISO_SHA256 = 'acbfaad51a41506c8a9a23a95fe61572af474c4cd75c863698dba967613a9ae4'
BASE_FILES = {
    'vmlinuz': {'bytes': 15197184, 'sha256': '81374e4d29b8a1c500fa8cd6c191fdf3f4a4d7aea849ff0e2ec1db064af1e675'},
    'aegis-validation-initramfs.cpio.gz': {'bytes': 2388535, 'sha256': 'd89b99396680e09952feae30dbfd2fe2f469693635e6b9c2a9af37cab9db8d6f'},
    'rootfs.squashfs': {'bytes': 75968512, 'sha256': 'c1e868a56dd5818b92be3fb89aa2c2245d70baba102fb2cb95d92d9a7da924d5'},
}
RELEASE = {'schema_version': 1, 'product': 'aegis-network-os', 'architecture': 'x86_64',
           'compatibility': 'aegis-x86_64-grub-v1', 'version': '0.6.0-engineering12',
           'sequence': 600, 'state_schema': 4}
RELEASE_BYTES = (json.dumps(RELEASE, indent=2) + '\n').encode()
S40_SOURCE = 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis'
ALLOWED_CHANGES = ('etc/aegis/release.json', 'etc/init.d/S40aegis', 'usr/bin/aegis')
DEVICE_RECORDS = {'dev/console': ('crw-------', '5, 1'), 'dev/null': ('crw-rw-rw-', '1, 3')}
REQUIRED_SOURCE = {
    'Cargo.toml', 'Cargo.lock', 'src/main.rs', 'scripts/qualify-source.py', S40_SOURCE,
    'appliance/validation/derive-engineering-continuation.py',
    'appliance/validation/build-squashfs-root.py', 'appliance/validation/repack-profile.py',
    'appliance/validation/derive-immutable-fixture.py', 'appliance/validation/build-iso.sh',
    'appliance/validation/init', 'appliance/validation/init-squashfs', 'appliance/validation/install.sh',
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode), 'Expected an ordinary input: ' + str(path))
        value = hashlib.file_digest(source, 'sha256').hexdigest()
        after = os.fstat(source.fileno())
    require((before.st_dev, before.st_ino, before.st_size, before.st_mode, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mode, after.st_mtime_ns),
            'Input changed while being hashed: ' + str(path))
    return value


def identity(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), 'Expected an ordinary input: ' + str(path))
    value = {'bytes': before.st_size, 'sha256': digest(path)}
    after = path.lstat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mode, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mode, after.st_mtime_ns),
            'Input identity changed: ' + str(path))
    return value


def json_read(path):
    require(identity(path)['bytes'] <= 16 * 1024 * 1024, 'JSON input exceeds bound')
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'Duplicate JSON field')
            result[key] = value
        return result
    with path.open() as source:
        return json.load(source, object_pairs_hook=object_pairs)


def json_write(path, value):
    with path.open('x') as destination:
        json.dump(value, destination, indent=2)
        destination.write('\n')
        destination.flush()
        os.fsync(destination.fileno())


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(result)
    finally:
        sys.dont_write_bytecode = previous
    return result


def safe_relative(name, allow_root=False):
    require(isinstance(name, str), 'Path must be a string')
    if name == '' and allow_root:
        return
    path = PurePosixPath(name)
    require(name and not path.is_absolute() and path.as_posix() == name
            and all(part not in ('', '.', '..') for part in name.split('/'))
            and not any(ord(c) < 32 for c in name), 'Unsafe relative path')


def source_rows(frozen):
    rows = frozen.get('inputs')
    require(isinstance(rows, list) and 1 <= len(rows) <= 30000, 'Complete frozen source inventory required')
    names = set()
    for row in rows:
        name = row.get('path')
        safe_relative(name)
        require(name not in names, 'Duplicate frozen source input')
        names.add(name)
        require(type(row.get('bytes')) is int and 0 <= row['bytes'] <= 512 * 1024 * 1024
                and type(row.get('mode')) is int and 0 <= row['mode'] <= 0o7777
                and type(row.get('mtime_ns')) is int
                and re.fullmatch(r'[0-9a-f]{64}', row.get('sha256', '')) is not None,
                'Invalid frozen source record')
    require(REQUIRED_SOURCE <= names, 'Frozen inventory omits build or qualification source')
    return rows


def verify_archive(path, rows):
    expected = {row['path']: row for row in rows}
    seen = set()
    total = 0
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            safe_relative(member.name)
            require(member.isfile() and member.name in expected and member.name not in seen,
                    'Source archive has an unexpected or duplicate member')
            row = expected[member.name]
            require(member.size == row['bytes'] and member.mode == row['mode']
                    and member.uid == member.gid == member.mtime == 0,
                    'Source archive metadata differs from its frozen inventory')
            total += member.size
            require(total <= 512 * 1024 * 1024, 'Expanded source archive exceeds bound')
            stream = archive.extractfile(member)
            require(stream is not None and hashlib.file_digest(stream, 'sha256').hexdigest() == row['sha256'],
                    'Source archive content differs from its frozen inventory')
            seen.add(member.name)
    require(seen == set(expected), 'Source archive omits a frozen input')


def expected_targets_from_source(repo):
    """Independently enumerate the deliberately bounded current Aegis layout.

    Receipts cannot declare their own complete suite by deleting the same target
    from two result arrays. New Cargo target layouts require an explicit review
    instead of an inferred or silently incomplete metadata interpretation.
    """
    cargo = tomllib.loads((repo / 'Cargo.toml').read_text())
    package, library, binaries = cargo.get('package', {}), cargo.get('lib'), cargo.get('bin')
    require(isinstance(library, dict) and isinstance(binaries, list) and len(binaries) == 1
            and not any(key in cargo for key in ('workspace', 'test', 'example', 'bench'))
            and not any(key in package for key in ('autolib', 'autobins', 'autotests', 'autoexamples', 'autobenches')),
            'Cargo target layout requires explicit continuation review')
    result = []
    for kind, target in [('lib', library), ('bin', binaries[0])]:
        require(isinstance(target, dict) and set(target) <= {'name', 'path'}
                and isinstance(target.get('name'), str) and re.fullmatch(r'[A-Za-z0-9_-]+', target['name']),
                'Cargo target declaration requires explicit continuation review')
        safe_relative(target.get('path'))
        require((repo / target['path']).is_file() and not (repo / target['path']).is_symlink(),
                'Declared Cargo target source is missing')
        result.append(kind + ':' + target['name'])
    for name in ('src/bin', 'examples', 'benches'):
        directory = repo / name
        require(not directory.exists() or not any(directory.glob('*.rs'))
                and not any(directory.glob('*/main.rs')),
                'Additional Cargo target layout requires explicit continuation review')
    directory = repo / 'tests'
    if directory.exists():
        discovered = [path.stem for path in directory.glob('*.rs')]
        discovered += [path.parent.name for path in directory.glob('*/main.rs')]
        require(len(discovered) == len(set(discovered)), 'Ambiguous integration-test target names')
        result.extend('test:' + name for name in discovered)
    result.append('doc:' + library['name'])
    require(len(result) == len(set(result)), 'Duplicate source-derived Cargo target')
    return sorted(result)


def verify_source(repo, source, expected_manifest, expected_controller):
    require(digest(source / 'frozen-inputs.json') == expected_manifest, 'Source manifest identity changed')
    frozen = json_read(source / 'frozen-inputs.json')
    require(frozen.get('repository') == str(repo), 'Frozen repository differs from build source')
    rows = source_rows(frozen)
    for row in rows:
        path = repo / row['path']
        for parent in path.relative_to(repo).parents:
            require(not (repo / parent).is_symlink(), 'Frozen source has a symlink ancestor')
        actual, metadata = identity(path), path.lstat()
        require(actual == {key: row[key] for key in ('bytes', 'sha256')}
                and stat.S_IMODE(metadata.st_mode) == row['mode'] and metadata.st_mtime_ns == row['mtime_ns'],
                'Frozen source changed: ' + row['path'])
    qualifier = module('aegis_continuation_qualified_scope', repo / 'scripts/qualify-source.py')
    require({p.relative_to(repo).as_posix() for p in qualifier.input_paths(repo)} == {r['path'] for r in rows},
            'Current source inventory has added or missing inputs')
    archive = identity(source / 'frozen-inputs.tar.gz')
    require(archive == {key: frozen.get('snapshot', {}).get(key) for key in ('bytes', 'sha256')},
            'Frozen source archive identity changed')
    verify_archive(source / 'frozen-inputs.tar.gz', rows)
    controller = identity(source / 'bin/aegis')
    require(controller['sha256'] == expected_controller, 'Qualified controller changed')
    bound = json_read(source / 'controller.json')
    results = json_read(source / 'source-results.json')
    require(bound.get('source_matrix_complete') is True
            and bound.get('frozen_manifest_sha256') == expected_manifest
            and bound.get('source_results_sha256') == digest(source / 'source-results.json')
            and {key: bound.get('controller', {}).get(key) for key in controller} == controller
            and results.get('result') == 'PASS' and results.get('test_profile') == 'release'
            and results.get('all_inputs_unchanged') is True and results.get('production_inputs_unchanged') is True
            and results.get('final_changed_paths') == [] and results.get('repository') == str(repo)
            and results.get('native_execution') is False and results.get('native_ignored_tests_are_passes') is False
            and results.get('frozen_manifest_sha256') == expected_manifest
            and {key: results.get('controller', {}).get(key) for key in controller} == controller,
            'A complete matching release-profile source PASS is required')
    targets, expected = results.get('targets'), results.get('expected_targets')
    require(isinstance(targets, list) and isinstance(expected, list)
            and len(set(expected)) == len(expected)
            and {'bin:aegis', 'lib:aegis', 'doc:aegis', 'test:native_utm'} <= set(expected)
            and sorted(expected) == expected_targets_from_source(repo)
            and sorted(t.get('target', '') for t in targets) == sorted(expected)
            and results.get('suite_results') == len(targets), 'Source target matrix is incomplete')
    for target in targets:
        require(target.get('result') == 'PASS'
                and all(type(target.get(k)) is int and target[k] >= 0 for k in ('passed', 'failed', 'ignored', 'filtered', 'measured'))
                and target['failed'] == target['filtered'] == target['measured'] == 0,
                'Source target contains failures or filtered tests')
    require(all(results.get(k) == sum(t[k] for t in targets) for k in ('passed', 'failed', 'ignored'))
            and results['passed'] > 0, 'Source totals disagree with the complete matrix')
    configs = frozen.get('external_cargo_configs')
    require(isinstance(configs, list), 'Frozen Cargo configuration inventory required')
    for entry in configs:
        path = Path(entry['path'])
        present = path.exists() or path.is_symlink()
        require(present is entry.get('present'), 'External Cargo configuration presence changed')
        if present:
            require(qualifier.file_record(path) == {k: entry[k] for k in ('bytes', 'sha256', 'mode', 'mtime_ns')},
                    'External Cargo configuration changed')
    return frozen, results


def load_foundation(repo):
    directory = repo / HISTORY
    require(digest(directory / 'IMAGE-MANIFEST.json') == BASE_MANIFEST_SHA256, 'Historical image manifest changed')
    require(digest(directory / 'candidate10-root-inventory.json') == BASE_INVENTORY_SHA256,
            'Historical packaged-root inventory changed')
    manifest = json_read(directory / 'IMAGE-MANIFEST.json')
    inventory = json_read(directory / 'candidate10-root-inventory.json')
    require(manifest['files']['aegis-validation-x86_64-bios.iso'] == {'bytes': 114470912, 'sha256': BASE_ISO_SHA256}
            and all(manifest['files'][name] == record for name, record in BASE_FILES.items())
            and len(inventory) == 4733, 'Historical foundation has unexpected semantics')
    return manifest, inventory


def parse_metadata(data):
    entries = {}
    for line in data.decode().splitlines():
        if 'squashfs-root' not in line:
            continue
        before, name = line.split('squashfs-root', 1)
        fields = before.split()
        require(len(fields) in (5, 6), 'Unexpected SquashFS metadata row')
        path, separator, link = name.partition(' -> ')
        path = path.lstrip('/')
        safe_relative(path, allow_root=True)
        require(path not in entries, 'Duplicate packaged path')
        entries[path] = {'mode': fields[0], 'owner': fields[1],
                         'size_or_device': ' '.join(fields[2:-2]), 'timestamp': ' '.join(fields[-2:]),
                         **({'target': link} if separator else {})}
    require(entries and '' in entries, 'Packaged-root inventory is empty')
    special = {name for name, row in entries.items() if row['mode'][0] not in '-dl'}
    require(special == set(DEVICE_RECORDS), 'Unexpected special inode in packaged root')
    for name, (mode, device) in DEVICE_RECORDS.items():
        require(entries[name]['mode'] == mode and entries[name]['owner'] == '0/0'
                and entries[name]['size_or_device'] == device, 'Special inode contract changed')
    return entries


def verify_extracted(root, entries):
    extracted = {'': root}
    extracted.update({path.relative_to(root).as_posix(): path for path in root.rglob('*')})
    require(set(extracted) == set(entries) - set(DEVICE_RECORDS), 'Extracted paths differ from packaged inventory')
    result = copy.deepcopy(entries)
    for name, path in extracted.items():
        row, metadata = result[name], path.lstat()
        require(stat.filemode(metadata.st_mode) == row['mode'], 'Extracted mode differs: ' + name)
        if stat.S_ISREG(metadata.st_mode):
            require(metadata.st_size == int(row['size_or_device']), 'Extracted size differs: ' + name)
            row.update(sha256=digest(path), links=metadata.st_nlink)
        elif stat.S_ISLNK(metadata.st_mode):
            require(os.readlink(path) == row['target'], 'Extracted symlink differs: ' + name)
    return result


def inventory_root(image, destination, label, output, tools, environment):
    listing = subprocess.run([str(tools / 'usr/bin/unsquashfs'), '-lln', '-full', '-UTC', str(image)],
                             env=environment, capture_output=True, timeout=60, check=True)
    (output / (label + '-metadata.txt')).write_bytes(listing.stdout)
    entries = parse_metadata(listing.stdout)
    with (output / (label + '-extraction.log')).open('xb') as log:
        subprocess.run([str(tools / 'usr/bin/unsquashfs'), '-strict-errors', '-no-xattrs', '-no-progress',
                        '-processors', '1', '-data-queue', '16', '-frag-queue', '16', '-dest', str(destination),
                        '-excludes', str(image), *DEVICE_RECORDS], env=environment,
                       stdout=log, stderr=subprocess.STDOUT, timeout=180, check=True)
    result = verify_extracted(destination, entries)
    json_write(output / (label + '-root-inventory.json'), result)
    return result


def verify_root_delta(previous, current, replacements):
    require(set(replacements) == set(ALLOWED_CHANGES), 'Replacement scope must be exactly the three authorized paths')
    added, removed = sorted(set(current) - set(previous)), sorted(set(previous) - set(current))
    changed = [name for name in sorted(set(previous) & set(current)) if previous[name] != current[name]]
    require(not added and not removed and changed == list(ALLOWED_CHANGES), 'Packaged change exceeds exact replacement scope')
    for name, record in replacements.items():
        old, new = previous[name], current[name]
        require(new == dict(old, sha256=record['sha256'], size_or_device=str(record['bytes']))
                and new['owner'] == '0/0' and new['links'] == 1
                and new['mode'] == ('-rw-r--r--' if name.endswith('.json') else '-rwxr-xr-x'),
                'Replacement bytes or authority metadata differ: ' + name)
    for name in ('', 'etc', 'etc/aegis', 'etc/init.d', 'usr', 'usr/bin'):
        require(current[name]['mode'] == 'drwxr-xr-x' and current[name]['owner'] == '0/0',
                'Controller ancestry must remain root-owned and nonwritable')
    return {'added': added, 'removed': removed, 'changed': changed,
            'previous_entries': len(previous), 'current_entries': len(current),
            'only_expected_runtime_files_changed': True, 'expected_replacements': replacements}


def tool_inputs(tools):
    names = ['usr/bin/xorriso', 'usr/bin/unsquashfs', 'usr/bin/mksquashfs', 'usr/bin/grub-mkstandalone',
             'usr/sbin/mkfs.vfat', 'usr/bin/mmd', 'usr/bin/mcopy', 'usr/lib/ISOLINUX/isolinux.bin',
             'usr/lib/syslinux/modules/bios/ldlinux.c32']
    return {name: {'resolved': str((tools / name).resolve(strict=True)),
                   **identity((tools / name).resolve(strict=True))} for name in names}


def build(args):
    repo, source, tools, output = [p.resolve() for p in (args.repo, args.source_dir, args.tool_root, args.output)]
    require(not args.output.is_symlink() and not output.exists(), 'Output must be new; preserve prior artifacts')
    require(not (output == repo or repo in output.parents or output == source or source in output.parents),
            'Output must be outside repository and source qualification')
    frozen, source_result = verify_source(repo, source, args.source_manifest_sha256, args.controller_sha256)
    foundation, saved_inventory = load_foundation(repo)
    require(identity(args.baseline_iso) == {'bytes': 114470912, 'sha256': BASE_ISO_SHA256}, 'Preserved image10 ISO changed')
    tools_before = tool_inputs(tools)
    if args.check_only:
        return {'result': 'INPUTS_VERIFIED', 'frozen_inputs': len(frozen['inputs']), 'image_built': False}
    environment = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C', 'LANG': 'C', 'TZ': 'UTC',
                   'PYTHONDONTWRITEBYTECODE': '1', 'LD_LIBRARY_PATH': str(tools / 'usr/lib/x86_64-linux-gnu')}
    output.mkdir(parents=True, mode=0o755)
    started = time.monotonic()
    baseline = output / 'preserved-image10'
    baseline.mkdir()
    try:
        command = [str(tools / 'usr/bin/xorriso'), '-osirrox', 'on', '-indev', str(args.baseline_iso.resolve())]
        for remote, name in [('vmlinuz', 'vmlinuz'), ('initramfs.gz', 'aegis-validation-initramfs.cpio.gz'), ('rootfs.squashfs', 'rootfs.squashfs')]:
            command += ['-extract', '/boot/' + remote, str(baseline / name)]
        with (output / 'baseline-iso-extraction.log').open('xb') as log:
            subprocess.run(command, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=120, check=True)
        require(all(identity(baseline / name) == record for name, record in BASE_FILES.items()),
                'Actual ISO kernel, bootstrap or root differs from historical identity')
        root = output / 'root'
        actual_inventory = inventory_root(baseline / 'rootfs.squashfs', root, 'image10', output, tools, environment)
        require(actual_inventory == saved_inventory, 'Actual image10 root differs from its complete historical inventory')
        require(all(row['owner'] == '0/0' and row.get('links', 1) == 1 for row in actual_inventory.values()),
                'Full-newc reconstruction requires exactly preserved root owners and single links')
        for packaged, relative in [('init', 'appliance/validation/init'), ('usr/sbin/aegis-auto-install', 'appliance/validation/install.sh')]:
            require(identity(repo / relative) == identity(root / packaged), 'Unchanged boot or installer source differs from image10')
        serializer = module('aegis_continuation_serializer', repo / 'appliance/validation/derive-immutable-fixture.py')
        squash = module('aegis_continuation_squash', repo / 'appliance/validation/build-squashfs-root.py')
        baseline_full = output / 'baseline-reconstructed.cpio.gz'
        serializer.write_archive(root, baseline_full, {})
        rows = squash.load_records(baseline_full, digest(baseline_full))
        old_bootstrap = output / 'baseline-bootstrap-readback.gz'
        squash.write_newc(squash.bootstrap_rows(rows, BASE_FILES['rootfs.squashfs']['sha256']), old_bootstrap)
        require(identity(old_bootstrap) == BASE_FILES['aegis-validation-initramfs.cpio.gz'],
                'Current bootstrap logic does not reproduce the exact preserved bootstrap')
        del rows
        replacement_bytes = {'usr/bin/aegis': (source / 'bin/aegis').read_bytes(),
                             'etc/init.d/S40aegis': (repo / S40_SOURCE).read_bytes(),
                             'etc/aegis/release.json': RELEASE_BYTES}
        replacements = {name: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
                        for name, data in replacement_bytes.items()}
        require(replacements['usr/bin/aegis']['sha256'] == args.controller_sha256, 'Controller changed before replacement')
        for name, data in replacement_bytes.items():
            target = root / name
            require(stat.S_ISREG(target.lstat().st_mode) and target.stat().st_nlink == 1,
                    'Replacement is not the existing ordinary singleton file')
            target.write_bytes(data)
        stage = output / 'root-staging.cpio.gz'
        serializer.write_archive(root, stage, {})
        with (output / 'root-build.log').open('xb') as log:
            subprocess.run([sys.executable, str(repo / 'appliance/validation/build-squashfs-root.py'),
                            '--input-initramfs', str(stage), '--expected-input-sha256', digest(stage),
                            '--mksquashfs', str(tools / 'usr/bin/mksquashfs'), '--output-dir', str(output / 'immutable-root')],
                           env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=900, check=True)
        for remote, name in [('rootfs.squashfs', 'rootfs.squashfs'), ('initramfs.gz', 'aegis-validation-initramfs.cpio.gz')]:
            os.link(output / 'immutable-root' / remote, output / name)
        shutil.copyfile(baseline / 'vmlinuz', output / 'vmlinuz')
        with tempfile.TemporaryDirectory(prefix='aegis-continuation-readback-') as temporary:
            current = inventory_root(output / 'rootfs.squashfs', Path(temporary) / 'root', 'engineering12', output, tools, environment)
        delta = verify_root_delta(actual_inventory, current, replacements)
        json_write(output / 'PACKAGED-ROOT-DELTA.json', delta)
        new_bootstrap = squash.load_records(output / 'aegis-validation-initramfs.cpio.gz', digest(output / 'aegis-validation-initramfs.cpio.gz'))
        old_rows = squash.load_records(old_bootstrap, digest(old_bootstrap))
        pin = 'etc/aegis/rootfs.sha256'
        require(set(new_bootstrap) == set(old_rows), 'Bootstrap entry set changed')
        changed_boot = [name for name in old_rows if new_bootstrap[name] != old_rows[name]]
        require(changed_boot == [pin] and new_bootstrap[pin]['fields'] == old_rows[pin]['fields']
                and new_bootstrap[pin]['data'] == (digest(output / 'rootfs.squashfs') + '\n').encode(),
                'Bootstrap changed beyond its exact immutable-root pin')
        json_write(output / 'BOOTSTRAP-PIN-READBACK.json', {'result': 'PASS', 'changed_entries': changed_boot,
                   'all_other_bootstrap_entries_unchanged': True, 'rootfs_sha256': digest(output / 'rootfs.squashfs')})
        verify_source(repo, source, args.source_manifest_sha256, args.controller_sha256)
        with (output / 'iso-build.log').open('xb') as log:
            subprocess.run(['bash', str(repo / 'appliance/validation/build-iso.sh'), str(tools), str(output)],
                           env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=600, check=True)
        # Read final ISO payloads back independently of the staging tree.
        with tempfile.TemporaryDirectory(prefix='aegis-continuation-iso-readback-') as temporary:
            command = [str(tools / 'usr/bin/xorriso'), '-osirrox', 'on', '-indev', str(output / 'aegis-validation-x86_64-bios.iso')]
            mapping = [('vmlinuz', 'vmlinuz'), ('initramfs.gz', 'aegis-validation-initramfs.cpio.gz'), ('rootfs.squashfs', 'rootfs.squashfs')]
            for remote, name in mapping:
                command += ['-extract', '/boot/' + remote, str(Path(temporary) / name)]
            with (output / 'iso-readback.log').open('xb') as log:
                subprocess.run(command, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=120, check=True)
            require(all(identity(Path(temporary) / name) == identity(output / name) for _, name in mapping),
                    'Actual new ISO payload differs from validated build outputs')
        require(identity(output / 'vmlinuz') == BASE_FILES['vmlinuz'], 'Kernel changed during derivation')
        verify_source(repo, source, args.source_manifest_sha256, args.controller_sha256)
        load_foundation(repo)
        require(identity(args.baseline_iso) == {'bytes': 114470912, 'sha256': BASE_ISO_SHA256}, 'Original ISO changed during derivation')
        require(tool_inputs(tools) == tools_before, 'Assembly tooling changed during derivation')
        for original, name in [('frozen-inputs.json', 'SOURCE-INPUTS.json'), ('source-results.json', 'SOURCE-RESULTS.json'), ('controller.json', 'CONTROLLER-INPUT.json')]:
            shutil.copyfile(source / original, output / name)
            require(identity(source / original) == identity(output / name), 'Source receipt copy changed')
        (output / 'ENGINEERING-RELEASE.json').write_bytes(RELEASE_BYTES)
        (output / '.aegis-initramfs-build-root').write_text('aegis-initramfs-root-v1\n')
        json_write(output / 'BUILD-MANIFEST.json', {
            'kind': 'engineering-validation-initramfs', 'construction': 'exact-immutable-root-continuation',
            'not_buildroot_release': True, 'native_packages_rebuilt': False,
            'inherited_image_manifest_sha256': BASE_MANIFEST_SHA256, 'inherited_iso_sha256': BASE_ISO_SHA256,
            'kernel': '6.12.117-aegis06.1', 'kernel_sha256': BASE_FILES['vmlinuz']['sha256'],
            'input_initramfs_sha256': digest(stage), 'controller_sha256': args.controller_sha256,
            'allowed_root_changes': list(ALLOWED_CHANGES), 'runtime_qualified': False})
        names = ['aegis-validation-x86_64-bios.iso', 'vmlinuz', 'aegis-validation-initramfs.cpio.gz', 'rootfs.squashfs',
                 'root-staging.cpio.gz', 'BUILD-MANIFEST.json', 'immutable-root/BUILD-MANIFEST.json',
                 'SOURCE-INPUTS.json', 'SOURCE-RESULTS.json', 'CONTROLLER-INPUT.json', 'ENGINEERING-RELEASE.json',
                 'PACKAGED-ROOT-DELTA.json', 'BOOTSTRAP-PIN-READBACK.json', 'image10-root-inventory.json',
                 'engineering12-root-inventory.json']
        report = {'schema_version': 1, 'kind': 'aegis-0.6-engineering12-continuation-image',
                  'provenance': 'Exact preserved native dependency closure with qualified source replacements; not a full Buildroot build',
                  'files': {name: identity(output / name) for name in names},
                  'baseline_iso_sha256': BASE_ISO_SHA256, 'baseline_manifest_sha256': BASE_MANIFEST_SHA256,
                  'baseline_inventory_sha256': BASE_INVENTORY_SHA256, 'native_packages_rebuilt': False,
                  'native_engine_packages': foundation['native_engine_packages'], 'native_ssh_packages': foundation['native_ssh_packages'],
                  'controller_sha256': args.controller_sha256, 'source_qualification_frozen_manifest_sha256': args.source_manifest_sha256,
                  'source_archive_sha256': digest(source / 'frozen-inputs.tar.gz'), 'source_test_profile': 'release',
                  'source_counts': {key: source_result[key] for key in ('passed', 'failed', 'ignored', 'suite_results')},
                  'source_delta_allowances': [], 'build_sources_unchanged': True, 'frozen_inputs': len(frozen['inputs']),
                  'release': RELEASE, 'allowed_root_changes': list(ALLOWED_CHANGES), 'tools': tools_before,
                  'builder_sha256': digest(Path(__file__)), 'runtime_qualified': False, 'secure_boot_qualified': False,
                  'disposable_qa_trust_embedded': False, 'elapsed_seconds': round(time.monotonic() - started, 3)}
        json_write(output / 'IMAGE-MANIFEST.json', report)
        return {'result': 'BUILT', 'manifest_sha256': digest(output / 'IMAGE-MANIFEST.json'),
                'controller_sha256': args.controller_sha256, 'runtime_qualified': False}
    except BaseException as error:
        json_write(output / 'FAILED.json', {'result': 'FAIL', 'error': str(error), 'runtime_qualified': False})
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=REPO)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--source-manifest-sha256', required=True)
    parser.add_argument('--controller-sha256', required=True)
    parser.add_argument('--baseline-iso', type=Path, required=True)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--execute', action='store_true')
    mode.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    for value in (args.source_manifest_sha256, args.controller_sha256):
        if re.fullmatch(r'[0-9a-f]{64}', value) is None:
            parser.error('Exact source manifest and controller SHA-256 values are required')
    if not args.execute and not args.check_only:
        print(json.dumps({'mode': 'plan_only', 'release': RELEASE, 'allowed_root_changes': list(ALLOWED_CHANGES),
                          'source_delta_allowances': [], 'requires_complete_release_profile_source_gate': True,
                          'baseline_iso_sha256': BASE_ISO_SHA256, 'source': str(args.source_dir),
                          'output': str(args.output), 'image_built': False, 'runtime_qualified': False}))
        return 0
    print(json.dumps(build(args)), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
