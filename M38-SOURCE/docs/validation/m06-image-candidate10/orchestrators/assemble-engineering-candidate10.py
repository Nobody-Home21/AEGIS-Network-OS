#!/usr/bin/env python3
"""Assemble one hash-bound candidate; runtime qualification stays separate."""
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
SOURCE = Path('/tmp/aegis-source-candidate9-run3')
OUTPUT = BASE / 'aegis-engineering06-candidate10'
TOOLS = BASE / 'aegis-tools/debian-root'
KERNEL = BASE / 'aegis-kernel06/completed-r4'
SQUID = Path('/tmp/aegis-squid-native-build-san2')
CONTROLLER = 'aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b'
FROZEN = '3cb14d8d160584ac94774605cd3ed6ffffc58374fc4ce8e7fb91c25692d54a7c'
SQUID_MANIFEST = 'dd2bfd554348fa39cc0bcb3c704cb4c1e0d4e77984c201dc2fffd8c890538782'
ALLOWED_DELTAS = {
    'appliance/validation/build-initramfs.py': 'fbacd6aa928867bbfab2dbe25b38796d7d05c580b016fad7033314d55ecaecc6',
    'appliance/validation/product-dns-peer.sh': 'bf6f082e9917f6dcc40126fc46f6492c236712ae65ca9af9f1e864d5ac470d27',
    'appliance/validation/services-topology-check.py': '2ca1674557b45e2f084b9f8e900b4bab771d4390f9fec4a7a78069609862f6dd',
    'tests/native_coexistence.rs': '61d8e1de517d444148761fa3450a0e94d6b607966a52df9ef3bcef560efc9682',
    'tests/native_utm.rs': 'e82ef51dee1fa17ab08cc2b371342cc7d129970b62350bf2db32ee04d3167b6f',
}
BRIDGE_SHA256 = '34f7420a2b3f83983099e327fe7940fc2ed1ed3cd8b3c72f81d2052272b34257'


def supplement(original):
    rows, changes = [], []
    for old in original:
        path = REPO / old['path']
        current = {'path': old['path'], **identity(path),
                   'mode': stat.S_IMODE(path.stat().st_mode)}
        if any(current[key] != old[key] for key in ['bytes', 'sha256', 'mode']):
            if ALLOWED_DELTAS.get(old['path']) != current['sha256'] or current['mode'] != old['mode']:
                raise RuntimeError('Unreviewed source delta: ' + old['path'])
            changes.append({'before': old, 'after': current})
        rows.append(current)
    if {row['after']['path'] for row in changes} != set(ALLOWED_DELTAS):
        raise RuntimeError('Expected exact five declared supplementary changes')
    extras = sorted((REPO / 'appliance/validation/fixtures/core-cli-composite').rglob('*'))
    extras = [path for path in extras if path.is_file()]
    if len(extras) != 8:
        raise RuntimeError('Expected seven composite fixtures and their generation receipt')
    added = [{'path': str(path.relative_to(REPO)), **identity(path),
              'mode': stat.S_IMODE(path.stat().st_mode)} for path in extras]
    rows.extend(added)
    return rows, {
        'scope': 'One signed native bridge packaging correction plus separately reviewed diagnostic-only deltas',
        'base_frozen_manifest_sha256': FROZEN,
        'base_source_pass_count': 591,
        'base_source_pass_applies_to_original_frozen_inputs': True,
        'changed': changes, 'added_diagnostic_inputs': added,
        'unchanged_original_inputs': len(original) - len(changes),
        'production_rust_web_and_cargo_inputs_unchanged': True,
        'controller_rebuilt': False, 'inputs': rows,
    }


def root_inventory(image, label, environment):
    listing = subprocess.run([str(TOOLS / 'usr/bin/unsquashfs'), '-lln', '-full', '-UTC', str(image)],
                             env=environment, capture_output=True, timeout=60, check=True)
    (OUTPUT / (label + '-root-metadata.txt')).write_bytes(listing.stdout)
    entries = {}
    for line in listing.stdout.decode().splitlines():
        if 'squashfs-root' not in line:
            continue
        before, name = line.split('squashfs-root', 1)
        metadata = before.split()
        if len(metadata) not in (5, 6):
            raise RuntimeError('Unexpected SquashFS metadata row: ' + line)
        path, sep, link = name.partition(' -> ')
        path = path.lstrip('/')
        if path in entries:
            raise RuntimeError('Duplicate packaged path: ' + path)
        entries[path] = {'mode': metadata[0], 'owner': metadata[1],
                         'size_or_device': ' '.join(metadata[2:-2]), 'timestamp': ' '.join(metadata[-2:]),
                         **({'target': link} if sep else {})}
    if not entries or '' not in entries:
        raise RuntimeError('Packaged root inventory is empty')
    specials = [path for path, row in entries.items() if row['mode'][0] not in '-dl']
    if set(specials) != {'dev/console', 'dev/null'}:
        raise RuntimeError('Unexpected special inode requires explicit safe extraction treatment')
    with tempfile.TemporaryDirectory(prefix='aegis-root-inventory-') as temporary:
        destination = Path(temporary) / 'root'
        command = [str(TOOLS / 'usr/bin/unsquashfs'), '-strict-errors', '-no-xattrs',
                   '-no-progress', '-processors', '1', '-data-queue', '16', '-frag-queue', '16',
                   '-dest', str(destination), '-excludes', str(image), 'dev/console', 'dev/null']
        result = subprocess.run(command, env=environment, capture_output=True, timeout=120, check=True)
        (OUTPUT / (label + '-root-readback.log')).write_bytes(result.stdout + result.stderr)
        extracted = {'': destination}
        extracted.update({str(path.relative_to(destination)): path for path in destination.rglob('*')})
        if set(extracted) != set(entries) - set(specials):
            raise RuntimeError('Extracted paths differ from complete SquashFS metadata inventory')
        for path, source in extracted.items():
            row = entries[path]
            metadata = source.lstat()
            if stat.filemode(metadata.st_mode) != row['mode']:
                raise RuntimeError('Extracted mode differs: ' + path)
            if stat.S_ISREG(metadata.st_mode):
                if metadata.st_size != int(row['size_or_device']):
                    raise RuntimeError('Extracted file size differs: ' + path)
                row['sha256'] = digest(source)
                row['links'] = metadata.st_nlink
            elif stat.S_ISLNK(metadata.st_mode):
                if os.readlink(source) != row['target']:
                    raise RuntimeError('Extracted symlink differs: ' + path)
    write_json(OUTPUT / (label + '-root-inventory.json'), entries)
    return entries


def verify_packaged_closure(environment):
    previous = root_inventory(BASE / 'aegis-engineering06-candidate9/rootfs.squashfs', 'candidate9', environment)
    current = root_inventory(OUTPUT / 'rootfs.squashfs', 'candidate10', environment)
    added = sorted(set(current) - set(previous))
    removed = sorted(set(previous) - set(current))
    changed = [{'path': path, 'before': previous[path], 'after': current[path]}
               for path in sorted(set(current) & set(previous)) if current[path] != previous[path]]
    write_json(OUTPUT / 'PACKAGED-ROOT-DELTA.json', {
        'scope': 'Complete actual SquashFS inode metadata and regular-byte readback, not only builder source paths',
        'previous_image_sha256': '1367f52b3895195bf192a69f82bfd148bc3fbb069809c273de55547165ccb0c3',
        'previous_root_sha256': digest(BASE / 'aegis-engineering06-candidate9/rootfs.squashfs'),
        'new_root_sha256': digest(OUTPUT / 'rootfs.squashfs'),
        'added': added, 'removed': removed, 'changed': changed,
        'previous_entries': len(previous), 'current_entries': len(current),
    })
    directory_size_only = []
    for item in changed:
        before = {key: value for key, value in item['before'].items() if key != 'size_or_device'}
        after = {key: value for key, value in item['after'].items() if key != 'size_or_device'}
        if (item['path'] == 'usr/sbin' and before == after
                and item['before']['mode'].startswith('d')
                and int(item['after']['size_or_device']) > int(item['before']['size_or_device'])):
            directory_size_only.append(item)
    if added != ['usr/sbin/bridge'] or removed or len(directory_size_only) != len(changed):
        raise RuntimeError('New image root has a delta beyond the reviewed bridge utility')
    bridge = current['usr/sbin/bridge']
    if bridge['sha256'] != BRIDGE_SHA256 or bridge['owner'] != '0/0' or bridge['mode'] != '-rwxr-xr-x':
        raise RuntimeError('Packaged bridge bytes or authority differ from signed source')
    staged = OUTPUT / 'root'
    loader = staged / 'lib64/ld-linux-x86-64.so.2'
    libraries = staged / 'lib/x86_64-linux-gnu'
    clean_environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}
    commands = [
        [str(loader), '--library-path', str(libraries), '--list', str(staged / 'usr/sbin/bridge')],
        [str(loader), '--library-path', str(libraries), str(staged / 'usr/sbin/bridge'), '-V'],
    ]
    observations = []
    for command in commands:
        result = subprocess.run(command, env=clean_environment, capture_output=True, timeout=15, check=True)
        observations.append({'command': command, 'exit': result.returncode,
                             'stdout': result.stdout.decode(), 'stderr': result.stderr.decode()})
    if 'not found' in observations[0]['stdout'] or 'bridge utility' not in observations[1]['stdout']:
        raise RuntimeError('Packaged bridge native loader/version closure did not pass')
    write_json(OUTPUT / 'BRIDGE-CLOSURE-CHECK.json', {
        'result': 'PASS', 'source_sha256': digest(TOOLS / 'usr/sbin/bridge'),
        'packaged': bridge, 'actual_packaged_dependency_closure': observations,
        'host_network_operations': False,
        'native_filtered_bridge_traffic_qualification': 'Pending exact new-image guest',
    })


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def identity(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError('An ordinary file is required: ' + str(path))
    return {'bytes': info.st_size, 'sha256': digest(path)}


def verify_frozen(rows):
    for row in rows:
        path = REPO / row['path']
        actual = identity(path)
        if (actual['bytes'] != row['bytes'] or actual['sha256'] != row['sha256']
                or stat.S_IMODE(path.stat().st_mode) != row['mode']):
            raise RuntimeError('Frozen source input changed: ' + row['path'])


def write_json(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def main():
    if OUTPUT.exists() or OUTPUT.is_symlink():
        raise RuntimeError('A new candidate image directory is required')
    if digest(SOURCE / 'frozen-inputs.json') != FROZEN:
        raise RuntimeError('Source qualification identity changed')
    frozen = json.loads((SOURCE / 'frozen-inputs.json').read_text())
    rows, delta = supplement(frozen['inputs'])
    verify_frozen(rows)
    controller = SOURCE / 'bin/aegis'
    if digest(controller) != CONTROLLER:
        raise RuntimeError('Controller identity changed')
    if digest(SQUID / 'utm-squid-override.json') != SQUID_MANIFEST:
        raise RuntimeError('Published SAN2 engine identity changed')
    OUTPUT.mkdir(mode=0o755)
    write_json(OUTPUT / 'SUPPLEMENTARY-INPUTS.json', delta)
    previous = json.loads((BASE / 'aegis-engineering06-candidate7-native2/BUILD-INPUTS.json').read_text())
    paths = sorted(previous['source_files_sha256'])
    captured = {}
    for name in paths:
        source = REPO / name
        target = OUTPUT / 'build-sources' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        if digest(source) != digest(target):
            raise RuntimeError('Build-source copy differs')
        captured[name] = digest(source)
    scope = ('Controller9 with the signed native bridge utility closure correction, separately source-built SAN2 Squid correction, verified '
             'Debian engine and OpenSSH closures, and locally patched Linux6.12.117; '
             'runtime and installation qualification require separate exact-image receipts.')
    write_json(OUTPUT / 'BUILD-INPUTS.json', {
        'scope': scope, 'source_files_sha256': captured,
        'frozen_source_manifest_sha256': FROZEN,
        'all_frozen_inputs_verified_before_build': len(rows),
        'controller_sha256': CONTROLLER,
        'supplementary_input_manifest_sha256': digest(OUTPUT / 'SUPPLEMENTARY-INPUTS.json'),
    })
    shutil.copyfile(SOURCE / 'frozen-inputs.json', OUTPUT / 'SOURCE-INPUTS.json')
    shutil.copyfile(SOURCE / 'controller.json', OUTPUT / 'CONTROLLER-INPUT.json')
    commands = [
        [sys.executable, str(REPO / 'appliance/validation/build-initramfs.py'),
         '--deb-root', str(TOOLS), '--kernel-version', '6.12.117-aegis06.1',
         '--kernel-image', str(KERNEL / 'vmlinuz'),
         '--module-root', str(KERNEL / 'modules/lib/modules/6.12.117-aegis06.1'),
         '--kernel-provenance', str(KERNEL / 'BUILD-MANIFEST.json'),
         '--binary', str(controller), '--suricata',
         '--engine-root', str(BASE / 'aegis-tools/engines-root'),
         '--engine-provenance', str(BASE / 'aegis-tools/engine-package-provenance.json'),
         '--engine-source-origins', str(REPO / 'appliance/validation/native-engine-source-origins.json'),
         '--squid-override-root', str(SQUID / 'override-root'),
         '--squid-override-manifest', str(SQUID / 'utm-squid-override.json'),
         '--ssh-engine-root', str(BASE / 'aegis-tools/ssh-native/engines-root'),
         '--ssh-engine-provenance', str(BASE / 'aegis-tools/ssh-native/engine-package-provenance.json'),
         '--output', str(OUTPUT)],
        ['bash', str(REPO / 'appliance/validation/build-iso.sh'), str(TOOLS), str(OUTPUT)],
    ]
    write_json(OUTPUT / 'BUILD-INVOCATION.json', {'commands': commands,
        'orchestrator_sha256': digest(Path(__file__)),
        'native_squid_manifest_sha256': SQUID_MANIFEST,
        'runtime_qualified': False})
    started = time.monotonic()
    for phase, command in zip(['root', 'iso'], commands):
        print('Building candidate10 ' + phase, flush=True)
        with (OUTPUT / (phase + '-build.log')).open('xb') as log:
            subprocess.run(command, cwd=REPO, stdout=log, stderr=subprocess.STDOUT, check=True)
        verify_frozen(rows)
        if digest(controller) != CONTROLLER:
            raise RuntimeError('Controller changed while building')
    environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC',
                   'LD_LIBRARY_PATH': str(TOOLS / 'usr/lib/x86_64-linux-gnu')}
    squashfs = OUTPUT / 'rootfs.squashfs'
    extracted = subprocess.run([str(TOOLS / 'usr/bin/unsquashfs'), '-cat', str(squashfs),
                                'usr/bin/aegis'], env=environment, capture_output=True,
                               timeout=30, check=True)
    if hashlib.sha256(extracted.stdout).hexdigest() != CONTROLLER:
        raise RuntimeError('SquashFS does not contain the exact controller')
    listing = subprocess.run([str(TOOLS / 'usr/bin/unsquashfs'), '-lln', str(squashfs),
                              'usr/bin/aegis'], env=environment, capture_output=True,
                             timeout=30, check=True)
    (OUTPUT / 'controller-authority-metadata.txt').write_bytes(listing.stdout)
    lines = listing.stdout.decode().splitlines()
    for suffix in ['squashfs-root', 'squashfs-root/usr', 'squashfs-root/usr/bin',
                   'squashfs-root/usr/bin/aegis']:
        selected = [line for line in lines if line.split() and line.split()[-1] == suffix]
        if len(selected) != 1:
            raise RuntimeError('Cannot establish immutable controller ancestry')
        fields = selected[0].split()
        if fields[1] != '0/0' or fields[0] not in ['drwxr-xr-x', '-rwxr-xr-x']:
            raise RuntimeError('Unsafe immutable controller ancestry metadata')
    if identity(OUTPUT / 'root/usr/bin/aegis')['sha256'] != CONTROLLER:
        raise RuntimeError('Expanded staging differs from controller')
    verify_packaged_closure(environment)
    names = ['aegis-validation-x86_64-bios.iso', 'vmlinuz',
             'aegis-validation-initramfs.cpio.gz', 'rootfs.squashfs',
             'BUILD-MANIFEST.json', 'BUILD-INPUTS.json', 'BUILD-INVOCATION.json',
             'SOURCE-INPUTS.json', 'CONTROLLER-INPUT.json',
             'immutable-root/BUILD-MANIFEST.json', 'controller-authority-metadata.txt']
    names += ['SUPPLEMENTARY-INPUTS.json', 'BRIDGE-CLOSURE-CHECK.json', 'PACKAGED-ROOT-DELTA.json',
              'candidate9-root-inventory.json', 'candidate10-root-inventory.json']
    engine_provenance = BASE / 'aegis-tools/engine-package-provenance.json'
    ssh_provenance = BASE / 'aegis-tools/ssh-native/engine-package-provenance.json'
    report = {
        'schema_version': 3, 'kind': 'aegis-0.6-engineering-candidate10-image-composition',
        'scope': scope,
        'provenance': 'Signed-package Debian userland, separately verified OpenSSH closure, '
                      'catalogued source-built Aegis kernel, and signed-source-verified '
                      'locally patched Squid SAN2; not a full Buildroot source image',
        'files': {name: identity(OUTPUT / name) for name in names},
        'controller_sha256': CONTROLLER,
        'source_qualification_frozen_manifest_sha256': FROZEN,
        'source_archive_sha256': digest(SOURCE / 'frozen-inputs.tar.gz'),
        'supplementary_input_manifest_sha256': digest(OUTPUT / 'SUPPLEMENTARY-INPUTS.json'),
        'kernel_build_manifest_sha256': digest(KERNEL / 'BUILD-MANIFEST.json'),
        'native_engine_provenance_sha256': digest(engine_provenance),
        'native_engine_packages': len(json.loads(engine_provenance.read_text())['packages']),
        'native_ssh_provenance_sha256': digest(ssh_provenance),
        'native_ssh_packages': len(json.loads(ssh_provenance.read_text())['packages']),
        'native_squid_override_manifest_sha256': SQUID_MANIFEST,
        'native_squid_override': json.loads((SQUID / 'utm-squid-override.json').read_text()),
        'build_sources_unchanged': True,
        'all_frozen_inputs_verified_after_build': len(rows),
        'build_and_boot_sources_sha256': captured,
        'layout': 'verified-read-only-squashfs',
        'secure_boot_qualified': False, 'continuous_block_verification': False,
        'user_country_csv_embedded': False, 'disposable_qa_trust_embedded': False,
        'runtime_qualification': 'Pending separate native, BIOS/UEFI persistence and QA-only A/B receipts',
        'elapsed_seconds': round(time.monotonic() - started, 3),
    }
    verify_frozen(rows)
    write_json(OUTPUT / 'IMAGE-MANIFEST.json', report)
    print(json.dumps({'result': 'BUILT', 'image_manifest_sha256': digest(OUTPUT / 'IMAGE-MANIFEST.json'),
                      'controller_sha256': CONTROLLER, 'files': report['files'],
                      'runtime_qualified': False}), flush=True)


if __name__ == '__main__':
    main()
