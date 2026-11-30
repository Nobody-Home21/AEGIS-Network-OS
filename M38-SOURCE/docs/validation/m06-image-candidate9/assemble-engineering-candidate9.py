#!/usr/bin/env python3
"""Assemble one hash-bound candidate; runtime qualification stays separate."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
SOURCE = BASE / 'aegis-validation-resumed/m06-source-candidate9-run2'
OUTPUT = BASE / 'aegis-engineering06-candidate9'
TOOLS = BASE / 'aegis-tools/debian-root'
KERNEL = BASE / 'aegis-kernel06/completed-r4'
SQUID = Path('/tmp/aegis-squid-native-build-san2')
CONTROLLER = 'aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b'
FROZEN = 'ce870e895d9fe222c4643cc703c7ea0c804437a8a5125425fbd26912731b7e98'
SQUID_MANIFEST = 'dd2bfd554348fa39cc0bcb3c704cb4c1e0d4e77984c201dc2fffd8c890538782'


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
    rows = frozen['inputs']
    verify_frozen(rows)
    controller = SOURCE / 'bin/aegis'
    if digest(controller) != CONTROLLER:
        raise RuntimeError('Controller identity changed')
    if digest(SQUID / 'utm-squid-override.json') != SQUID_MANIFEST:
        raise RuntimeError('Published SAN2 engine identity changed')
    OUTPUT.mkdir(mode=0o755)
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
    scope = ('Controller9 with the separately source-built SAN2 Squid correction, verified '
             'Debian engine and OpenSSH closures, and locally patched Linux6.12.117; '
             'runtime and installation qualification require separate exact-image receipts.')
    write_json(OUTPUT / 'BUILD-INPUTS.json', {
        'scope': scope, 'source_files_sha256': captured,
        'frozen_source_manifest_sha256': FROZEN,
        'all_frozen_inputs_verified_before_build': len(rows),
        'controller_sha256': CONTROLLER,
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
        print('Building candidate9 ' + phase, flush=True)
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
    names = ['aegis-validation-x86_64-bios.iso', 'vmlinuz',
             'aegis-validation-initramfs.cpio.gz', 'rootfs.squashfs',
             'BUILD-MANIFEST.json', 'BUILD-INPUTS.json', 'BUILD-INVOCATION.json',
             'SOURCE-INPUTS.json', 'CONTROLLER-INPUT.json',
             'immutable-root/BUILD-MANIFEST.json', 'controller-authority-metadata.txt']
    engine_provenance = BASE / 'aegis-tools/engine-package-provenance.json'
    ssh_provenance = BASE / 'aegis-tools/ssh-native/engine-package-provenance.json'
    report = {
        'schema_version': 3, 'kind': 'aegis-0.6-engineering-candidate9-image-composition',
        'scope': scope,
        'provenance': 'Signed-package Debian userland, separately verified OpenSSH closure, '
                      'catalogued source-built Aegis kernel, and signed-source-verified '
                      'locally patched Squid SAN2; not a full Buildroot source image',
        'files': {name: identity(OUTPUT / name) for name in names},
        'controller_sha256': CONTROLLER,
        'source_qualification_frozen_manifest_sha256': FROZEN,
        'source_archive_sha256': 'e3f262028c9de1f2f0644c6e4fa5649b8fe22fbe6b9b55e7ccd3b51442304a45',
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
