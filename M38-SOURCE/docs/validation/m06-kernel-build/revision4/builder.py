#!/usr/bin/env python3
"""Build one complete AEGIS 0.6 kernel/module ABI from hash-bound Linux sources."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import time

SOURCE_SHA256 = '74e99aa5e60e242e0a165fed8cb2ea0d054bf7a401f01861d403d75733456613'
BASE_CONFIG_SHA256 = 'b4177b72f69742872a8328105d12b45df52eab45c8eb8667fbb621ca289003f2'
PROJECT = Path(__file__).resolve().parents[2]


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-archive', type=Path, required=True)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--development-root', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--resume', action='store_true',
                        help='Incrementally rebuild a recognized completed output; preserve its previous receipts')
    args = parser.parse_args()
    if not 1 <= args.jobs <= 8:
        parser.error('Build jobs must be between one and eight')
    if args.source_archive.is_symlink() or digest(args.source_archive) != SOURCE_SHA256:
        parser.error('The exact verified Linux6.12.117 source archive is required')
    base = PROJECT / 'docs/validation/source-kernel.config'
    if digest(base) != BASE_CONFIG_SHA256:
        parser.error('Base kernel configuration changed')
    output = args.output_dir.resolve()
    patch_helper = PROJECT/'appliance/buildroot/board/x86_64/verify-kernel-patches.py'
    patch_spec = importlib.util.spec_from_file_location('aegis_kernel_patches', patch_helper)
    patches = importlib.util.module_from_spec(patch_spec)
    patch_spec.loader.exec_module(patches)
    patch_catalog = patches.load_catalog()
    if patch_catalog['source_archive_sha256'] != SOURCE_SHA256:
        parser.error('Kernel patches target a different upstream source archive')
    expected_version = '6.12.117' + patch_catalog['kernel_localversion']
    source = output / 'linux-6.12.117'
    build = output / 'build/linux-6.12.117-aegis06'
    install = output / 'modules'
    previous_identity = None
    if args.resume:
        previous = output / 'BUILD-MANIFEST.json'
        if output.is_symlink() or not previous.is_file() or not (source / 'Makefile').is_file():
            parser.error('A complete recognized kernel output is required for --resume')
        old = json.loads(previous.read_text())
        previous_patches = old.get('source_patches', [])
        if previous_patches not in [[], patch_catalog['patches']]:
            parser.error('Previous source patches differ from the explicit current catalog')
        patched_files = {name: identity for patch in previous_patches
                         for name, identity in patch['files'].items()}
        if (old.get('source_archive_sha256') != SOURCE_SHA256
                or old.get('base_configuration_sha256') != BASE_CONFIG_SHA256
                or old.get('all_selected_modules_rebuilt') is not True
                or old.get('configuration_sha256') != digest(build / '.config')
                or old.get('kernel_sha256') != digest(build / 'arch/x86/boot/bzImage')):
            parser.error('Previous kernel output differs from its completed receipt')
        # Every source file must match upstream, except the exact catalogued
        # AEGIS changes already bound by the previous completed receipt.
        with tarfile.open(args.source_archive, 'r:xz') as archive:
            for member in archive:
                if not member.isfile():
                    continue
                name = Path(member.name)
                if name.is_absolute() or '..' in name.parts:
                    parser.error('Invalid source archive member')
                existing = output / name
                if existing.is_symlink() or not existing.is_file():
                    parser.error('Kernel source member is missing or replaced: ' + str(name))
                with archive.extractfile(member) as expected:
                    expected_digest = hashlib.file_digest(expected, 'sha256').hexdigest()
                    relative = str(name.relative_to('linux-6.12.117'))
                    if relative in patched_files:
                        if expected_digest != patched_files[relative]['upstream_sha256']:
                            parser.error('Patch catalog differs from the pinned upstream source')
                        expected_digest = patched_files[relative]['patched_sha256']
                    if digest(existing) != expected_digest:
                        parser.error('Kernel source differs from the pinned archive: ' + str(name))
        previous_identity = digest(previous)
        history = output / 'history' / previous_identity
        history.mkdir(parents=True, exist_ok=False)
        for name in ['BUILD-MANIFEST.json', 'configuration-check.json']:
            shutil.copy2(output / name, history / name)
        if (output/'kernel-patch-verification.json').is_file():
            shutil.copy2(output/'kernel-patch-verification.json', history/'kernel-patch-verification.json')
        shutil.copy2(build / '.config', history / 'kernel.config')
        if install.is_symlink():
            parser.error('Module output must be a real directory')
        # modules_install must not retain modules that became built-in or were
        # deselected by the new configuration.
        if install.exists(): shutil.rmtree(install)
        previous.unlink()
    else:
        if output.exists():
            parser.error('Output directory must be new; preserve previous build evidence')
        output.mkdir(parents=True)
        with tarfile.open(args.source_archive, 'r:xz') as archive:
            archive.extractall(output, filter='data')
        build.mkdir(parents=True)
    subprocess.run(['python3', str(patch_helper), '--source-dir', str(source), '--mode', 'apply',
                    '--output', str(output/'kernel-patch-verification.json')], check=True)
    shutil.copyfile(base, build / '.config')
    tool, development = args.tool_root.resolve(), args.development_root.resolve()
    env = dict(os.environ)
    env.update(PATH=str(tool/'usr/bin')+':'+str(tool/'usr/sbin')+':'+env['PATH'],
               LD_LIBRARY_PATH=str(development/'usr/lib/x86_64-linux-gnu')+':'+str(tool/'usr/lib/x86_64-linux-gnu'),
               BISON_PKGDATADIR=str(tool/'usr/share/bison'), M4=str(tool/'usr/bin/m4'),
               PKG_CONFIG_PATH=str(development/'usr/lib/x86_64-linux-gnu/pkgconfig'),
               PKG_CONFIG_SYSROOT_DIR=str(development),
               HOSTCFLAGS='-O2 -idirafter '+str(development/'usr/include')+' -idirafter '+str(development/'usr/include/x86_64-linux-gnu'),
               HOSTLDFLAGS='-L'+str(development/'usr/lib/x86_64-linux-gnu'),
               KBUILD_BUILD_USER='aegis', KBUILD_BUILD_HOST='aegis-0.6',
               KBUILD_BUILD_TIMESTAMP='Wed Nov 25 00:00:00 UTC 2026', KBUILD_BUILD_VERSION='1',
               SOURCE_DATE_EPOCH='1795564800')
    log = output / 'build.log'
    def run(command):
        with log.open('a') as stream:
            stream.write('\nCOMMAND '+repr([str(v) for v in command])+'\n'); stream.flush()
            subprocess.run([str(v) for v in command], cwd=source, env=env,
                           stdout=stream, stderr=subprocess.STDOUT, check=True)
    fragment = PROJECT/'appliance/buildroot/board/x86_64/linux.fragment'
    configuration = []
    for line in fragment.read_text().splitlines():
        match = re.fullmatch(r'CONFIG_([A-Za-z0-9_]+)=(.*)', line)
        disabled = re.fullmatch(r'# CONFIG_([A-Za-z0-9_]+) is not set', line)
        if match:
            key,value = match.groups()
            if value == 'y': configuration += ['--enable', key]
            elif value == 'm': configuration += ['--module', key]
            elif value.startswith('"') and value.endswith('"'): configuration += ['--set-str', key, value[1:-1]]
            else: configuration += ['--set-val', key, value]
        elif disabled: configuration += ['--disable', disabled[1]]
    start = time.monotonic()
    run([source/'scripts/config','--file',build/'.config',*configuration])
    run(['make','O='+str(build),'olddefconfig'])
    run(['python3',PROJECT/'appliance/buildroot/board/x86_64/verify-kernel-config.py',
         '--build-dir',build.parent,'--fragment',fragment,'--output',output/'configuration-check.json'])
    print('Kernel configuration passed required controls',flush=True)
    run(['make','O='+str(build),'-j'+str(args.jobs),'bzImage','modules'])
    run(['make','O='+str(build),'INSTALL_MOD_PATH='+str(install),
         'DEPMOD='+str(tool/'usr/sbin/depmod'),'modules_install'])
    version = (build/'include/config/kernel.release').read_text().strip()
    if version != expected_version:
        raise RuntimeError('Unexpected rebuilt kernel ABI identity')
    module_root = install/'lib/modules'/version
    for name in ['build','source']:
        path=module_root/name
        if path.is_symlink(): path.unlink()
    modules=[]
    for path in sorted(module_root.rglob('*')):
        if path.is_file():
            if path.suffix == '.ko' and ('vermagic='+version+' ').encode() not in path.read_bytes():
                raise RuntimeError('Module ABI does not match the rebuilt kernel')
            modules.append({'path':str(path.relative_to(module_root)),'bytes':path.stat().st_size,'sha256':digest(path)})
    kernel=build/'arch/x86/boot/bzImage'
    report={'schema_version':1,'kind':'complete-selected-kernel-and-module-rebuild','kernel_version':version,
            'source_archive_sha256':digest(args.source_archive),'base_configuration_sha256':digest(base),
            'fragment_sha256':digest(fragment),'configuration_sha256':digest(build/'.config'),
            'kernel_sha256':digest(kernel),'kernel_bytes':kernel.stat().st_size,
            'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],
            'builder_sha256':digest(Path(__file__)),'all_selected_modules_rebuilt':True,
            'source_patches':patch_catalog['patches'],
            'patch_catalog_sha256':digest(patches.CATALOG),
            'patch_verification_sha256':digest(output/'kernel-patch-verification.json'),
            'incremental_from_manifest_sha256':previous_identity,
            'modules':modules,'runtime_qualified':False,'elapsed_seconds':round(time.monotonic()-start,2)}
    (output/'BUILD-MANIFEST.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)


if __name__ == '__main__':
    main()
