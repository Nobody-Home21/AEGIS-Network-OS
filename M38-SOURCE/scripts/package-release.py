#!/usr/bin/env python3
"""Package explicit source paths and a release executable; never include state.

Checksums establish local byte integrity, not publisher signatures. The optional
validation ISO remains a separately identified engineering artifact.
"""
import argparse
import hashlib
import json
import shutil
import stat
import tomllib
import zipfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('--binary', type=Path, default=Path('target/release/aegis'))
parser.add_argument('--output-dir', type=Path, required=True)
parser.add_argument('--validation-iso', type=Path)
parser.add_argument('--source-iso', type=Path)
parser.add_argument('--additional-artifact', type=Path, action='append', default=[],
                    help='Explicit accompanying source/notices artifact to copy and checksum')
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
version = tomllib.loads((root/'Cargo.toml').read_text())['package']['version']


def regular_input(path, label):
    # Check the supplied leaf before resolve() would erase its symlink identity.
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f'{label} must be a regular non-symlink file.')
    return path.resolve()


binary = regular_input(args.binary, 'Release executable')
validation_iso = regular_input(args.validation_iso, 'Validation ISO') if args.validation_iso else None
source_iso = regular_input(args.source_iso, 'Source ISO') if args.source_iso else None
out = args.output_dir.resolve()
directories = [root / name for name in ['src', 'web', 'config', 'tests', 'scripts', 'appliance', 'docs', 'third-party']]
for directory in directories:
    # rglob() follows a symlink used as its starting directory. Reject it before
    # enumeration; inspecting only the returned file leaves would miss this.
    if directory.is_symlink() or not directory.is_dir():
        raise SystemExit(f'Package source root must be an ordinary directory: {directory.name}')
    if out.is_relative_to(directory):
        raise SystemExit(f'Package output directory must be outside source root: {directory.name}')
out.mkdir(parents=True, exist_ok=True)

paths = [root / name for name in [
    '.gitignore', 'Cargo.toml', 'Cargo.lock', 'Makefile', 'LICENSE', 'NOTICE',
    'README.md', 'SECURITY.md', 'package.json', 'package-lock.json',
]]
for directory in directories:
    paths.extend(p for p in directory.rglob('*')
                 if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc')
paths = sorted(set(paths))
records = []
archive = out / f'aegis-network-os-{version}.zip'
with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for source, relative in [(p, p.relative_to(root)) for p in paths] + [(binary, Path('bin/aegis'))]:
        if source.is_symlink():
            raise SystemExit(f'Refusing package symlink: {relative}')
        data = source.read_bytes()
        name = 'aegis-network-os/' + relative.as_posix()
        info = zipfile.ZipInfo(name, date_time=(2026, 11, 24, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        executable = source.stat().st_mode & stat.S_IXUSR
        info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
        z.writestr(info, data)
        records.append({'path':relative.as_posix(),'bytes':len(data),
                        'sha256':hashlib.sha256(data).hexdigest()})
    manifest = json.dumps({'release':version,'class':'engineering appliance',
                           'files':records},indent=2)+'\n'
    info = zipfile.ZipInfo('aegis-network-os/RELEASE-MANIFEST.json', date_time=(2026, 11, 24, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    z.writestr(info, manifest)
with zipfile.ZipFile(archive) as z:
    if z.testzip() is not None:
        raise SystemExit('Archive verification failed.')
artifacts = [archive]
if validation_iso:
    source = validation_iso
    destination = out / f'aegis-{version}-validation-x86_64.iso'
    if source != destination:
        shutil.copyfile(source, destination)
    artifacts.append(destination)
if source_iso:
    source = source_iso
    destination = out / f'aegis-{version}-source-x86_64.iso'
    if source != destination:
        shutil.copyfile(source, destination)
    artifacts.append(destination)
for supplied in args.additional_artifact:
    if supplied.is_symlink() or not supplied.is_file():
        raise SystemExit('Additional artifacts must be regular non-symlink files.')
    source = supplied.resolve()
    destination = out / source.name
    if destination in artifacts or destination.name == 'SHA256SUMS.txt':
        raise SystemExit(f'Additional artifact collides with a release output: {source.name}')
    if source != destination:
        shutil.copyfile(source, destination)
    artifacts.append(destination)
checksums = []
for path in artifacts:
    digest = hashlib.file_digest(path.open('rb'), 'sha256').hexdigest()
    checksums.append(f'{digest}  {path.name}')
    print(json.dumps({'file':str(path),'bytes':path.stat().st_size,'sha256':digest}))
(out/'SHA256SUMS.txt').write_text('\n'.join(checksums)+'\n')
print(json.dumps({'source_files':len(records),'checksums':str(out/'SHA256SUMS.txt')}))
