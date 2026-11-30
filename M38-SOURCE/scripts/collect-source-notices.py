#!/usr/bin/env python3
"""Collect Buildroot licenses and sources without archiving a live build tree.

Buildroot's generic local-source legal collector does not apply the package's
normal rsync exclusions. Pointing it at a project containing its own output
directory can recursively copy that output. This wrapper uses the completed
controller source/vendor snapshot and leaves the qualified image unchanged.
"""
import argparse
import fcntl
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build_dir', type=Path, help='Completed Buildroot output directory')
    parser.add_argument('--images', type=Path,
                        help='Explicit reviewed image directory; defaults to build_dir/images')
    args = parser.parse_args()
    build = args.build_dir.resolve(strict=True)
    images = args.images.resolve(strict=True) if args.images else build / 'images'
    manifest = json.loads((images / 'BUILD-MANIFEST.json').read_text())
    if manifest['kind'] != 'source-built-buildroot-appliance':
        parser.error('a completed source appliance build is required')
    version = manifest['release']['version']
    if not re.fullmatch(r'[A-Za-z0-9._+-]+', version):
        parser.error('invalid controller release identity')
    source = build / 'build' / ('aegis-' + version)
    if not (source / '.stamp_installed').is_file():
        parser.error('the completed controller source/vendor snapshot is required')
    expected = {name: record['sha256'] for name, record in manifest['files'].items()}
    for name, value in expected.items():
        if Path(name).name != name or name in {'.', '..'}:
            parser.error('manifest image paths must be plain filenames')
        if digest(images / name) != value:
            parser.error('image input does not match its completed build manifest: ' + name)
    with (build.parent / '.aegis-build.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error('another build or notice collector owns this output tree')
        with tempfile.TemporaryDirectory(prefix='aegis-notice-source-', dir=build / 'build') as temporary:
            snapshot = Path(temporary)
            for name in ['Cargo.toml', 'Cargo.lock', 'LICENSE']:
                shutil.copy2(source / name, snapshot / name)
            for name in ['src', 'web', 'vendor', '.cargo']:
                shutil.copytree(source / name, snapshot / name, symlinks=True)
            notice = Path(__file__).resolve().parent.parent / 'NOTICE'
            if notice.is_file():
                shutil.copy2(notice, snapshot / 'NOTICE')
            # Buildroot prints some warnings only to the build log and removes
            # its temporary .warnings file after writing README. Preserve both
            # sources instead of mistaking the absent temporary file for a
            # warning-free collection.
            log_path = build / 'legal-info-collection.log'
            command = ['make', '--no-print-directory', '-C', str(build),
                       'AEGIS_SITE=' + str(snapshot), 'legal-info']
            with log_path.open('w') as log:
                process = subprocess.Popen(command, text=True, stdout=subprocess.PIPE,
                                           stderr=subprocess.STDOUT)
                assert process.stdout is not None
                for line in process.stdout:
                    log.write(line)
                    sys.stdout.write(line)
                result = process.wait()
            if result:
                raise subprocess.CalledProcessError(result, command)
        legal = build / 'legal-info'
        supplements = []
        archives = list((build.parent / 'downloads').glob('buildroot-*.tar.xz'))
        if len(archives) == 1:
            destination = legal / 'buildroot-source' / archives[0].name
            destination.parent.mkdir(exist_ok=True)
            shutil.copy2(archives[0], destination)
            supplements.append({'path': str(destination.relative_to(legal)),
                                'sha256': digest(destination),
                                'purpose': 'Pinned Buildroot framework archive omitted by its generic legal collector'})
        for name, value in expected.items():
            if digest(images / name) != value:
                raise RuntimeError('qualified image changed during notice collection: ' + name)
        warning_sources = [(legal / 'README').read_text(), log_path.read_text()]
        if (legal / '.warnings').exists():
            warning_sources.append((legal / '.warnings').read_text())
        warnings = list(dict.fromkeys(line.strip() for contents in warning_sources
                                      for line in contents.splitlines()
                                      if line.strip().startswith('WARNING:')))
        report = {'schema_version': 1, 'release': version,
                  'image_hashes_unchanged': expected,
                  'controller_archive_scope': 'Actual built Cargo manifests, license, source, web assets and complete vendored dependency tree',
                  'buildroot_warnings': warnings, 'supplements': supplements,
                  'scope': 'Collected provenance and notices; not a legal opinion or blanket compliance certification'}
        (legal / 'collection.json').write_text(json.dumps(report, indent=2) + '\n')
        print('Collected source notices and archives at ' + str(legal))
        if warnings:
            print('\n'.join(warnings))


if __name__ == '__main__':
    main()
