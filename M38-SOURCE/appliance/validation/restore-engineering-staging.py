#!/usr/bin/env python3
"""Restore ordinary engineering staging from an exact preserved full-newc input.

The target owners remain encoded in the archive, not applied to the host.
Only the two explicit device records added by the engineering serializer are
omitted: that serializer creates them again when reproducing the archive.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import stat


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-archive', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{64}', args.expected_sha256):
        parser.error('An exact archive SHA-256 is required')
    if args.output_dir.exists() or args.output_dir.is_symlink():
        parser.error('The restored staging directory must be new')
    spec = importlib.util.spec_from_file_location('aegis_staging_archive',
        Path(__file__).with_name('build-squashfs-root.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = module.load_records(args.input_archive, args.expected_sha256)
    args.output_dir.mkdir(parents=True, mode=0o755, exist_ok=False)
    for name, entry in sorted(rows.items()):
        fields, data = entry['fields'], entry['data']
        if name in ['dev/console', 'dev/null']:
            expected = [5, 1] if name == 'dev/console' else [1, 3]
            if not stat.S_ISCHR(fields[1]) or fields[9:11] != expected:
                raise RuntimeError('Unexpected engineering device record')
            continue
        if fields[2:4] != [0, 0] or fields[4] != 1:
            raise RuntimeError('Unexpected engineering owner or hard-link contract')
        target = args.output_dir / name
        for parent in target.relative_to(args.output_dir).parents:
            if parent == Path('.'):
                continue
            if (args.output_dir / parent).is_symlink():
                raise RuntimeError('Refusing to extract beneath a symbolic link')
        if stat.S_ISDIR(fields[1]):
            target.mkdir(mode=stat.S_IMODE(fields[1]), exist_ok=False)
            target.chmod(stat.S_IMODE(fields[1]))
        elif stat.S_ISREG(fields[1]):
            with target.open('xb') as stream:
                stream.write(data)
            target.chmod(stat.S_IMODE(fields[1]))
        elif stat.S_ISLNK(fields[1]):
            os.symlink(data.decode('utf-8'), target)
        else:
            raise RuntimeError('Unexpected staging filesystem object')
    print('Restored exact ordinary engineering staging; no host owners or device nodes changed.')


if __name__ == '__main__':
    main()
