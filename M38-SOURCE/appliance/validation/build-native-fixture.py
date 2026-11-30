#!/usr/bin/env python3
"""Build an explicitly diagnostic, read-only ISO from named fixture inputs.

The manifest binds every regular file and symlink, the builder and final ISO.
No fixture is copied into the production appliance. Mount only in a disposable
guest, and invoke one recorded entrypoint through native-engine-guest-check.py.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--input', action='append', required=True,
                        help='One ISO-root basename=local file or directory; repeat as needed')
    args = parser.parse_args()
    report_path = args.output.with_suffix('.manifest.json')
    if args.output.exists() or report_path.exists():
        parser.error('A new diagnostic ISO and manifest path are required')
    mappings = []
    names = set()
    records = []
    for mapping in args.input:
        name, separator, value = mapping.partition('=')
        if not separator or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', name) or name in names:
            parser.error('Each input needs a unique safe ISO-root basename')
        names.add(name)
        source = Path(value).absolute()
        if source.is_symlink() or not source.exists():
            parser.error('Top-level fixture input must be an existing regular file or directory')
        mappings.append((name, source))
        paths = sorted(source.rglob('*')) if source.is_dir() else [source]
        for path in paths:
            target = name + ('/' + str(path.relative_to(source)) if source.is_dir() else '')
            if path.is_symlink():
                records.append({'path': target, 'kind': 'symlink', 'target': os.readlink(path)})
            elif path.is_file():
                records.append({'path': target, 'kind': 'file', 'bytes': path.stat().st_size,
                                'mode': oct(path.stat().st_mode & 0o7777), 'sha256': digest(path)})
            elif not path.is_dir():
                parser.error('Device, socket and FIFO inputs are not accepted')
    tools = args.tool_root.resolve()
    environment = dict(os.environ, LD_LIBRARY_PATH=str(tools / 'usr/lib/x86_64-linux-gnu'))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    command = [str(tools / 'usr/bin/xorriso'), '-as', 'mkisofs', '-quiet', '-R',
               '-V', 'AEGIS_NATIVE_DIAGNOSTIC', '-o', str(args.output), '-graft-points']
    command += [name + '=' + str(source) for name, source in mappings]
    subprocess.run(command, env=environment, check=True)
    report = {'schema_version': 1, 'purpose': 'Read-only diagnostic medium; not a release image',
              'builder_sha256': digest(Path(__file__)), 'iso_sha256': digest(args.output),
              'iso_bytes': args.output.stat().st_size, 'inputs': records}
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'iso': str(args.output), 'sha256': report['iso_sha256'],
                      'bytes': report['iso_bytes'], 'recorded_inputs': len(records)}))


if __name__ == '__main__':
    main()
