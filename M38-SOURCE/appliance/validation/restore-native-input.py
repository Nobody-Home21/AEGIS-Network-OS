#!/usr/bin/env python3
"""Restore one bounded archived diagnostic executable by exact content identity.

Use the original byte count/SHA-256 and archive SHA-256 from
ARCHIVED-NATIVE-INPUTS.json. No archive path or output name is trusted implicitly.
"""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import tempfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--archive-sha256', required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--expected-bytes', type=int, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if (not all(re.fullmatch(r'[0-9a-f]{64}', value) for value in
                [args.archive_sha256, args.expected_sha256])
            or not 1 <= args.expected_bytes <= 512 * 1024 * 1024):
        parser.error('Exact bounded archive and executable identities are required')
    if args.archive.is_symlink() or not args.archive.is_file():
        parser.error('The archive must be an ordinary file')
    if args.output.exists() or args.output.is_symlink():
        parser.error('The output must be a new path')
    if digest(args.archive) != args.archive_sha256:
        parser.error('Compressed archive identity differs')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(prefix='.native-restore-', dir=args.output.parent,
                                     delete=False) as target:
        temporary = Path(target.name)
        try:
            total = 0
            result = hashlib.sha256()
            first = b''
            with gzip.open(args.archive, 'rb') as source:
                while block := source.read(min(1024 * 1024, args.expected_bytes - total + 1)):
                    if not first:
                        first = block[:4]
                    total += len(block)
                    if total > args.expected_bytes:
                        raise RuntimeError('Decompressed diagnostic exceeds its exact size')
                    result.update(block)
                    target.write(block)
            if (first != b'\x7fELF' or total != args.expected_bytes
                    or result.hexdigest() != args.expected_sha256):
                raise RuntimeError('Decompressed diagnostic identity differs')
            target.flush()
            os.fsync(target.fileno())
            temporary.chmod(0o755)
            # A hard-link publication refuses a concurrently created output.
            os.link(temporary, args.output)
        finally:
            temporary.unlink(missing_ok=True)
    print('Restored exact diagnostic ELF; no execution was performed.')


if __name__ == '__main__':
    main()
