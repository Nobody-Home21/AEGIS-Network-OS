#!/usr/bin/env python3
"""Copy the exact source package's MIME table to AEGIS's stable runtime path.

Buildroot's post-build phase runs as the ordinary build user. Its later fakeroot
archive assigns root ownership; this helper never changes host ownership.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile


MAXIMUM_BYTES = 256 * 1024
SOURCE = Path('etc/mime.conf')
DESTINATION = Path('usr/share/squid/mime.conf')


def real_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
        raise ValueError('Squid support directory is not an ordinary protected directory: ' + str(path))


def ordinary_table(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o7022
            or not 0 < info.st_size <= MAXIMUM_BYTES):
        raise ValueError('Squid MIME table is not an ordinary bounded protected file: ' + str(path))
    with path.open('rb') as stream:
        data = stream.read(MAXIMUM_BYTES + 1)
        after = os.fstat(stream.fileno())
    if (len(data) != info.st_size or len(data) > MAXIMUM_BYTES
            or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)):
        raise ValueError('Squid MIME table changed while it was read')
    return data


def normalize(target):
    target = Path(target).absolute()
    if target == Path('/'):
        raise ValueError('A dedicated Buildroot target is required')
    # Reject an alias at any ancestor, not only the leaf copied below.
    for directory in [*reversed(target.parents), target]:
        if directory.is_symlink():
            raise ValueError('Buildroot target ancestors must not be symlinks')
    real_directory(target)
    real_directory(target / 'etc')
    source = target / SOURCE
    data = ordinary_table(source)
    for relative in ['usr', 'usr/share', 'usr/share/squid']:
        directory = target / relative
        if not directory.exists() and not directory.is_symlink():
            directory.mkdir(mode=0o755)
        real_directory(directory)
    destination = target / DESTINATION
    if destination.exists() or destination.is_symlink():
        if ordinary_table(destination) != data:
            raise ValueError('Canonical Squid MIME table conflicts with the exact source package')
        destination.chmod(0o644)
    else:
        fd, temporary = tempfile.mkstemp(prefix='.aegis-mime-', dir=destination.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
            # Publish without replacing an unexpected concurrently created leaf.
            os.link(temporary, destination, follow_symlinks=False)
        finally:
            os.unlink(temporary)
    if ordinary_table(destination) != data:
        raise ValueError('Canonical Squid MIME table did not preserve source bytes')
    return {'source': str(SOURCE), 'destination': str(DESTINATION),
            'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'mode': '0644', 'image_owner': '0:0 (Buildroot fakeroot archive)'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(normalize(args.target), sort_keys=True))


if __name__ == '__main__':
    main()
