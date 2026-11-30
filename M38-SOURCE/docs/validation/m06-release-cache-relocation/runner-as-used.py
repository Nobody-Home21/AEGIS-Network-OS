#!/usr/bin/env python3
"""Relocate an idle reconstructible Cargo cache while preserving logical paths."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
SOURCE = BASE / 'aegis-work/aegis-network-os/target/release'
TARGET = Path('/tmp/aegis-candidate9-release-target')
OUT = BASE / 'aegis-validation-resumed/m06-release-cache-relocation'
LOCKS = ('.cargo-lock', '.cargo-artifact-lock', '.cargo-build-lock')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def idle():
    active = []
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit(): continue
        try: name = (proc / 'comm').read_text().strip()
        except (OSError, UnicodeError): continue
        if name in ('cargo', 'rustc', 'rustdoc'): active.append((proc.name, name))
    if active: raise RuntimeError('compiler activity prevents relocation: ' + repr(active))


def inventory(root):
    result = []
    for path in [root] + sorted(root.rglob('*')):
        info = path.lstat()
        kind = 'file' if stat.S_ISREG(info.st_mode) else 'dir' if stat.S_ISDIR(info.st_mode) else 'link' if stat.S_ISLNK(info.st_mode) else 'special'
        if kind == 'special': raise RuntimeError('special cache entry')
        row = {'path': path.relative_to(root).as_posix(), 'kind': kind,
               'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
               'mtime_ns': info.st_mtime_ns}
        if kind == 'file': row.update(bytes=info.st_size, sha256=digest(path))
        if kind == 'link': row['target'] = os.readlink(path)
        result.append(row)
    return result


def acquire(root):
    held = []
    for name in LOCKS:
        path = root / name
        handle = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        held.append(handle)
    return held


def main():
    if SOURCE.is_symlink() or not SOURCE.is_dir() or TARGET.exists():
        raise RuntimeError('unexpected cache path state')
    idle()
    OUT.mkdir(exist_ok=False)
    held = acquire(SOURCE)
    try:
        before = inventory(SOURCE)
        (OUT / 'BEFORE.json').write_text(json.dumps(before, indent=2) + '\n')
        shutil.copytree(SOURCE, TARGET, symlinks=True, copy_function=shutil.copy2)
        held += acquire(TARGET)
        if inventory(TARGET) != before or inventory(SOURCE) != before:
            raise RuntimeError('cache copy readback failed or source changed')
        idle()
        receipt = {'result': 'VERIFIED_COPY', 'source_logical_path': str(SOURCE),
                   'new_physical_path': str(TARGET), 'entries': len(before),
                   'logical_file_bytes': sum(row.get('bytes', 0) for row in before),
                   'complete_contents_modes_owners_times_and_links_verified': True,
                   'old_and_new_cache_locks_held': list(LOCKS),
                   'source_inventory_sha256': digest(OUT / 'BEFORE.json'),
                   'compiler_activity_absent': True,
                   'scope': 'Build outputs only; repository source, images, preserved controllers and diagnostic artifacts are outside this relocation.'}
        with (OUT / 'RESULTS.json').open('x') as handle:
            handle.write(json.dumps(receipt, indent=2) + '\n'); handle.flush(); os.fsync(handle.fileno())
        saved = SOURCE.with_name('release-relocation-original')
        if saved.exists(): raise RuntimeError('unexpected previous relocation tree')
        SOURCE.rename(saved)
        try: SOURCE.symlink_to(TARGET, target_is_directory=True)
        except BaseException:
            saved.rename(SOURCE)
            raise
        if inventory(saved) != before or inventory(TARGET) != before:
            raise RuntimeError('post-switch cache verification failed; originals retained')
        shutil.rmtree(saved)
        receipt.update(result='PASS', original_cache_duplicate_removed=True,
                       logical_path_preserved_as_verified_symlink=SOURCE.is_symlink() and SOURCE.resolve() == TARGET)
        (OUT / 'RESULTS.json').write_text(json.dumps(receipt, indent=2) + '\n')
        (OUT / 'runner-as-used.py').write_bytes(Path(__file__).read_bytes())
        print(json.dumps(receipt), flush=True)
    finally:
        for handle in reversed(held): os.close(handle)


if __name__ == '__main__': main()
