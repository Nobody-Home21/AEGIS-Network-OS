#!/usr/bin/env python3
"""Restore the verified cache into its retained root without replacing locks."""
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tarfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
ROOT = Path('/tmp/aegis-candidate9-release-target')
LINK = BASE / 'aegis-work/aegis-network-os/target/release'
PROOF = BASE / 'aegis-work/aegis-network-os/docs/validation/m06-release-cache-compaction-r3'
ARCHIVE = BASE / 'aegis-cache-restoration-r3/aegis-0.6-candidate9-rust-build-cache.tar.zst'
OUT = BASE / 'aegis-cache-restoration-r3'
LOCKS = ('.cargo-lock', '.cargo-artifact-lock', '.cargo-build-lock')


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def identity(path):
    s = path.lstat()
    return [s.st_dev, s.st_ino]


def main():
    receipt = json.loads((PROOF / 'RESULTS.json').read_text())
    rows = json.loads((PROOF / 'CONTENTS.json').read_text())
    assert digest(PROOF / 'CONTENTS.json') == receipt['contents_manifest_sha256']
    assert receipt['result'] == 'PASS'
    assert ARCHIVE.stat().st_size == receipt['archive_bytes']
    assert digest(ARCHIVE) == receipt['archive_sha256']
    assert os.getxattr(ARCHIVE, 'user.library-file-id') == b'libfile_2f020326950481919ad03947da5e73b2'
    assert os.getxattr(ARCHIVE, 'user.library-file-version') == b'1'
    assert not ROOT.is_symlink() and LINK.is_symlink() and LINK.resolve() == ROOT
    assert identity(ROOT) == receipt['root_identity']
    assert set(p.name for p in ROOT.iterdir()) == set(LOCKS)
    wanted = {row['path']: row for row in rows}
    assert len(wanted) == len(rows)
    for row in rows:
        path = PurePosixPath(row['path'])
        assert not path.is_absolute() and '..' not in path.parts
        assert row['kind'] in ('dir', 'file')
        assert (row['uid'], row['gid']) == (os.getuid(), os.getgid())
    held = []
    child = None
    try:
        for name in LOCKS:
            assert identity(ROOT / name) == receipt['lock_identities'][name]
            handle = os.open(ROOT / name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(handle)
            assert os.fstat(handle).st_size == 0
        child = subprocess.Popen(['/usr/bin/zstd', '-d', '--long=27', '--stdout', str(ARCHIVE)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        seen = set()
        with tarfile.open(fileobj=child.stdout, mode='r|') as source:
            for member in source:
                name = member.name.rstrip('/') or '.'
                assert name in wanted and name not in seen
                row = wanted[name]
                assert (member.mode, member.uid, member.gid) == (row['mode'], row['uid'], row['gid'])
                target = ROOT / name
                if row['kind'] == 'dir':
                    assert member.isdir()
                    if name != '.':
                        target.mkdir(mode=row['mode'])
                elif member.islnk():
                    assert member.linkname in seen
                    prior = wanted[member.linkname]
                    assert prior['kind'] == 'file' and prior['bytes'] == row['bytes']
                    assert prior['sha256'] == row['sha256'] and name not in LOCKS
                    os.link(ROOT / member.linkname, target, follow_symlinks=False)
                else:
                    assert member.isfile() and member.size == row['bytes']
                    h = hashlib.sha256()
                    length = 0
                    stream = None if name in LOCKS else target.open('xb')
                    try:
                        with source.extractfile(member) as data:
                            while block := data.read(1024 * 1024):
                                length += len(block)
                                assert length <= row['bytes']
                                h.update(block)
                                if stream is not None:
                                    stream.write(block)
                    finally:
                        if stream is not None:
                            stream.close()
                    assert length == row['bytes'] and h.hexdigest() == row['sha256']
                os.chmod(target, row['mode'], follow_symlinks=False)
                seen.add(name)
        child.stdout.close()
        error = child.stderr.read()
        assert child.wait() == 0, error
        assert seen == set(wanted)
        for row in sorted(rows, key=lambda r: len(PurePosixPath(r['path']).parts), reverse=True):
            os.utime(ROOT / row['path'], ns=(row['mtime_ns'], row['mtime_ns']), follow_symlinks=False)
        actual_names = {'.'} | {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*')}
        assert actual_names == set(wanted)
        for row in rows:
            target = ROOT / row['path']; info = target.lstat()
            assert (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_mtime_ns) == (
                row['mode'], row['uid'], row['gid'], row['mtime_ns'])
            if row['kind'] == 'file':
                assert stat.S_ISREG(info.st_mode) and info.st_size == row['bytes']
                assert digest(target) == row['sha256']
            else:
                assert stat.S_ISDIR(info.st_mode)
        assert identity(ROOT) == receipt['root_identity']
        assert all(identity(ROOT / name) == receipt['lock_identities'][name] for name in LOCKS)
        result = {'result': 'PASS', 'library_file_id': 'libfile_2f020326950481919ad03947da5e73b2',
                  'library_version': 1, 'archive_sha256': receipt['archive_sha256'],
                  'entries': len(rows), 'logical_file_bytes': receipt['logical_file_bytes'],
                  'all_bytes_modes_owners_nanosecond_mtimes_verified': True,
                  'root_and_three_lock_inodes_retained': True,
                  'logical_release_symlink_retained': True,
                  'compiler_coordination': 'All agents held compilation through restoration; both flock and fcntl locks held.',
                  'scope': 'Build cache only; no product, native image, host network or account mutation.'}
        (OUT / 'RESTORED.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result), flush=True)
    finally:
        if child is not None and child.poll() is None:
            child.kill(); child.wait()
        for handle in reversed(held):
            os.close(handle)


if __name__ == '__main__':
    main()
