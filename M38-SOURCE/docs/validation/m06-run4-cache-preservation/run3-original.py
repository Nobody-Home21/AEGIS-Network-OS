#!/usr/bin/env python3
"""Preserve an idle completed-run3 Cargo cache; never reclaim before a durable save."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
ROOT = Path('/tmp/aegis-candidate9-release-target')
LINK = BASE / 'aegis-work/aegis-network-os/target/release'
OUT = Path('/tmp/aegis-candidate10-run3-release-cache-archive')
LOCKS = ('.cargo-lock', '.cargo-artifact-lock', '.cargo-build-lock')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def inventory():
    result = []
    for path in [ROOT] + sorted(ROOT.rglob('*')):
        info = path.lstat()
        kind = 'file' if stat.S_ISREG(info.st_mode) else 'dir' if stat.S_ISDIR(info.st_mode) else 'link' if stat.S_ISLNK(info.st_mode) else 'special'
        if kind == 'special': raise RuntimeError('special cache entry')
        row = {'path': path.relative_to(ROOT).as_posix(), 'kind': kind,
               'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
               'mtime_ns': info.st_mtime_ns}
        if kind == 'file': row.update(bytes=info.st_size, sha256=digest(path))
        if kind == 'link': row['target'] = os.readlink(path)
        result.append(row)
    return result


def require_idle():
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit(): continue
        try: name = (proc / 'comm').read_text().strip()
        except (OSError, UnicodeError): continue
        if name in ('cargo', 'rustc', 'rustdoc'):
            raise RuntimeError('compiler active during cache compaction')


def main():
    if not LINK.is_symlink() or LINK.resolve() != ROOT or ROOT.is_symlink():
        raise RuntimeError('unexpected cache path identity')
    require_idle()
    source = Path('/tmp/aegis-source-candidate10-run3/source-results.json')
    result = json.loads(source.read_text())
    if (result.get('result') != 'PASS' or result.get('all_inputs_unchanged') is not True
            or result.get('production_inputs_unchanged') is not True
            or result.get('frozen_manifest_sha256') != '9cc49c73d68ea091dd6a81455a3f1675d8d692038855cffb8aa4134f69059e40'
            or result.get('controller', {}).get('sha256') != '45ee2a38c00d4a73c745861cdc836eed513da875aa739b1bbfc940f0bf3907dc'):
        raise RuntimeError('complete exact-source PASS is required before cache preservation')
    OUT.mkdir(exist_ok=False)
    held = []
    try:
        lock_ids = {}
        for name in LOCKS:
            handle = os.open(ROOT / name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(handle)
            st = os.fstat(handle)
            if st.st_size != 0: raise RuntimeError('unexpected lock contents')
            lock_ids[name] = [st.st_dev, st.st_ino]
        root_id = [ROOT.stat().st_dev, ROOT.stat().st_ino]
        rows = inventory()
        manifest = OUT / 'CONTENTS.json'
        manifest.write_text(json.dumps(rows, indent=2) + '\n')
        wanted = {row['path']: row for row in rows}
        archive = OUT / 'release-cache.tar.zst'
        with (OUT / 'compression.log').open('x') as log:
            child = subprocess.Popen(['/usr/bin/zstd', '-3', '--long=27', '--threads=1',
                '--no-progress', '-o', str(archive)], stdin=subprocess.PIPE, stdout=log, stderr=log)
            with tarfile.open(fileobj=child.stdin, mode='w|', format=tarfile.PAX_FORMAT) as tar:
                for row in rows:
                    tar.add(ROOT / row['path'], arcname=row['path'], recursive=False)
            child.stdin.close()
            if child.wait() != 0: raise RuntimeError('cache archive creation failed')
        child = subprocess.Popen(['/usr/bin/zstd', '-d', '--long=27', '--stdout', str(archive)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        seen = {}
        with tarfile.open(fileobj=child.stdout, mode='r|') as tar:
            for member in tar:
                name = member.name.rstrip('/') or '.'
                row = wanted.get(name)
                if row is None or name in seen: raise RuntimeError('unexpected archive entry')
                if (member.mode, member.uid, member.gid) != (row['mode'], row['uid'], row['gid']):
                    raise RuntimeError('cache metadata changed')
                if row['kind'] == 'dir':
                    if not member.isdir(): raise RuntimeError('cache directory changed type')
                elif row['kind'] == 'link':
                    if not member.issym() or member.linkname != row['target']:
                        raise RuntimeError('cache symlink changed')
                elif member.islnk():
                    previous = seen.get(member.linkname)
                    if previous is None or previous.get('sha256') != row['sha256']:
                        raise RuntimeError('unverified hardlink')
                else:
                    if not member.isfile() or member.size != row['bytes']:
                        raise RuntimeError('cache file type/size mismatch')
                    with tar.extractfile(member) as data:
                        if hashlib.file_digest(data, 'sha256').hexdigest() != row['sha256']:
                            raise RuntimeError('cache bytes changed')
                seen[name] = row
        child.stdout.close()
        error = child.stderr.read()
        if child.wait() != 0 or set(seen) != set(wanted):
            raise RuntimeError('cache archive incomplete: ' + repr(error))
        if inventory() != rows: raise RuntimeError('cache changed during preservation')
        require_idle()
        root_after = ROOT.lstat()
        if (not stat.S_ISDIR(root_after.st_mode)
                or [root_after.st_dev, root_after.st_ino] != root_id):
            raise RuntimeError('cache root identity changed during preservation')
        if not LINK.is_symlink() or LINK.resolve() != ROOT:
            raise RuntimeError('logical cache symlink changed during preservation')
        for name, identity in lock_ids.items():
            after = (ROOT / name).lstat()
            if (not stat.S_ISREG(after.st_mode) or after.st_size != 0
                    or [after.st_dev, after.st_ino] != identity):
                raise RuntimeError('cache lock identity changed during preservation')
        result = {'result': 'VERIFIED_ARCHIVE', 'archive': str(archive),
                  'archive_sha256': digest(archive), 'archive_bytes': archive.stat().st_size,
                  'logical_file_bytes': sum(row.get('bytes', 0) for row in rows),
                  'entries': len(rows), 'contents_manifest_sha256': digest(manifest),
                  'full_bytes_modes_owners_links_readback': True, 'source_unchanged': True,
                  'root_identity': root_id, 'lock_identities': lock_ids,
                  'restore_directory': str(ROOT),
                  'restore_note': 'While Cargo is idle, decompress the tar with zstd --long=27 and extract into the retained cache directory, excluding the three retained lock files. Restore exact modes and nanosecond mtimes from CONTENTS.json after extraction. Verify every file digest before reusing the cache.',
                  'scope': 'Reconstructible build outputs only. Source, Cargo registry, toolchain, exact controllers, native diagnostic executables and images remain outside this cache.'}
        with (OUT / 'RESULTS.json').open('x') as stream:
            stream.write(json.dumps(result, indent=2) + '\n'); stream.flush(); os.fsync(stream.fileno())
        result.update(expanded_reconstructible_entries_removed=False,
                      source_results_sha256=digest(source),
                      logical_cache_symlink_preserved=LINK.is_symlink() and LINK.resolve() == ROOT)
        (OUT / 'RESULTS.json').write_text(json.dumps(result, indent=2) + '\n')
        (OUT / 'runner-as-used.py').write_bytes(Path(__file__).read_bytes())
        print(json.dumps({key: result[key] for key in ['result', 'archive', 'archive_sha256',
            'archive_bytes', 'logical_file_bytes', 'entries', 'expanded_reconstructible_entries_removed']}), flush=True)
    finally:
        for handle in reversed(held): os.close(handle)


if __name__ == '__main__': main()
