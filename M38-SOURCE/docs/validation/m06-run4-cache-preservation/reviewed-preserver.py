#!/usr/bin/env python3
"""Preserve an idle completed-run4 Cargo cache; never reclaim before a durable save."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
ROOT = Path('/tmp/aegis-candidate9-release-target')
LINK = BASE / 'aegis-work/aegis-network-os/target/release'
OUT = Path('/tmp/aegis-candidate10-run4-release-cache-archive')
SOURCE = Path('/tmp/aegis-source-candidate10-run4')
MANIFEST_SHA256 = '4da465ead14d4533f36764346c042539944951b49e0470dd25c184f3085327ea'
CONTROLLER_SHA256 = '1d94dd4831c9907f816b4f9b2ca6f5ba3b142f306e3c2f5eaf73f5a82edc5332'
CONTROLLER_BYTES = 9300664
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


def source_file(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('source qualification input is not an ordinary file')
    value = digest(path)
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        raise RuntimeError('source qualification input changed while reading')
    return {'bytes': before.st_size, 'sha256': value}


def require_complete_source():
    # This gate intentionally precedes every cache read/lock and output creation.
    source = SOURCE / 'source-results.json'
    bound_path = SOURCE / 'controller.json'
    manifest = SOURCE / 'frozen-inputs.json'
    controller = SOURCE / 'bin/aegis'
    files = {name: source_file(path) for name, path in (
        ('source_results', source), ('controller_receipt', bound_path),
        ('frozen_manifest', manifest), ('controller', controller))}
    result = json.loads(source.read_text())
    bound = json.loads(bound_path.read_text())
    expected_controller = {'bytes': CONTROLLER_BYTES, 'sha256': CONTROLLER_SHA256}
    if (files['frozen_manifest']['sha256'] != MANIFEST_SHA256
            or files['controller'] != expected_controller
            or result.get('result') != 'PASS'
            or result.get('all_inputs_unchanged') is not True
            or result.get('production_inputs_unchanged') is not True
            or result.get('final_changed_paths') != []
            or result.get('test_profile') != 'release'
            or result.get('frozen_manifest_sha256') != MANIFEST_SHA256
            or bound.get('frozen_manifest_sha256') != MANIFEST_SHA256
            or bound.get('source_matrix_complete') is not True
            or bound.get('source_results_sha256') != files['source_results']['sha256']):
        raise RuntimeError('complete exact-source PASS is required before cache preservation')
    for receipt in (result, bound):
        info = receipt.get('controller', {})
        if (info.get('path') != str(controller)
                or any(info.get(key) != value for key, value in expected_controller.items())):
            raise RuntimeError('completed source receipt binds a different controller')
    if files != {name: source_file(path) for name, path in (
            ('source_results', source), ('controller_receipt', bound_path),
            ('frozen_manifest', manifest), ('controller', controller))}:
        raise RuntimeError('source qualification changed during its completion check')
    return files


def main():
    source_binding = require_complete_source()
    if not LINK.is_symlink() or LINK.resolve() != ROOT or ROOT.is_symlink():
        raise RuntimeError('unexpected cache path identity')
    root_before = ROOT.lstat()
    link_before = LINK.lstat()
    if not stat.S_ISDIR(root_before.st_mode):
        raise RuntimeError('cache root is not an ordinary directory')
    root_id = [root_before.st_dev, root_before.st_ino]
    link_id = [link_before.st_dev, link_before.st_ino]
    require_idle()
    OUT.mkdir(exist_ok=False)
    held = []
    try:
        lock_ids = {}
        for name in LOCKS:
            handle = os.open(ROOT / name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            held.append(handle)
            st = os.fstat(handle)
            if not stat.S_ISREG(st.st_mode) or st.st_size != 0:
                raise RuntimeError('unexpected cache lock type or contents')
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock_ids[name] = [st.st_dev, st.st_ino]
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
        if (not LINK.is_symlink() or LINK.resolve() != ROOT
                or [LINK.lstat().st_dev, LINK.lstat().st_ino] != link_id):
            raise RuntimeError('logical cache symlink changed during preservation')
        for name, identity in lock_ids.items():
            after = (ROOT / name).lstat()
            if (not stat.S_ISREG(after.st_mode) or after.st_size != 0
                    or [after.st_dev, after.st_ino] != identity):
                raise RuntimeError('cache lock identity changed during preservation')
        if require_complete_source() != source_binding:
            raise RuntimeError('completed source qualification changed during preservation')
        result = {'result': 'VERIFIED_ARCHIVE', 'archive': str(archive),
                  'archive_sha256': digest(archive), 'archive_bytes': archive.stat().st_size,
                  'logical_file_bytes': sum(row.get('bytes', 0) for row in rows),
                  'entries': len(rows), 'contents_manifest_sha256': digest(manifest),
                  'full_bytes_modes_owners_links_readback': True, 'source_unchanged': True,
                  'root_identity': root_id, 'logical_symlink_identity': link_id,
                  'lock_identities': lock_ids, 'source_binding': source_binding,
                  'restore_directory': str(ROOT),
                  'restore_note': 'While Cargo is idle, decompress the tar with zstd --long=27 and extract into the retained cache directory, excluding the three retained lock files. Restore exact modes and nanosecond mtimes from CONTENTS.json after extraction. Verify every file digest before reusing the cache.',
                  'scope': 'Reconstructible build outputs only. Source, Cargo registry, toolchain, exact controllers, native diagnostic executables and images remain outside this cache.'}
        with (OUT / 'RESULTS.json').open('x') as stream:
            stream.write(json.dumps(result, indent=2) + '\n'); stream.flush(); os.fsync(stream.fileno())
        result.update(expanded_reconstructible_entries_removed=False,
                      source_results_sha256=source_binding['source_results']['sha256'],
                      logical_cache_symlink_preserved=LINK.is_symlink() and LINK.resolve() == ROOT)
        (OUT / 'RESULTS.json').write_text(json.dumps(result, indent=2) + '\n')
        (OUT / 'runner-as-used.py').write_bytes(Path(__file__).read_bytes())
        print(json.dumps({key: result[key] for key in ['result', 'archive', 'archive_sha256',
            'archive_bytes', 'logical_file_bytes', 'entries', 'expanded_reconstructible_entries_removed']}), flush=True)
    finally:
        for handle in reversed(held): os.close(handle)


if __name__ == '__main__': main()
