#!/usr/bin/env python3
"""Preserve three unused QA9 derivative trees before reclaiming their tmpfs."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile

ROOTS = [Path('/tmp') / ('aegis-qa06-candidate9-' + suffix)
         for suffix in ('base', '601', '602')]
OUT = Path('/tmp/aegis-qa06-candidate9-archived')


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def inventory():
    rows = []
    for root in ROOTS:
        if root.is_symlink() or not root.is_dir():
            raise RuntimeError('unexpected QA root')
        for path in [root] + sorted(root.rglob('*')):
            st = path.lstat()
            kind = 'file' if stat.S_ISREG(st.st_mode) else 'directory' if stat.S_ISDIR(st.st_mode) else ''
            if not kind:
                raise RuntimeError('unexpected special QA entry: ' + str(path))
            row = {'name': path.relative_to('/tmp').as_posix(), 'kind': kind,
                   'mode': stat.S_IMODE(st.st_mode), 'uid': st.st_uid, 'gid': st.st_gid,
                   'mtime_ns': st.st_mtime_ns, 'bytes': st.st_size if kind == 'file' else 0}
            if kind == 'file':
                row['sha256'] = digest(path)
            rows.append(row)
    return rows


def main():
    OUT.mkdir(exist_ok=False)
    rows = inventory()
    archive = OUT / 'qa9-derivatives.tar.zst'
    originals = {row['name']: row for row in rows}
    command = ['/usr/bin/zstd', '-3', '--long=27', '--threads=1', '--no-progress', '-o', str(archive)]
    with (OUT / 'compression.log').open('xb') as log:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=log, stderr=log)
        try:
            with tarfile.open(fileobj=process.stdin, mode='w|', format=tarfile.PAX_FORMAT) as output:
                # Directories precede files. Similar large roots stay close in the
                # bounded Zstd window; tar itself preserves original hardlinks.
                order = sorted(rows, key=lambda row: (row['kind'] != 'directory',
                               -row['bytes'], row['name']))
                for row in order:
                    output.add(Path('/tmp') / row['name'], arcname=row['name'], recursive=False)
            process.stdin.close()
            if process.wait() != 0:
                raise RuntimeError('Zstd failed')
        finally:
            if process.poll() is None:
                process.kill(); process.wait()
    process = subprocess.Popen(['/usr/bin/zstd', '-d', '--long=27', '--stdout', str(archive)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    read = {}
    with tarfile.open(fileobj=process.stdout, mode='r|') as source:
        for member in source:
            row = originals.get(member.name)
            if row is None or member.name in read:
                raise RuntimeError('unregistered/duplicate archive member')
            if (member.mode, member.uid, member.gid) != (row['mode'], row['uid'], row['gid']):
                raise RuntimeError('archive metadata mismatch')
            if row['kind'] == 'directory':
                if not member.isdir(): raise RuntimeError('directory changed type')
                read[member.name] = row
            elif member.islnk():
                target = read.get(member.linkname)
                if target is None or target.get('sha256') != row['sha256']:
                    raise RuntimeError('unverified hardlink target')
                read[member.name] = row
            else:
                if not member.isfile() or member.size != row['bytes']:
                    raise RuntimeError('file changed type/size')
                with source.extractfile(member) as data:
                    if hashlib.file_digest(data, 'sha256').hexdigest() != row['sha256']:
                        raise RuntimeError('file readback mismatch')
                read[member.name] = row
    process.stdout.close()
    error = process.stderr.read()
    if process.wait() != 0 or set(read) != set(originals):
        raise RuntimeError('archive incomplete: ' + repr(error))
    if inventory() != rows:
        raise RuntimeError('source changed during archival')
    result = {'result': 'PASS', 'archive': str(archive), 'archive_bytes': archive.stat().st_size,
              'archive_sha256': digest(archive), 'members': rows,
              'original_logical_bytes': sum(row['bytes'] for row in rows),
              'full_bytes_and_modes_readback': True, 'sources_unchanged': True,
              'scope': 'Unused older QA9 derivatives only. No QA private signing key or final10 image is included.',
              'restore': ['/usr/bin/zstd', '-d', '--long=27', '--stdout', str(archive)],
              'restore_note': 'Pipe decompressed tar into tar --extract --preserve-permissions in /tmp, with all three original paths absent. Verify each file using the member ledger.',
              'expanded_originals_removed': False}
    ledger = OUT / 'RESTORATION.json'
    ledger.write_text(json.dumps(result, indent=2) + '\n')
    for root in ROOTS:
        shutil.rmtree(root)
    result['expanded_originals_removed'] = True
    ledger.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ['result', 'archive', 'archive_bytes',
                     'archive_sha256', 'original_logical_bytes', 'expanded_originals_removed']}), flush=True)


if __name__ == '__main__':
    main()
