#!/usr/bin/env python3
"""Remove only the archived, never-executed public QA10 derivative trees."""
import collections
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat


HERE = Path(__file__).resolve().parent
ROOTS = tuple(Path('/tmp') / ('aegis-qa06-candidate10-' + suffix)
              for suffix in ('base', '601', '602'))
EXPECTED_ARCHIVE = {
    'library_file_id': 'libfile_e107b20568988191a9d348cf7833e197',
    'file_id': 'file_00000000bc1081f581cf4024a45c2a59',
    'version': 0,
    'bytes': 119643417,
    'sha256': '4441a56d265afec7f9a48f8dfdcb9668e223b5efe2542ed3da5ca599fb5a0257',
}


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            result.update(block)
    return result.hexdigest()


def write_new(name, value):
    with (HERE / name).open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def references(inodes):
    matches, unavailable, processes, descriptors = [], [], 0, 0
    for process in Path('/proc').iterdir():
        if not process.name.isdecimal():
            continue
        processes += 1
        try:
            entries = [process / 'cwd', *list((process / 'fd').iterdir())]
        except FileNotFoundError:
            continue
        except PermissionError:
            unavailable.append(str(process / 'fd'))
            continue
        for entry in entries:
            try:
                target = os.readlink(entry)
                metadata = entry.stat()
            except FileNotFoundError:
                continue
            except PermissionError:
                unavailable.append(str(entry))
                continue
            descriptors += entry.parent.name == 'fd'
            path_match = any(target == str(root) or target.startswith(str(root) + '/')
                             for root in ROOTS)
            inode_match = (metadata.st_dev, metadata.st_ino) in inodes
            if path_match or inode_match:
                matches.append({'reference': str(entry), 'target': target})
    assert not unavailable, unavailable
    assert not matches, matches
    return {'processes_observed': processes, 'file_descriptors_observed': descriptors,
            'matching_fd_or_cwd_references': [], 'unavailable_views': []}


def main():
    proofs = {name: digest(HERE / name) for name in
              ('RESTORATION.json', 'DURABLE-RESTORATION.json',
               'LIBRARY-METADATA.json', 'UPLOAD-RECEIPT.json')}
    ledger = json.loads((HERE / 'RESTORATION.json').read_text())
    durable = json.loads((HERE / 'DURABLE-RESTORATION.json').read_text())
    metadata = json.loads((HERE / 'LIBRARY-METADATA.json').read_text())
    upload = json.loads((HERE / 'UPLOAD-RECEIPT.json').read_text())['results']
    assert len(upload) == 1 and upload[0]['status'] == 'succeeded'
    assert durable['archive_member_ledger_sha256'] == proofs['RESTORATION.json']
    assert durable['all_34_members_readback_verified']
    assert ledger['result'] == 'PASS' and ledger['full_bytes_and_modes_readback']
    assert ledger['sources_unchanged'] and durable['independent_library_metadata_confirmed']
    for key, value in EXPECTED_ARCHIVE.items():
        assert durable['artifact'][key] == value, key
    for key in ('library_file_id', 'file_id'):
        assert metadata[key] == upload[0][key] == EXPECTED_ARCHIVE[key]
    assert metadata['size_bytes'] == EXPECTED_ARCHIVE['bytes']
    assert upload[0]['current_version_number'] == EXPECTED_ARCHIVE['version']
    assert ledger['archive_bytes'] == EXPECTED_ARCHIVE['bytes']
    assert ledger['archive_sha256'] == EXPECTED_ARCHIVE['sha256']

    actual = {str(path.relative_to('/tmp')): path
              for root in ROOTS for path in [root, *sorted(root.rglob('*'))]}
    assert set(actual) == {entry['name'] for entry in ledger['members']}
    groups, identities = collections.defaultdict(list), {}
    for entry in ledger['members']:
        path = actual[entry['name']]
        info = path.lstat()
        assert stat.S_IMODE(info.st_mode) == entry['mode'], path
        assert (info.st_uid, info.st_gid, info.st_mtime_ns) == (
            entry['uid'], entry['gid'], entry['mtime_ns']), path
        if entry['kind'] == 'directory':
            assert stat.S_ISDIR(info.st_mode), path
        else:
            assert entry['kind'] == 'file' and stat.S_ISREG(info.st_mode), path
            assert info.st_size == entry['bytes'] and digest(path) == entry['sha256'], path
            groups[(info.st_dev, info.st_ino)].append(str(path))
        identities[str(path)] = {
            'device': info.st_dev, 'inode': info.st_ino, 'mode': stat.S_IMODE(info.st_mode),
            'uid': info.st_uid, 'gid': info.st_gid, 'bytes': info.st_size,
            'mtime_ns': info.st_mtime_ns, 'nlink': info.st_nlink,
            'allocated_bytes': info.st_blocks * 512,
        }
    for names in groups.values():
        assert all(identities[name]['nlink'] == len(names) for name in names), names
    initial_references = references({(entry['device'], entry['inode'])
                                     for entry in identities.values()})
    before_free = os.statvfs('/tmp').f_bavail * os.statvfs('/tmp').f_frsize
    before = {
        'schema': 1, 'recorded_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'status': 'VERIFIED_BEFORE_RECLAMATION', 'authorized_paths': list(map(str, ROOTS)),
        'durable_archive': EXPECTED_ARCHIVE, 'proof_files_sha256': proofs,
        'version_proof': 'Successful upload receipt v0; direct metadata version_id is null.',
        'members': len(actual), 'logical_bytes': sum(e['bytes'] for e in ledger['members']),
        'unique_regular_inodes': len(groups), 'identities': identities,
        'hardlink_alias_groups': list(groups.values()), 'no_external_hardlinks': True,
        'active_reference_check': initial_references,
        'reclaimable_regular_allocated_bytes': sum(identities[names[0]]['allocated_bytes']
                                                   for names in groups.values()),
        'tmp_free_bytes_before': before_free,
        'native_qa10_run_existed': False,
        'scope': 'Constructed public test derivatives only; no native QA10 execution occurred.',
        'private_signing_directory_read_or_mutated': False,
        'future_qa11_derives_from_image11_only': True,
        'runner_sha256': digest(Path(__file__).resolve()),
    }
    write_new('EXPANDED-RECLAMATION-PREDELETE.json', before)
    second_references = references({(entry['device'], entry['inode'])
                                    for entry in identities.values()})
    for path, expected in identities.items():
        current = Path(path).lstat()
        assert (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns,
                current.st_nlink, stat.S_IMODE(current.st_mode), current.st_uid, current.st_gid) == (
                    expected['device'], expected['inode'], expected['bytes'], expected['mtime_ns'],
                    expected['nlink'], expected['mode'], expected['uid'], expected['gid']), path
    for root in ROOTS:
        shutil.rmtree(root)
    assert all(not root.exists() and not root.is_symlink() for root in ROOTS)
    assert all(digest(HERE / name) == value for name, value in proofs.items())
    after_free = os.statvfs('/tmp').f_bavail * os.statvfs('/tmp').f_frsize
    result = {
        'schema': 1, 'recorded_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'status': 'PASS', 'removed_exact_paths': list(map(str, ROOTS)),
        'predelete_sha256': digest(HERE / 'EXPANDED-RECLAMATION-PREDELETE.json'),
        'durable_archive': EXPECTED_ARCHIVE, 'original_proof_files_unchanged': proofs,
        'second_active_reference_check': second_references,
        'verified_members': len(actual), 'verified_logical_bytes': before['logical_bytes'],
        'reclaimed_regular_allocated_bytes': before['reclaimable_regular_allocated_bytes'],
        'tmp_free_bytes_before': before_free, 'tmp_free_bytes_after': after_free,
        'observed_tmp_free_change_bytes': after_free - before_free,
        'all_removed_paths_absent': True, 'native_qa10_run_existed': False,
        'private_signing_directory_read_or_mutated': False,
        'future_qa11_derives_from_image11_only': True,
        'restoration': 'Materialize the exact durable archive, verify its bytes/SHA, then use the original RESTORATION.json command/member ledger. Original modes and per-path content remain recoverable. The additional predelete ledger records hardlink alias topology.',
    }
    write_new('EXPANDED-RECLAMATION.json', result)
    print(json.dumps({key: result[key] for key in
                      ('status', 'verified_members', 'verified_logical_bytes',
                       'reclaimed_regular_allocated_bytes', 'tmp_free_bytes_after')}))
    print('receipt_sha256=' + digest(HERE / 'EXPANDED-RECLAMATION.json'))


if __name__ == '__main__':
    main()
