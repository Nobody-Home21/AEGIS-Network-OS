#!/usr/bin/env python3
"""Verify recovered SSH package bytes, complete extraction and bounded loader closure.

Only archive inspection, hashing and the pinned loader's --list mode run.
No package script, SSH connection, key generation or guest is executed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tarfile

REPO = Path(__file__).resolve().parents[3]
LOCK = REPO / 'appliance/validation/native-ssh-packages.json'
LOCK_SHA256 = 'ac7114d452aff132d6a37b3e3f16386cc60a6dfce91b3962e8ec6eddb6ed6cfc'
HISTORICAL_PROVENANCE = REPO / 'docs/validation/m06-ssh-native-closure/engine-package-provenance.json'
PROVENANCE_SHA256 = '980d5743f6c7b57807dac464b24cf5d140380b3808614f4abb9130b25908d33d'
DNS_MANIFEST = REPO / 'docs/validation/m06-native-case-coverage/batch-image10/DIAGNOSTIC-MANIFEST.json'
DNS_MANIFEST_SHA256 = '7ab45a308efdab88fdc66862552c355515e3926deb735c3b3b6fbb2a520c017a'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def record(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), 'Expected ordinary file: ' + str(path))
    with path.open('rb') as stream:
        result = {'bytes': before.st_size, 'sha256': hashlib.file_digest(stream, 'sha256').hexdigest()}
    after = path.lstat()
    require((before.st_dev, before.st_ino, before.st_mode, before.st_size, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns),
            'Input changed while hashing: ' + str(path))
    return result


def canonical(name):
    while name.startswith('./'):
        name = name[2:]
    if name in ('', '.'):
        return ''
    require(not name.startswith('/') and PurePosixPath(name).as_posix() == name
            and all(part not in ('', '.', '..') for part in name.split('/')), 'Unsafe package member path')
    return name


def package_inventory(archives):
    entries = {}
    for archive in archives:
        with subprocess.Popen(['/usr/bin/dpkg-deb', '--fsys-tarfile', str(archive)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            with tarfile.open(fileobj=process.stdout, mode='r|') as contents:
                for member in contents:
                    name = canonical(member.name)
                    if not name:
                        continue
                    item = {'path': name, 'mode': oct(member.mode & 0o7777)}
                    if member.isdir():
                        item['kind'] = 'directory'
                    elif member.issym():
                        item.update(kind='symlink', target=member.linkname)
                    elif member.isfile():
                        with contents.extractfile(member) as data:
                            item.update(kind='file', bytes=member.size,
                                        sha256=hashlib.file_digest(data, 'sha256').hexdigest())
                    elif member.islnk():
                        target = canonical(member.linkname)
                        require(target in entries and entries[target]['kind'] == 'file',
                                'Unsupported forward or non-file package hardlink')
                        item.update({key: entries[target][key] for key in ('kind', 'bytes', 'sha256')})
                    else:
                        raise RuntimeError('Unexpected special package inode')
                    entries[name] = item
            process.stdout.close()
            error = process.stderr.read(16385)
            require(process.wait(timeout=30) == 0 and not error, 'Package archive inspection failed')
    if 'lib' not in entries:
        entries['lib'] = {'path': 'lib', 'kind': 'symlink', 'mode': '0o777', 'target': 'usr/lib'}
    return entries


def tree_inventory(root):
    require(root.is_dir() and not root.is_symlink(), 'An ordinary extracted root directory is required')
    result = {}
    for path in sorted(root.rglob('*')):
        name = path.relative_to(root).as_posix()
        metadata = path.lstat()
        item = {'path': name, 'mode': oct(stat.S_IMODE(metadata.st_mode))}
        if stat.S_ISLNK(metadata.st_mode):
            item.update(kind='symlink', target=os.readlink(path))
        elif stat.S_ISDIR(metadata.st_mode):
            item['kind'] = 'directory'
        elif stat.S_ISREG(metadata.st_mode):
            item.update(kind='file', **record(path))
        else:
            raise RuntimeError('Unexpected special recovered inode: ' + name)
        result[name] = item
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--ssh-package-dir', type=Path, required=True)
    parser.add_argument('--library-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists() and not args.output.is_symlink(), 'Recovery evidence output must be fresh')
    require(record(LOCK)['sha256'] == LOCK_SHA256, 'Frozen SSH package lock changed')
    require(record(HISTORICAL_PROVENANCE)['sha256'] == PROVENANCE_SHA256, 'Historical SSH provenance changed')
    require(record(DNS_MANIFEST)['sha256'] == DNS_MANIFEST_SHA256, 'Historical library peer inventory changed')
    locked = json.loads(LOCK.read_text())
    package_dir = args.ssh_package_dir.resolve()
    root = package_dir / 'engines-root'
    provenance = package_dir / 'engine-package-provenance.json'
    require(record(provenance)['sha256'] == PROVENANCE_SHA256,
            'Recovered SSH signature/package provenance differs from exact history')
    archives = []
    for item in locked['packages'].values():
        archive = package_dir / 'engine-debs' / Path(item['Filename']).name
        require(record(archive) == {'bytes': int(item['Size']), 'sha256': item['SHA256']},
                'Recovered package archive changed: ' + item['Package'])
        archives.append(archive)
    expected, actual = package_inventory(archives), tree_inventory(root)
    require(actual == expected, 'Complete recovered SSH extraction differs from the pinned package payloads')
    library_root = args.library_root.resolve()
    library = tree_inventory(library_root)
    historical = json.loads(DNS_MANIFEST.read_text())
    expected_library = sorted((row for row in historical['inputs']
                              if row['path'].startswith('dnssec-engines/')), key=lambda row: row['path'])
    actual_library = []
    for name, row in library.items():
        if row['kind'] == 'directory':
            continue
        item = dict(row, path='dnssec-engines/' + name)
        if row['kind'] == 'symlink':
            item.pop('mode')
        actual_library.append(item)
    require(len(expected_library) == 1660
            and sorted(actual_library, key=lambda row: row['path']) == expected_library,
            'Complete selected library root differs from the recovered historical diagnostic peer tree')
    helper = REPO / 'appliance/validation/restore-extension-fixture.py'
    spec = importlib.util.spec_from_file_location('ssh_recovery_pinned_loader', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    tools = module.PinnedSsh(root, library_root)
    resolved = {name: {'path': str(path), **record(path)} for name, path in tools.paths.items()}
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    inventory = args.output / 'ssh-extracted-inventory.json'
    inventory.write_text(json.dumps([actual[name] for name in sorted(actual)], indent=2) + '\n')
    report = {'schema_version': 1, 'result': 'PASS',
        'scope': 'Complete pinned SSH extraction, historical provenance and selected loader/library recovery; no SSH connection, private key generation or guest',
        'ssh_client_root': str(root), 'ssh_library_root': str(library_root),
        'historical_provenance_exact': True, 'signature_verified_packages': len(archives),
        'source_lock': {'path': str(LOCK), **record(LOCK)},
        'historical_provenance': {'path': str(HISTORICAL_PROVENANCE), **record(HISTORICAL_PROVENANCE)},
        'recovered_provenance': {'path': str(provenance), **record(provenance)},
        'archives': [{'path': str(path), **record(path)} for path in archives],
        'complete_extracted_records': len(actual),
        'complete_extracted_counts': {kind: sum(row['kind'] == kind for row in actual.values())
                                      for kind in ('file', 'symlink', 'directory')},
        'complete_library_peer_records': len(expected_library), 'library_peer_manifest_sha256': DNS_MANIFEST_SHA256,
        'extraction_inventory': {'path': str(inventory), **record(inventory)},
        'pinned_loader_list_closure': resolved, 'unpinned_host_libraries_resolved': False,
        'inspection_tool': {'path': '/usr/bin/dpkg-deb', **record(Path('/usr/bin/dpkg-deb'))},
        'loader_verifier': {'path': str(helper), **record(helper)},
        'script': {'path': str(Path(__file__).resolve()), **record(Path(__file__).resolve())},
        'host_packages_installed': False, 'maintainer_scripts_executed': False,
        'ssh_connection_made': False, 'private_key_generated': False, 'guest_executed': False}
    output = args.output / 'SSH-RECOVERY.json'
    output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': 'PASS', 'report': str(output), 'sha256': record(output)['sha256'],
                      'ssh_client_root': str(root), 'ssh_library_root': str(library_root),
                      'extracted_records': len(actual), 'resolved_ssh_inputs': len(resolved)}, indent=2))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
