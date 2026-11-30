#!/usr/bin/env python3
"""Read-only image/recipe review; writes only its own evidence directory."""
from pathlib import Path
import hashlib
import io
import json
import os
import subprocess
import tarfile

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
HERE = Path(__file__).resolve().parent
OLD = BASE / 'aegis-engineering06-candidate9'
NEW = BASE / 'aegis-engineering06-candidate10'
TOOLS = BASE / 'aegis-tools/debian-root'
EXPECTED_CONTROLLER = 'aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': digest}


def capture(name, command, env):
    result = subprocess.run(command, env=env, capture_output=True, timeout=30, check=True)
    assert not result.stderr, (command, result.stderr)
    (HERE / name).write_bytes(result.stdout)
    return result.stdout


def metadata(output):
    entries = {}
    for line in output.decode().splitlines():
        if 'squashfs-root' not in line:
            continue
        left, right = line.split('squashfs-root', 1)
        fields = left.split()
        assert len(fields) in (5, 6)
        path, arrow, target = right.partition(' -> ')
        path = path.lstrip('/')
        assert path not in entries
        entries[path] = {'mode': fields[0], 'owner': fields[1],
                         'size_or_device': ' '.join(fields[2:-2]),
                         'timestamp': ' '.join(fields[-2:]),
                         **({'target': target} if arrow else {})}
    assert '' in entries
    return entries


def main():
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC',
           'LD_LIBRARY_PATH': str(TOOLS / 'usr/lib/x86_64-linux-gnu')}
    manifest = json.loads((NEW / 'IMAGE-MANIFEST.json').read_text())
    assert manifest['controller_sha256'] == EXPECTED_CONTROLLER
    verified_files = {}
    for name in ['aegis-validation-x86_64-bios.iso', 'rootfs.squashfs', 'vmlinuz',
                 'PACKAGED-ROOT-DELTA.json', 'BRIDGE-CLOSURE-CHECK.json',
                 'candidate9-root-inventory.json', 'candidate10-root-inventory.json',
                 'SUPPLEMENTARY-INPUTS.json']:
        value = identity(NEW / name)
        assert (value['bytes'], value['sha256']) == (
            manifest['files'][name]['bytes'], manifest['files'][name]['sha256'])
        verified_files[name] = value
    before = json.loads((NEW / 'candidate9-root-inventory.json').read_text())
    after = json.loads((NEW / 'candidate10-root-inventory.json').read_text())
    assert (len(before), len(after)) == (4732, 4733)
    assert sorted(set(after) - set(before)) == ['usr/sbin/bridge']
    assert not set(before) - set(after)
    changed = [name for name in before if before[name] != after[name]]
    assert changed == ['usr/sbin']
    for name in changed:
        assert {k: v for k, v in before[name].items() if k != 'size_or_device'} == {
            k: v for k, v in after[name].items() if k != 'size_or_device'}
    for label, directory, expected in [('candidate9', OLD, before), ('candidate10', NEW, after)]:
        observed = metadata(capture(label + '-metadata.txt', [str(TOOLS / 'usr/bin/unsquashfs'),
            '-lln', '-full', '-UTC', str(directory / 'rootfs.squashfs')], env))
        assert observed == {name: {k: v for k, v in row.items() if k not in ['sha256', 'links']}
                            for name, row in expected.items()}
    selected = ['usr/sbin/bridge', 'usr/bin/aegis', 'usr/sbin/squid', 'usr/sbin/ip', 'usr/sbin/tc',
                'lib64/ld-linux-x86-64.so.2', 'lib/x86_64-linux-gnu/libmnl.so.0',
                'lib/x86_64-linux-gnu/libcap.so.2', 'lib/x86_64-linux-gnu/libc.so.6']
    byte_checks = []
    for name in selected:
        result = subprocess.run([str(TOOLS / 'usr/bin/unsquashfs'), '-cat',
                                 str(NEW / 'rootfs.squashfs'), name],
                                env=env, capture_output=True, timeout=30, check=True)
        assert not result.stderr
        assert len(result.stdout) == int(after[name]['size_or_device'])
        assert sha(result.stdout) == after[name]['sha256'] == identity(NEW / 'root' / name)['sha256']
        byte_checks.append({'path': name, 'bytes': len(result.stdout), 'sha256': sha(result.stdout)})
    provenance_path = BASE / 'aegis-tools/native-proof-recheck/verified-native-engine-index.json'
    provenance = json.loads(provenance_path.read_text())
    assert provenance['inrelease_signature_verified'] is True
    package = provenance['packages']['iproute2']
    deb = BASE / 'aegis-tools/debs/iproute2_6.15.0-1_amd64.deb'
    archive = deb.read_bytes()
    assert len(archive) == int(package['Size']) and sha(archive) == package['SHA256']
    assert archive[:8] == b'!<arch>\n'
    offset = 8
    members = {}
    while offset < len(archive):
        header = archive[offset:offset + 60]
        assert header[-2:] == b'`\n'
        size = int(header[48:58].strip())
        name = header[:16].decode().strip().rstrip('/')
        assert name not in members
        members[name] = archive[offset + 60:offset + 60 + size]
        assert len(members[name]) == size
        offset += 60 + size + size % 2
    payload = [value for name, value in members.items() if name.startswith('data.tar.')]
    assert len(payload) == 1
    with tarfile.open(fileobj=io.BytesIO(payload[0]), mode='r:*') as tar:
        candidates = [entry for entry in tar if entry.name.lstrip('./') == 'usr/sbin/bridge']
        assert len(candidates) == 1 and candidates[0].isfile()
        entry = candidates[0]
        assert entry.mode == 0o755 and entry.uid == entry.gid == 0
        assert sha(tar.extractfile(entry).read()) == after['usr/sbin/bridge']['sha256']
    loader = NEW / 'root/lib64/ld-linux-x86-64.so.2'
    libraries = NEW / 'root/lib/x86_64-linux-gnu'
    native_env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}
    prefix = [str(loader), '--library-path', str(libraries)]
    dependencies = capture('bridge-loader.txt', prefix + ['--list', str(NEW / 'root/usr/sbin/bridge')], native_env)
    assert b'not found' not in dependencies
    for line in dependencies.decode().splitlines():
        if '=>' in line:
            resolved = line.split('=>', 1)[1].strip().split()[0]
            assert resolved.startswith(str(NEW / 'root') + '/')
    version = capture('bridge-version.txt', prefix + [str(NEW / 'root/usr/sbin/bridge'), '-V'], native_env)
    assert version == b'bridge utility, 6.15.0\n'
    frozen = json.loads(Path('/tmp/aegis-source-candidate9-run3/frozen-inputs.json').read_text())
    path = 'appliance/validation/build-initramfs.py'
    with tarfile.open('/tmp/aegis-source-candidate9-run3/frozen-inputs.tar.gz') as tar:
        names = [name for name in tar.getnames() if name.endswith(path)]
        assert len(names) == 1
        original = tar.extractfile(names[0]).read()
    current = (REPO / path).read_bytes()
    added_line = b"put_elf(debian / 'usr/sbin/bridge', '/usr/sbin/bridge')\n"
    assert current.count(added_line) == 1 and current.replace(added_line, b'') == original
    assert sha(original) == next(row['sha256'] for row in frozen['inputs'] if row['path'] == path)
    supplement = json.loads((NEW / 'SUPPLEMENTARY-INPUTS.json').read_text())
    assert len(supplement['changed']) == 5 and len(supplement['added_diagnostic_inputs']) == 8
    for row in supplement['inputs']:
        item = identity(REPO / row['path'])
        assert (item['bytes'], item['sha256']) == (row['bytes'], row['sha256'])
    buildroot = BASE / 'aegis-buildroot06/buildroot-2026.08.2.tar.xz'
    assert identity(buildroot)['sha256'] == 'bc9497c8e3a734c277e541e2f7fcf9a6275dc92f75bd2f753b05981c54be8705'
    recipes = []
    with tarfile.open(buildroot, 'r:xz') as tar:
        for name in ['package/iproute2/iproute2.mk', 'package/iproute2/Config.in', 'package/iproute2/iproute2.hash']:
            data = tar.extractfile('buildroot-2026.08.2/' + name).read()
            assert data == (BASE / 'aegis-buildroot06/buildroot-2026.08.2' / name).read_bytes()
            (HERE / Path(name).name).write_bytes(data)
            recipes.append({'path': name, 'bytes': len(data), 'sha256': sha(data)})
    config = Path('/tmp/aegis-buildroot06-ssh-config-audit/.config').read_bytes()
    assert sha(config) == '67d75db404fbeecd11434d031e6c3f2321914c6bd8f97a0485062946bade2133'
    assert b'BR2_PACKAGE_IPROUTE2=y\n' in config
    recipe = (HERE / 'iproute2.mk').read_text()
    assert 'DESTDIR="$(TARGET_DIR)" $(MAKE) -C $(@D) install' in recipe and 'SUBDIRS' not in recipe
    failure_dir = OLD / 'core-native/engineering-20261125T105048Z-b9b893'
    failure = failure_dir / 'failure-aegis-network-operation.log.txt'
    assert b'Error: required network tool bridge is unavailable' in failure.read_bytes()
    report = {'schema_version': 1, 'result': 'PASS',
              'scope': 'Independent read-only engineering bridge packaging closure review; not native traffic qualification',
              'image_files': verified_files, 'image_manifest': identity(NEW / 'IMAGE-MANIFEST.json'),
              'original_core_failure': identity(failure),
              'complete_inventory_diff_reviewed': {'before': len(before), 'after': len(after),
                  'added': ['usr/sbin/bridge'], 'removed': [], 'changed_directory_encoded_size_only': ['usr/sbin']},
              'all_inode_metadata_independently_read_back': True,
              'selected_regular_bytes_independently_read_back': byte_checks,
              'all_regular_byte_hashes_reviewed_from_os_full_extraction_inventory': True,
              'native_dependency_list_and_version_repeated': True,
              'signed_package': {**package, 'deb': identity(deb), 'existing_verified_index': identity(provenance_path),
                                 'signature_reverification_in_this_review': False,
                                 'archived_bridge_bytes_and_authority_match': True},
              'builder_delta': {'before_sha256': sha(original), 'after_sha256': sha(current),
                                'exact_one_line_addition': added_line.decode().strip()},
              'supplementary_inputs_verified': len(supplement['inputs']),
              'buildroot_recipe': {'archive': identity(buildroot), 'files': recipes,
                  'resolved_config_sha256': sha(config), 'iproute2_selected': True,
                  'unrestricted_upstream_default_install': True, 'source_userland_built': False},
              'host_network_operations': False, 'guest_operations': False,
              'native_filtered_bridge_result': 'PENDING separate image10 guest',
              'original_source_591_and_image9_receipts_rewritten': False,
              'review_script': identity(Path(__file__))}
    (HERE / 'RESULTS.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': 'PASS', 'receipt': identity(HERE / 'RESULTS.json'),
                      'scope': report['scope']}, indent=2))


if __name__ == '__main__':
    main()
