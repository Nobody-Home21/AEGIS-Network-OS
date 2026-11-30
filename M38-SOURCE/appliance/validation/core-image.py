#!/usr/bin/env python3
"""Build the audited 0.5.0 core overlay from an exact 0.4.0 appliance ISO.

The source profile replaces the kernel AND its complete module tree with one
separately identified, hash-bound build. The engineering profile retains its
kernel and adds only the exact pinned bridge tool and bridge-meta module. This
is an incremental appliance build, not a fresh Buildroot build. No host mount,
block-device access, network configuration, signing-key creation or VM is used.
"""
import argparse
import datetime
import gzip
import importlib.util
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile


BASE_SHA256 = {
    'engineering': '4347f6c817d3556cd05d7ee8fb9acacf750e704f95efd8348116308352488172',
    'source': 'cab86b4ec7a55fd4352dc69c394583e774529d113129b2626a536bd8d9eb5de0',
}
BASE_KERNEL_SHA256 = {
    'engineering': '14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed',
    'source': '5cf5378434bea86a57155d34800aa7641997c70a6677e533902c01f46eba527c',
}
BASE_CONTROLLER_SHA256 = 'f63e4d3c61969a7e62d4bd1e891d4d3e2458c9f5af271cbf5703d964d7ba45b6'
DNS_FIXTURE = 'tests/policy-fixtures/default-dnsmasq.conf'
DNS_FIXTURE_SHA256 = '247076f14fb2539d27ceafddf06eb6dfb17b4ae56e7faf51a1690239b37d9bc5'
SOURCE_OLD_VERSION = '6.12.117'
SOURCE_VERSION = '6.12.117-aegis05'
SOURCE_ARCHIVE_SHA256 = '74e99aa5e60e242e0a165fed8cb2ea0d054bf7a401f01861d403d75733456613'
SOURCE_BASE_CONFIG_SHA256 = 'b4177b72f69742872a8328105d12b45df52eab45c8eb8667fbb621ca289003f2'
DEBIAN_VERSION = '6.12.117+deb13-amd64'
DEBIAN_KERNEL_PACKAGE_SHA256 = 'ca712d36790184f6ac125ce2b20ea4e2202ae6bb7817b7de268f1f0115ccda73'
DEBIAN_META_MODULE = 'kernel/net/bridge/netfilter/nft_meta_bridge.ko'
DEBIAN_META_COMPRESSED_SHA256 = '5018b5557161d2b7d0ad42bbd8fe643f6e4ec782aff412d66c73c0c78f6d9554'
DEBIAN_META_SHA256 = '6d66db3e05271483bafaa729b9233b673eafd5cb46f9dc7580a928c8a0019559'
DEBIAN_BRIDGE_SHA256 = '34f7420a2b3f83983099e327fe7940fc2ed1ed3cd8b3c72f81d2052272b34257'
DEBIAN_IPROUTE_PACKAGE_SHA256 = '7b2dcade4a83ded723fcab21c5a53c47f29352c9c5e1661a089a1e481b3fb48a'
SOURCE_BRIDGE_SHA256 = 'c3cf2fe11ae2f7b4e9931a96fdc09e2b4000d4da33c791ad0fd1bc3b08bf580d'
MODULE_INDEXES = {
    'modules.alias', 'modules.alias.bin', 'modules.builtin.alias.bin',
    'modules.builtin.bin', 'modules.dep', 'modules.dep.bin', 'modules.devname',
    'modules.softdep', 'modules.symbols', 'modules.symbols.bin', 'modules.weakdep',
}
MODULE_METADATA = MODULE_INDEXES | {'modules.builtin', 'modules.builtin.modinfo', 'modules.order'}
OVERLAY = {
    'init': ('appliance/validation/init', 0o100755),
    'usr/sbin/aegis-auto-install': ('appliance/validation/install.sh', 0o100755),
    'etc/init.d/S40aegis': ('appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis', 0o100755),
    'usr/sbin/aegis-network-monitor': ('appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-monitor', 0o100755),
    'usr/sbin/aegis-console-info': ('appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-console-info', 0o100755),
    'usr/sbin/aegis-console-credentials': ('appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-console-credentials', 0o100755),
    'etc/aegis/release.json': ('appliance/buildroot/board/x86_64/overlay/etc/aegis/release.json', 0o100644),
    DNS_FIXTURE: (DNS_FIXTURE, 0o100644),
}
MAX_UNCOMPRESSED = 512 * 1024 * 1024
RESOLVER = b'nameserver 127.0.0.1\n'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HELPER_PATH = Path(__file__).with_name('controller-hotfix.py')
helpers = load('aegis_core_iso_helpers', HELPER_PATH)
cpio, PARSER_PATH = helpers.load_parser()
digest, file_digest, ordinary_file = helpers.digest, helpers.file_digest, helpers.ordinary_file


def archive(raw):
    rows = {}
    for entry in cpio.records(raw):
        name = helpers.canonical(entry['name'])
        if name in rows:
            raise ValueError('Duplicate newc path: ' + name)
        rows[name] = entry
    return rows


def regular(entry, mode=None):
    actual, uid, gid, links = entry['fields'][1:5]
    if not stat.S_ISREG(actual) or (mode is not None and actual != mode) or (uid, gid, links) != (0, 0, 1):
        raise ValueError('Expected a root-owned regular file with one link: ' + entry['name'])


def check_base(profile, image, expected_hash):
    if expected_hash != BASE_SHA256[profile] or file_digest(ordinary_file(image)) != expected_hash:
        raise ValueError('Input ISO is not the exact reviewed 0.4.0 artifact for this profile')


def release_transition(before, after):
    old, new = json.loads(before), json.loads(after)
    fields = {'schema_version', 'product', 'architecture', 'compatibility', 'version', 'sequence', 'state_schema'}
    if set(old) != fields or set(new) != fields:
        raise ValueError('Unexpected release identity fields')
    for release, version, sequence, state in [(old, '0.4.0', 400, 2), (new, '0.5.0', 500, 3)]:
        if (release['version'] != version or type(release['sequence']) is not int
                or release['sequence'] != sequence or type(release['state_schema']) is not int
                or release['state_schema'] != state):
            raise ValueError('Expected only the reviewed 0.4.0/400/2 to 0.5.0/500/3 transition')
    for key in fields - {'version', 'sequence', 'state_schema'}:
        if old[key] != new[key] or type(old[key]) is not type(new[key]):
            raise ValueError('Unsupported compatibility change: ' + key)
    return old, new


def resolver_overlay(rows, profile):
    entry = rows['etc/resolv.conf']
    if profile == 'source':
        if entry['fields'][1:5] != [0o120777, 0, 0, 1] or entry['data'] != b'../run/resolv.conf':
            raise ValueError('Source resolver is not the exact reviewed dangling resolver link')
        if 'run/resolv.conf' in rows:
            raise ValueError('Unexpected source resolver target exists')
    else:
        regular(entry, 0o100644)
        if entry['data'] != RESOLVER:
            raise ValueError('Engineering local resolver differs from the reviewed base')
    return {'etc/resolv.conf': (RESOLVER, 0o100644)}


def dns_fixture_guard(rows, replacements, profile):
    names = [DNS_FIXTURE]
    if profile == 'source':
        names.append('tests/policy-fixtures/policy-fixtures/default-dnsmasq.conf')
    data, mode = replacements[DNS_FIXTURE]
    if mode != 0o100644 or digest(data) != DNS_FIXTURE_SHA256:
        raise ValueError('The default DNS fixture must retain its reviewed generation semantics')
    for name in names:
        regular(rows[name], 0o100644)
        if digest(rows[name]['data']) != DNS_FIXTURE_SHA256:
            raise ValueError('Unexpected embedded DNS fixture: ' + name)
        replacements[name] = (data, mode)
    return {'paths': names, 'sha256': DNS_FIXTURE_SHA256, 'unchanged': True}


def check_module(data, version):
    if (len(data) > 8 * 1024 * 1024 or data[:6] != b'\x7fELF\x02\x01'
            or data[16:18] != b'\x01\x00' or data[18:20] != b'\x3e\x00'
            or ('vermagic=' + version + ' ').encode() not in data):
        raise ValueError('Kernel module architecture, ABI or size differs')


def module_dependencies(directory):
    """Require every declared module dependency to exist inside this tree."""
    for line in ordinary_file(directory / 'modules.dep').read_text().splitlines():
        module, dependencies = line.split(':', 1)
        for relative in [module, *dependencies.split()]:
            helpers.canonical(relative)
            ordinary_file(directory / relative)


def source_module_file(name):
    return name in MODULE_METADATA or (name.startswith('kernel/') and name.endswith('.ko'))


def engineering_additions(rows, tool_root, env, inputs):
    prefix = 'lib/modules/' + DEBIAN_VERSION + '/'
    expected_existing = {
        'kernel/net/netfilter/nf_tables.ko': 'fe2859d7c523132eeb676e8cd8915922925ca7f9505ae46c8336f4a65a251342',
        'kernel/net/bridge/bridge.ko': '66862a9b8f7e2214455bc245df46f10865a9651c5d6054f57347c048c2c3cd55',
    }
    for relative, expected in expected_existing.items():
        regular(rows[prefix + relative], 0o100644)
        if digest(rows[prefix + relative]['data']) != expected:
            raise ValueError('Pinned engineering module dependency differs: ' + relative)
    source = ordinary_file(tool_root / 'usr/lib/modules' / DEBIAN_VERSION / (DEBIAN_META_MODULE + '.xz'))
    if file_digest(source) != DEBIAN_META_COMPRESSED_SHA256:
        raise ValueError('Pinned engineering bridge-meta module differs')
    inputs[source] = DEBIAN_META_COMPRESSED_SHA256
    with lzma.open(source, 'rb') as stream:
        data = stream.read(8 * 1024 * 1024 + 1)
    check_module(data, DEBIAN_VERSION)
    if digest(data) != DEBIAN_META_SHA256 or b'depends=nf_tables,bridge\0' not in data:
        raise ValueError('Bridge-meta module bytes or dependency declaration differ')
    bridge = ordinary_file(tool_root / 'usr/sbin/bridge')
    if file_digest(bridge) != DEBIAN_BRIDGE_SHA256:
        raise ValueError('Pinned iproute2 bridge binary differs')
    inputs[bridge] = DEBIAN_BRIDGE_SHA256
    if 'usr/sbin/bridge' in rows or prefix + DEBIAN_META_MODULE in rows:
        raise ValueError('Engineering addition unexpectedly already exists')
    additions = {'usr/sbin/bridge': (bridge.read_bytes(), 0o100755), prefix + DEBIAN_META_MODULE: (data, 0o100644)}
    kmod = ordinary_file(tool_root / 'usr/bin/kmod')
    depmod = tool_root / 'usr/sbin/depmod'
    if not depmod.is_symlink() or depmod.resolve() != kmod.resolve():
        raise ValueError('Expected the scoped kmod depmod entry point')
    inputs[kmod] = file_digest(kmod)
    with tempfile.TemporaryDirectory(prefix='aegis-core-module-index-') as temporary:
        root = Path(temporary)
        for name, entry in rows.items():
            if name.startswith(prefix) and not stat.S_ISDIR(entry['fields'][1]):
                regular(entry)
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(entry['data'])
        path = root / prefix / DEBIAN_META_MODULE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        result = subprocess.run([str(depmod), '-b', str(root), DEBIAN_VERSION], env=env,
                                check=True, text=True, capture_output=True, timeout=60)
        if result.stderr.strip():
            raise ValueError('Engineering depmod reported: ' + result.stderr.strip())
        directory = root / prefix
        module_dependencies(directory)
        for name in sorted(MODULE_INDEXES):
            content = ordinary_file(directory / name).read_bytes()
            if prefix + name not in rows or content != rows[prefix + name]['data']:
                additions[prefix + name] = (content, 0o100644)
    return additions, set(), {
        'kind': 'exact-debian-kernel-with-pinned-module-addition', 'kernel_version': DEBIAN_VERSION,
        'kernel_sha256': BASE_KERNEL_SHA256['engineering'], 'kernel_package_sha256': DEBIAN_KERNEL_PACKAGE_SHA256,
        'module_added': DEBIAN_META_MODULE, 'module_sha256': DEBIAN_META_SHA256,
        'module_dependency_sha256': expected_existing,
        'bridge_sha256': DEBIAN_BRIDGE_SHA256, 'iproute2_package_sha256': DEBIAN_IPROUTE_PACKAGE_SHA256,
        'depmod_sha256': inputs[kmod], 'dependency_indexes_regenerated_in_private_directory': True,
    }


def source_replacement(rows, build, modules, provenance_path, expected_provenance, inputs):
    """Bind the new kernel, configuration and every module byte to one build."""
    ordinary_file(provenance_path)
    if not expected_provenance or file_digest(provenance_path) != expected_provenance:
        raise ValueError('Source kernel provenance digest differs')
    report = json.loads(provenance_path.read_text())
    expected = {'schema_version': 1, 'kind': 'source-kernel-and-full-module-rebuild',
                'kernel_version': SOURCE_VERSION, 'kernel_source_sha256': SOURCE_ARCHIVE_SHA256,
                'base_config_sha256': SOURCE_BASE_CONFIG_SHA256, 'source_patches': [],
                'all_selected_loadable_modules_rebuilt': True, 'old_module_tree_reuse_permitted': False}
    for key, value in expected.items():
        if report.get(key) != value or type(report.get(key)) is not type(value):
            raise ValueError('Source kernel provenance field differs: ' + key)
    inputs[provenance_path] = expected_provenance
    config = ordinary_file(build / '.config')
    kernel = ordinary_file(build / 'arch/x86/boot/bzImage')
    release_file = ordinary_file(build / 'include/config/kernel.release')
    for path, key in [(config, 'configuration_sha256'), (kernel, 'kernel_sha256')]:
        if file_digest(path) != report[key]:
            raise ValueError('Rebuilt source artifact differs: ' + key)
        inputs[path] = report[key]
    if release_file.read_text().strip() != SOURCE_VERSION:
        raise ValueError('Rebuilt kernel does not declare the distinct source ABI')
    inputs[release_file] = file_digest(release_file)
    kernel_bytes = kernel.read_bytes()
    if (not 1024 * 1024 <= len(kernel_bytes) <= 64 * 1024 * 1024
            or len(kernel_bytes) != report['kernel_bytes'] or kernel_bytes[0x202:0x206] != b'HdrS'
            or kernel_bytes[0x1fe:0x200] != b'\x55\xaa'):
        raise ValueError('Source kernel boot-image identity or size differs')
    validator_path = Path(__file__).parents[1] / 'buildroot/board/x86_64/verify-kernel-config.py'
    validator = load('aegis_core_kernel_configuration', validator_path)
    actual = validator.configuration(config)
    for names in validator.REQUIRED_GROUPS.values():
        for name in names.split():
            symbol = 'CONFIG_' + name
            if actual.get(symbol) != validator.REQUIRED_VALUES.get(symbol, 'y'):
                raise ValueError('Required source kernel control is missing: ' + symbol)
    if actual.get('CONFIG_LOCALVERSION') != '"-aegis05"':
        raise ValueError('Source configuration does not declare the distinct ABI')
    inputs[validator_path] = file_digest(validator_path)
    fragment_path = ordinary_file(validator_path.with_name('linux.fragment'))
    for symbol, expected in validator.configuration(fragment_path).items():
        if actual.get(symbol) != expected:
            raise ValueError('Rebuilt source configuration differs from the requested fragment: ' + symbol)
    inputs[fragment_path] = file_digest(fragment_path)
    if modules.is_symlink() or not modules.is_dir() or modules.name != SOURCE_VERSION:
        raise ValueError('Source modules must be the matching ordinary ABI directory')
    expected_files = {}
    for row in report['modules']:
        name = helpers.canonical(row['path'])
        if name in expected_files or name == '.' or not source_module_file(name):
            raise ValueError('Unexpected or duplicate module manifest path: ' + name)
        expected_files[name] = row
    actual_files = set()
    replacements = {}
    prefix = 'usr/lib/modules/' + SOURCE_VERSION + '/'
    for path in sorted(modules.rglob('*')):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError('Source module tree contains a symlink or special file: ' + str(path))
        if path.is_dir():
            continue
        name = path.relative_to(modules).as_posix()
        if name not in expected_files:
            raise ValueError('Unmanifested source module file: ' + name)
        data = path.read_bytes()
        entry = expected_files[name]
        if len(data) != entry['bytes'] or digest(data) != entry['sha256']:
            raise ValueError('Source module file differs: ' + name)
        if name.endswith('.ko'):
            check_module(data, SOURCE_VERSION)
        actual_files.add(name)
        replacements[prefix + name] = (data, 0o100644)
        inputs[path] = entry['sha256']
    if actual_files != set(expected_files):
        raise ValueError('Source module tree is incomplete')
    module_dependencies(modules)
    module_names = {name for name in actual_files if name.endswith('.ko')}
    ordered = set((modules / 'modules.order').read_text().splitlines())
    if not module_names or module_names != ordered:
        raise ValueError('Source module tree does not match the complete selected module order')
    builtins = set((modules / 'modules.builtin').read_text().splitlines())
    required = {'kernel/net/8021q/8021q.ko', 'kernel/net/bridge/bridge.ko',
                'kernel/net/netfilter/nf_tables.ko', 'kernel/net/bridge/netfilter/nft_meta_bridge.ko'}
    if not required <= builtins:
        raise ValueError('Rebuilt source kernel lacks required bridge and nft builtins')
    old_prefix = 'usr/lib/modules/' + SOURCE_OLD_VERSION
    removals = {name for name in rows if name == old_prefix or name.startswith(old_prefix + '/')}
    if not removals or any(name.startswith(prefix) for name in rows):
        raise ValueError('Unexpected source module ABI layout in the reviewed base')
    for name in removals:
        helpers.canonical(name)
        entry = rows[name]
        if not stat.S_ISDIR(entry['fields'][1]):
            regular(entry)
    regular(rows['usr/sbin/bridge'], 0o100755)
    if digest(rows['usr/sbin/bridge']['data']) != SOURCE_BRIDGE_SHA256:
        raise ValueError('Retained source bridge tool differs')
    audit = dict(report, provenance_sha256=expected_provenance,
                 removed_module_abi=SOURCE_OLD_VERSION, removed_module_tree_entries=len(removals),
                 retained_bridge_sha256=SOURCE_BRIDGE_SHA256,
                 required_kernel_configuration_validator_sha256=inputs[validator_path],
                 requested_kernel_configuration_fragment_sha256=inputs[fragment_path],
                 qualification='Configuration and artifact closure verified; exact-image runtime gates remain separate')
    return replacements, removals, audit, kernel_bytes


def new_record(name, data, mode, inode, epoch):
    name_bytes = name.encode() + b'\0'
    fields = [inode, mode, 0, 0, 1, epoch, len(data), 0, 0, 0, 0, len(name_bytes), 0]
    return (b'070701' + b''.join(f'{value:08x}'.encode() for value in fields) + name_bytes
            + b'\0' * (-(110 + len(name_bytes)) % 4) + data + b'\0' * (-len(data) % 4))


def repack_records(rows, replacements, removals, epoch, profile):
    """Retain all unenumerated records byte-for-byte, including metadata."""
    replacements, removals = dict(replacements), set(removals)
    old_prefix = 'usr/lib/modules/' + SOURCE_OLD_VERSION
    for name in removals:
        helpers.canonical(name)
        if profile != 'source' or not (name == old_prefix or name.startswith(old_prefix + '/')):
            raise ValueError('Deletion is outside the exact previous source module ABI: ' + name)
    if not removals <= set(rows) or removals & set(replacements):
        raise ValueError('Missing or conflicting module removal')
    prefix = ('usr/lib/modules/' + SOURCE_VERSION + '/' if profile == 'source'
              else 'lib/modules/' + DEBIAN_VERSION + '/')
    allowed = set(OVERLAY) | {'usr/bin/aegis', 'etc/aegis/image-kind', 'etc/resolv.conf'}
    if profile == 'source':
        allowed.add('tests/policy-fixtures/policy-fixtures/default-dnsmasq.conf')
    if profile == 'engineering':
        allowed |= {'usr/sbin/bridge', prefix + DEBIAN_META_MODULE}
        allowed |= {prefix + name for name in MODULE_INDEXES}
    for name, (_, mode) in replacements.items():
        helpers.canonical(name)
        if name not in allowed and not (profile == 'source' and name.startswith(prefix)
                                         and source_module_file(name[len(prefix):])):
            raise ValueError('Replacement is outside the reviewed overlay: ' + name)
        if mode not in (0o100644, 0o100755):
            raise ValueError('Unsupported replacement file mode: ' + name)
    for name in list(replacements):
        for parent in reversed(PurePosixPath(name).parents):
            parent = str(parent)
            if parent == '.':
                continue
            if parent in removals:
                raise ValueError('New record has a removed parent: ' + parent)
            if parent in rows:
                if not stat.S_ISDIR(rows[parent]['fields'][1]):
                    raise ValueError('New record parent is not a directory: ' + parent)
            else:
                replacements.setdefault(parent, (b'', 0o40755))
    changed, added, removed, rebuilt = [], [], [], bytearray()
    next_inode = max(entry['fields'][0] for entry in rows.values()) + 1
    for name, entry in rows.items():
        if name in removals:
            removed.append({'path': '/' + name, 'sha256': digest(entry['data']),
                            'bytes': len(entry['data']), 'mode': oct(entry['fields'][1])})
            continue
        if name == 'TRAILER!!!':
            for extra in sorted(set(replacements) - set(rows), key=lambda n: (len(PurePosixPath(n).parts), n)):
                data, mode = replacements[extra]
                rebuilt.extend(new_record(extra, data, mode, next_inode, epoch))
                next_inode += 1
                added.append({'path': '/' + extra, 'sha256': digest(data), 'bytes': len(data), 'mode': oct(mode)})
            rebuilt.extend(entry['raw'])
            continue
        if name not in replacements:
            rebuilt.extend(entry['raw'])
            continue
        data, mode = replacements[name]
        if profile == 'source' and name == 'etc/resolv.conf':
            resolver_overlay(rows, profile)
        else:
            regular(entry, mode)
        if entry['data'] == data and entry['fields'][1] == mode:
            rebuilt.extend(entry['raw'])
            continue
        fields = list(entry['fields'])
        fields[1], fields[6] = mode, len(data)
        rebuilt.extend(b'070701' + b''.join(f'{value:08x}'.encode() for value in fields)
                       + entry['prefix'] + data + b'\0' * (-len(data) % 4))
        changed.append({'path': '/' + name, 'before_sha256': digest(entry['data']),
                        'after_sha256': digest(data), 'before_bytes': len(entry['data']),
                        'after_bytes': len(data), 'before_mode': oct(entry['fields'][1]),
                        'after_mode': oct(mode), 'other_metadata_unchanged': True})
    rebuilt.extend(b'\0' * (-len(rebuilt) % 512))
    if len(rebuilt) > MAX_UNCOMPRESSED:
        raise ValueError('Rebuilt initramfs exceeds its uncompressed bound')
    after = archive(rebuilt)
    if set(after) != (set(rows) - removals) | set(replacements):
        raise ValueError('Unexpected emitted newc record set')
    if [name for name in after if name in rows] != [name for name in rows if name not in removals]:
        raise ValueError('Surviving newc record ordering changed')
    for name, old in rows.items():
        if name in removals:
            continue
        new = after[name]
        if name not in replacements:
            if old['raw'] != new['raw']:
                raise ValueError('Unrelated newc record changed: ' + name)
        else:
            a, b = list(old['fields']), list(new['fields'])
            a[6] = b[6] = 0
            if profile == 'source' and name == 'etc/resolv.conf':
                a[1] = b[1] = 0
            if a != b or (new['data'], new['fields'][1]) != replacements[name]:
                raise ValueError('Unexpected replacement data or metadata: ' + name)
    for name in set(after) - set(rows):
        if (after[name]['data'], after[name]['fields'][1]) != replacements[name]:
            raise ValueError('Unexpected added record: ' + name)
    return rebuilt, {'replaced_entries': changed, 'added_entries': added, 'removed_entries': removed,
                     'changed_entries': len(changed), 'added_entry_count': len(added),
                     'removed_entry_count': len(removed), 'all_other_records_byte_identical': True,
                     'original_archive_entries': len(rows), 'output_archive_entries': len(after)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=sorted(BASE_SHA256), required=True)
    parser.add_argument('--input-iso', type=Path, required=True)
    parser.add_argument('--expected-input-sha256', required=True)
    parser.add_argument('--controller', type=Path, required=True)
    parser.add_argument('--expected-controller-sha256', required=True)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--base-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--source-kernel-build', type=Path)
    parser.add_argument('--source-modules-dir', type=Path)
    parser.add_argument('--source-kernel-provenance', type=Path)
    parser.add_argument('--expected-source-kernel-provenance-sha256')
    parser.add_argument('--source-date-epoch', type=int, default=1795564800)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    image, controller_path = map(ordinary_file, (args.input_iso, args.controller))
    check_base(args.profile, image, args.expected_input_sha256)
    source_inputs = [args.source_kernel_build, args.source_modules_dir, args.source_kernel_provenance,
                     args.expected_source_kernel_provenance_sha256]
    if (args.profile == 'source' and not all(source_inputs)) or (args.profile == 'engineering' and any(source_inputs)):
        parser.error('All four source-kernel arguments are required only for the source profile')
    controller = controller_path.read_bytes()
    if (digest(controller) != args.expected_controller_sha256 or not 64 <= len(controller) <= 32 * 1024 * 1024
            or controller[:6] != b'\x7fELF\x02\x01' or controller[18:20] != b'\x3e\x00'):
        parser.error('Frozen controller digest or x86-64 ELF identity differs')
    if args.output_dir.exists() or args.report.exists():
        parser.error('Output directory and report must be new; preserve earlier evidence')
    if not 0 <= args.source_date_epoch <= 4102444800:
        parser.error('ISO metadata epoch is out of range')
    inputs = {Path(__file__): file_digest(Path(__file__)), HELPER_PATH: file_digest(HELPER_PATH),
              PARSER_PATH: file_digest(PARSER_PATH), controller_path: args.expected_controller_sha256}
    replacements = {'usr/bin/aegis': (controller, 0o100755)}
    for target, (relative, mode) in OVERLAY.items():
        source = ordinary_file(project / relative)
        data = source.read_bytes()
        replacements[target] = (data, mode)
        inputs[source] = digest(data)
    kind = ('AEGIS Debian-kernel engineering appliance; incremental 0.5.0 core overlay; pinned kernel and userland retained with reviewed bridge tool/module additions.\n'
            if args.profile == 'engineering' else
            'AEGIS Buildroot-base appliance; incremental 0.5.0 core overlay; Linux 6.12.117-aegis05 and all selected modules rebuilt with documented compiler deviation; prior userland retained.\n')
    replacements['etc/aegis/image-kind'] = (kind.encode(), 0o100644)
    tool = ordinary_file(args.tool_root / 'usr/bin/xorriso')
    inputs[tool] = file_digest(tool)
    env = dict(os.environ, LD_LIBRARY_PATH=str(args.tool_root / 'usr/lib/x86_64-linux-gnu'))
    before = helpers.iso_inventory(tool, env, image)
    if before['/boot/vmlinuz']['sha256'] != BASE_KERNEL_SHA256[args.profile]:
        parser.error('Base kernel differs from the reviewed profile')
    helpers.prepare_base(image, args.base_dir, before)
    with gzip.open(args.base_dir / 'initramfs.gz', 'rb') as source:
        raw = source.read(MAX_UNCOMPRESSED + 1)
    if len(raw) > MAX_UNCOMPRESSED:
        parser.error('Base initramfs exceeds its uncompressed bound')
    rows = archive(raw)
    fixture_audit = dns_fixture_guard(rows, replacements, args.profile)
    for target, (_, mode) in replacements.items():
        regular(rows[target], mode)
    if digest(rows['usr/bin/aegis']['data']) != BASE_CONTROLLER_SHA256:
        parser.error('Base controller differs from the reviewed 0.4.0 release')
    old_release, release = release_transition(rows['etc/aegis/release.json']['data'], replacements['etc/aegis/release.json'][0])
    replacements.update(resolver_overlay(rows, args.profile))
    if args.profile == 'source':
        module_changes, removals, module_audit, kernel_bytes = source_replacement(
            rows, args.source_kernel_build, args.source_modules_dir, args.source_kernel_provenance,
            args.expected_source_kernel_provenance_sha256, inputs)
    else:
        module_changes, removals, module_audit = engineering_additions(rows, args.tool_root, env, inputs)
        kernel_bytes = (args.base_dir / 'vmlinuz').read_bytes()
    replacements.update(module_changes)
    rebuilt, audit = repack_records(rows, replacements, removals, args.source_date_epoch, args.profile)
    args.output_dir.mkdir(parents=True, mode=0o700)
    initramfs = args.output_dir / 'initramfs.gz'
    with initramfs.open('xb') as output:
        with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0, compresslevel=6) as zipped:
            zipped.write(rebuilt)
    with gzip.open(initramfs, 'rb') as stream:
        if stream.read(MAX_UNCOMPRESSED + 1) != rebuilt:
            raise ValueError('Serialized initramfs differs from the checked archive')
    kernel = args.output_dir / 'vmlinuz'
    kernel.write_bytes(kernel_bytes)
    checksums = args.output_dir / 'SHA256SUMS'
    checksums.write_text(file_digest(kernel) + '  vmlinuz\n' + file_digest(initramfs) + '  initramfs.gz\n')
    for path in (initramfs, kernel, checksums):
        path.chmod(0o644)
        os.utime(path, (args.source_date_epoch, args.source_date_epoch))
    output_iso = args.output_dir / ('aegis-0.5.0-validation-x86_64.iso' if args.profile == 'engineering' else 'aegis-0.5.0-source-x86_64.iso')
    timestamp = datetime.datetime.fromtimestamp(args.source_date_epoch, datetime.timezone.utc).strftime('%Y%m%d%H%M%S00')
    layout = (['-assess_indev_features', 'replay', '-compliance', 'no_emul_toc']
              if args.profile == 'engineering' else ['-compliance', 'no_emul_toc_off'])
    mapped = {'/boot/initramfs.gz': initramfs, '/boot/SHA256SUMS': checksums}
    if args.profile == 'source':
        mapped['/boot/vmlinuz'] = kernel
    mapping = [part for target, local in mapped.items() for part in ['-map', str(local), target]]
    built = helpers.xorriso(tool, env, ['-indev', str(image), '-outdev', str(output_iso), *layout,
        '-boot_image', 'any', 'replay', '-iso_nowtime', timestamp, '-volume_date', 'c', timestamp,
        '-volume_date', 'm', timestamp, '-volume_date', 'uuid', timestamp, *mapping,
        '-alter_date', 'b-c', timestamp, *mapped, '--', '-alter_date', 'c', timestamp, *mapped, '--', '-end'])
    (args.output_dir / 'xorriso.log').write_text(built.stdout + built.stderr)
    after = helpers.iso_inventory(tool, env, output_iso)
    changed = sorted(name for name in before if before[name]['sha256'] != after.get(name, {}).get('sha256'))
    if set(before) != set(after) or changed != sorted(mapped):
        raise ValueError('Unexpected ISO payload change: ' + repr(changed))
    for target, local in mapped.items():
        if after[target]['sha256'] != file_digest(local):
            raise ValueError('ISO does not contain the checked payload: ' + target)
    if file_digest(image) != args.expected_input_sha256 or any(file_digest(path) != sha for path, sha in inputs.items()):
        raise ValueError('Frozen build input changed during image construction')
    report = {'schema_version': 1, 'operation': 'reviewed-core-0.5.0-overlay', 'profile': args.profile,
        'fresh_buildroot_build': False, 'base_release': old_release, 'release': release,
        'input_iso_sha256': args.expected_input_sha256, 'output_iso_sha256': file_digest(output_iso),
        'input_iso_bytes': image.stat().st_size, 'output_iso_bytes': output_iso.stat().st_size,
        'input_initramfs_sha256': before['/boot/initramfs.gz']['sha256'],
        'output_initramfs_sha256': file_digest(initramfs), 'controller_sha256': args.expected_controller_sha256,
        'kernel_sha256': file_digest(kernel), 'source_date_epoch': args.source_date_epoch,
        'iso_changed_regular_files': changed, 'all_other_iso_regular_payloads_byte_identical': True,
        'iso_boot_metadata': 'Reviewed El Torito/system-area layout replayed; bootloader payloads unchanged',
        'iso_payload_inventory_before': before, 'iso_payload_inventory_after': after,
        'unchanged_elf_userland_except': ['usr/bin/aegis'] + (['usr/sbin/bridge'] if args.profile == 'engineering' else []),
        'appliance_shell_entrypoints_reviewed': sorted(name for name, (_, mode) in OVERLAY.items() if mode == 0o100755),
        'embedded_dns_fixture': fixture_audit, 'local_resolver': 'nameserver 127.0.0.1',
        'public_update_trust_unchanged': True, 'signed_update_bundle_created': False,
        'kernel_support': module_audit,
        'build_inputs': [{'path': str(path.relative_to(project)) if path.is_relative_to(project) else path.name,
                          'sha256': sha} for path, sha in sorted(inputs.items())],
        'xorriso_sha256': file_digest(tool), 'qualification': 'Exact-image runtime gates required separately', **audit}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as output:
        output.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'profile': args.profile, 'iso': str(output_iso), 'iso_sha256': report['output_iso_sha256'],
                      'bytes': report['output_iso_bytes'], 'changed_newc_records': audit['changed_entries'],
                      'added_newc_records': audit['added_entry_count'], 'removed_newc_records': audit['removed_entry_count']}))


if __name__ == '__main__':
    main()
