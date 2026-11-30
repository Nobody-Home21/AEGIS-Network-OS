#!/usr/bin/env python3
"""Create the reviewed 0.4.0 appliance overlay on an exact 0.3.1 ISO.

This is an incremental build, not a fresh Buildroot build. The base kernel,
userland, bootloader payloads and update trust remain unchanged. Only enumerated
AEGIS files and the engineering kernel's pinned VLAN/bridge module closure may
change. No host mounts, block devices, signing keys or VMs are used.
"""
import argparse
import datetime
import gzip
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile


BASE_SHA256 = {
    'engineering': '2b2e033221593e107710f3e19223f28d1954bbee6f3aa8a2f4d937877e230e10',
    'source': '4be96b8d24c0ef85aa9b860be88288b5371d07c71a0f276153d2ee6c1100592e',
}
BASE_CONTROLLER_SHA256 = 'eacc984d1085d172d765ad7f854e14658bf29163dd4f2dfb97d34d1633126091'
BASE_DNS_FIXTURE_SHA256 = '46076d52ae6a6c6776b758ff7bfa987d12a706d31cfbae812623f1e97156cbca'
DNS_FIXTURE = 'tests/policy-fixtures/default-dnsmasq.conf'
DEBIAN_KERNEL_VERSION = '6.12.117+deb13-amd64'
DEBIAN_KERNEL_SHA256 = '14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed'
DEBIAN_PACKAGE_SHA256 = 'ca712d36790184f6ac125ce2b20ea4e2202ae6bb7817b7de268f1f0115ccda73'
MODULES = {
    'kernel/net/802/garp.ko.xz': 'f27c887931c7090888a948a14fc8575bdf74e711d7966c24a7a3185f893728ee',
    'kernel/net/802/mrp.ko.xz': 'b9299243f2d9f5a39ad1c164d9d74d5bf6e2ed73ab71a9a768eb758b93f303ec',
    'kernel/net/802/stp.ko.xz': '2fb8b5d02a426ba9655e82b25a6b779ca2dd03d8758a927357165b619fae7490',
    'kernel/net/8021q/8021q.ko.xz': 'dbd402971f62aee24a4d93bccab321e41ee6669b95b8c9d2239cd5379ba341fd',
    'kernel/net/llc/llc.ko.xz': '9f7a632b1623c32a6ef4ec862103e96cff4ad45dee93260314fa15ebb2dabfd6',
    'kernel/net/bridge/bridge.ko.xz': '83806c3bc208e8dff09bbcac63227a2aa06748e94994b97b8fe9ea17f50fafd9',
}
MODULE_INDEXES = {
    'modules.alias', 'modules.alias.bin', 'modules.builtin.alias.bin',
    'modules.builtin.bin', 'modules.dep', 'modules.dep.bin', 'modules.devname',
    'modules.softdep', 'modules.symbols', 'modules.symbols.bin', 'modules.weakdep',
}
OVERLAY = {
    'init': ('appliance/validation/init', 0o100755),
    'usr/sbin/aegis-auto-install': ('appliance/validation/install.sh', 0o100755),
    'etc/init.d/S40aegis': ('appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis', 0o100755),
    # S40's deferred address announcements are consumed by this exact monitor;
    # preserve the base ELF userland while replacing both reviewed entrypoints.
    'usr/sbin/aegis-network-monitor': ('appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-monitor', 0o100755),
    'usr/sbin/aegis-console-info': ('appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-console-info', 0o100755),
    'usr/sbin/aegis-console-credentials': ('appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-console-credentials', 0o100755),
    'etc/aegis/release.json': ('appliance/buildroot/board/x86_64/overlay/etc/aegis/release.json', 0o100644),
    DNS_FIXTURE: ('tests/policy-fixtures/default-dnsmasq.conf', 0o100644),
}
MAX_UNCOMPRESSED = 512 * 1024 * 1024


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HELPER_PATH = Path(__file__).with_name('controller-hotfix.py')
helpers = load('aegis_milestone_iso_helpers', HELPER_PATH)
cpio, PARSER_PATH = helpers.load_parser()
digest, file_digest, ordinary_file = helpers.digest, helpers.file_digest, helpers.ordinary_file


def archive(raw):
    result = {}
    for entry in cpio.records(raw):
        name = helpers.canonical(entry['name'])
        if name in result:
            raise ValueError('Duplicate newc path: ' + name)
        result[name] = entry
    return result


def release_transition(before, after):
    old, new = json.loads(before), json.loads(after)
    fields = {'schema_version', 'product', 'architecture', 'compatibility',
              'version', 'sequence', 'state_schema'}
    if set(old) != fields or set(new) != fields:
        raise ValueError('Unexpected release identity fields')
    if old['version'] != '0.3.1' or type(old['sequence']) is not int or old['sequence'] != 301:
        raise ValueError('Expected the reviewed 0.3.1 sequence 301 base')
    if new['version'] != '0.4.0' or type(new['sequence']) is not int or new['sequence'] != 400:
        raise ValueError('Expected the reviewed 0.4.0 sequence 400 milestone')
    if (type(old['state_schema']) is not int or old['state_schema'] != 1
            or type(new['state_schema']) is not int or new['state_schema'] != 2):
        raise ValueError('Expected the reviewed state compatibility transition from generation 1 to 2')
    for field in fields - {'version', 'sequence', 'state_schema'}:
        if old[field] != new[field] or type(old[field]) is not type(new[field]):
            raise ValueError('Unsupported compatibility or state-identity change: ' + field)
    return old, new


def regular(entry, mode=None):
    actual, uid, gid, links = entry['fields'][1:5]
    if not stat.S_ISREG(actual) or (mode is not None and actual != mode) or (uid, gid, links) != (0, 0, 1):
        raise ValueError('Expected root-owned regular file with one link: ' + entry['name'])


def dns_fixture_overlay(rows, replacements, profile):
    """Only the known singleton lease override is removed from embedded data."""
    paths = [DNS_FIXTURE]
    if profile == 'source':
        # This duplicate is present in the reviewed source base. Retain its
        # existence/metadata while correcting the same known lease directive.
        paths.append('tests/policy-fixtures/policy-fixtures/default-dnsmasq.conf')
    payload, mode = replacements[DNS_FIXTURE]
    removed = b'dhcp-leasefile=/var/lib/aegis/dnsmasq.leases\n'
    for name in paths:
        entry = rows[name]
        regular(entry, 0o100644)
        if digest(entry['data']) != BASE_DNS_FIXTURE_SHA256 or entry['data'].count(removed) != 1:
            raise ValueError('Embedded DNS fixture differs from the reviewed base: ' + name)
        if mode != 0o100644 or payload != entry['data'].replace(removed, b''):
            raise ValueError('DNS fixture replacement is not exactly the reviewed lease-option removal')
        replacements[name] = (payload, mode)
    return {'paths': paths, 'base_sha256': BASE_DNS_FIXTURE_SHA256,
            'replacement_sha256': digest(payload),
            'change': 'Remove singleton dhcp-leasefile config override; runtime selects its private lease path explicitly'}


def kernel_modules(rows, profile, tool_root, env, kernel_sha256):
    """Produce a closed, audited module addition without extracting guest paths."""
    if profile == 'source':
        name = 'usr/lib/modules/6.12.117/modules.builtin'
        regular(rows[name])
        builtins = set(rows[name]['data'].decode().splitlines())
        required = {'kernel/net/8021q/8021q.ko', 'kernel/net/bridge/bridge.ko',
                    'kernel/net/802/stp.ko', 'kernel/net/llc/llc.ko'}
        if not required <= builtins:
            raise ValueError('Source kernel does not contain the required VLAN/bridge/STP/LLC support')
        return {}, {'kind': 'verified-source-kernel-builtins', 'kernel_version': '6.12.117',
                    'builtin_support': sorted(required), 'modules_added': []}
    if kernel_sha256 != DEBIAN_KERNEL_SHA256:
        raise ValueError('Engineering kernel is not the exact pinned module ABI')
    module_prefix = 'lib/modules/' + DEBIAN_KERNEL_VERSION + '/'
    source_root = tool_root / 'usr/lib/modules' / DEBIAN_KERNEL_VERSION
    depmod = tool_root / 'usr/sbin/depmod'
    kmod = ordinary_file(tool_root / 'usr/bin/kmod')
    if not depmod.is_symlink() or depmod.resolve() != kmod.resolve():
        raise ValueError('Expected the pinned kmod depmod entry point')
    added, sources = {}, []
    for name, expected in sorted(MODULES.items()):
        source = ordinary_file(source_root / name)
        if file_digest(source) != expected:
            raise ValueError('Pinned kernel module differs: ' + name)
        with lzma.open(source, 'rb') as stream:
            data = stream.read(4 * 1024 * 1024 + 1)
        if (len(data) > 4 * 1024 * 1024 or data[:6] != b'\x7fELF\x02\x01'
                or data[18:20] != b'\x3e\x00'
                or ('vermagic=' + DEBIAN_KERNEL_VERSION + ' ').encode() not in data):
            raise ValueError('Kernel module architecture, ABI or size differs: ' + name)
        target = module_prefix + name.removesuffix('.xz')
        if target in rows:
            raise ValueError('Reviewed module addition already exists in the base')
        added[target] = (data, 0o100644)
        sources.append({'path': '/' + target, 'compressed_source': name,
                        'compressed_sha256': expected, 'sha256': digest(data), 'bytes': len(data)})
    # Extract only regular module files to an empty private directory; no guest
    # symlinks, devices or absolute paths are materialized on the host.
    with tempfile.TemporaryDirectory(prefix='aegis-module-index-') as temporary:
        root = Path(temporary)
        for name, entry in rows.items():
            if not name.startswith(module_prefix) or stat.S_ISDIR(entry['fields'][1]):
                continue
            regular(entry)
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(entry['data'])
        for name, (data, _) in added.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        result = subprocess.run([str(depmod), '-b', str(root), DEBIAN_KERNEL_VERSION],
                                env=env, check=True, text=True, capture_output=True, timeout=60)
        if result.stderr.strip():
            raise ValueError('Kernel module dependency generation reported: ' + result.stderr.strip())
        directory = root / module_prefix
        for line in (directory / 'modules.dep').read_text().splitlines():
            module, dependencies = line.split(':', 1)
            for relative in [module, *dependencies.split()]:
                helpers.canonical(relative)
                if not (directory / relative).is_file():
                    raise ValueError('Kernel dependency closure is incomplete: ' + relative)
        for name in sorted(MODULE_INDEXES):
            path = ordinary_file(directory / name)
            data = path.read_bytes()
            key = module_prefix + name
            if key not in rows or rows[key]['data'] != data:
                added[key] = (data, 0o100644)
    return added, {'kind': 'pinned-debian-module-closure', 'kernel_version': DEBIAN_KERNEL_VERSION,
                   'kernel_sha256': DEBIAN_KERNEL_SHA256, 'debian_package_sha256': DEBIAN_PACKAGE_SHA256,
                   'depmod_sha256': file_digest(depmod), 'modules_added': sources,
                   'dependency_indexes_regenerated_in_private_directory': True}


def new_record(name, data, mode, inode, epoch):
    name_bytes = name.encode() + b'\0'
    fields = [inode, mode, 0, 0, 1, epoch, len(data), 0, 0, 0, 0, len(name_bytes), 0]
    header = b'070701' + b''.join(f'{value:08x}'.encode() for value in fields)
    return header + name_bytes + b'\0' * (-(110 + len(name_bytes)) % 4) + data + b'\0' * (-len(data) % 4)


def repack_records(rows, replacements, epoch):
    """Retain unrelated record bytes and metadata, and audit every addition."""
    replacements = dict(replacements)
    for name in list(replacements):
        helpers.canonical(name)
        for parent in reversed(PurePosixPath(name).parents):
            parent = str(parent)
            if parent == '.':
                continue
            if parent in rows:
                if not stat.S_ISDIR(rows[parent]['fields'][1]):
                    raise ValueError('Overlay parent is not a directory: ' + parent)
            else:
                replacements.setdefault(parent, (b'', 0o40755))
    changed, added, rebuilt = [], [], bytearray()
    next_inode = max(entry['fields'][0] for entry in rows.values()) + 1
    for name, entry in rows.items():
        if name == 'TRAILER!!!':
            # Parent directories precede their children; old record order is
            # otherwise retained, including hardlinks unrelated to this overlay.
            for extra in sorted(set(replacements) - set(rows), key=lambda p: (len(PurePosixPath(p).parts), p)):
                data, mode = replacements[extra]
                rebuilt.extend(new_record(extra, data, mode, next_inode, epoch))
                next_inode += 1
                added.append({'path': '/' + extra, 'sha256': digest(data), 'bytes': len(data),
                              'mode': oct(mode), 'uid': 0, 'gid': 0})
            rebuilt.extend(entry['raw'])
            continue
        if name not in replacements or entry['data'] == replacements[name][0]:
            rebuilt.extend(entry['raw'])
            continue
        data, mode = replacements[name]
        regular(entry, mode)
        fields = list(entry['fields'])
        fields[6] = len(data)
        rebuilt.extend(b'070701' + b''.join(f'{value:08x}'.encode() for value in fields))
        rebuilt.extend(entry['prefix'])
        rebuilt.extend(data)
        rebuilt.extend(b'\0' * (-len(data) % 4))
        changed.append({'path': '/' + name, 'before_sha256': digest(entry['data']),
                        'after_sha256': digest(data), 'before_bytes': len(entry['data']),
                        'after_bytes': len(data), 'metadata_unchanged_except_size': True})
    rebuilt.extend(b'\0' * (-len(rebuilt) % 512))
    after = archive(rebuilt)
    if set(after) != set(rows) | set(replacements):
        raise ValueError('Unexpected emitted newc record set')
    if [name for name in after if name in rows] != list(rows):
        raise ValueError('Existing newc record ordering changed')
    for name, old in rows.items():
        new = after[name]
        if name not in replacements:
            if old['raw'] != new['raw']:
                raise ValueError('Unrelated newc record changed: ' + name)
        else:
            a, b = list(old['fields']), list(new['fields'])
            a[6] = b[6] = 0
            if a != b or new['data'] != replacements[name][0]:
                raise ValueError('Unexpected replacement data or metadata: ' + name)
    for name in set(after) - set(rows):
        if after[name]['data'] != replacements[name][0] or after[name]['fields'][1] != replacements[name][1]:
            raise ValueError('Unexpected added record: ' + name)
    return rebuilt, {'replaced_entries': changed, 'added_entries': added,
                     'changed_entries': len(changed), 'added_entry_count': len(added),
                     'all_other_records_byte_identical': True,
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
    parser.add_argument('--source-date-epoch', type=int, default=1795478400)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    image, controller_path = map(ordinary_file, (args.input_iso, args.controller))
    if args.expected_input_sha256 != BASE_SHA256[args.profile] or file_digest(image) != args.expected_input_sha256:
        parser.error('Input ISO is not the reviewed 0.3.1 artifact for this profile')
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
    kind = ('AEGIS Debian-kernel engineering appliance; incremental milestone 0.4.0; pinned kernel and userland retained.\n'
            if args.profile == 'engineering' else
            'AEGIS Buildroot-base appliance; incremental milestone 0.4.0; verified 0.3 kernel and userland retained.\n')
    replacements['etc/aegis/image-kind'] = (kind.encode(), 0o100644)
    tool = ordinary_file(args.tool_root / 'usr/bin/xorriso')
    env = dict(os.environ, LD_LIBRARY_PATH=str(args.tool_root / 'usr/lib/x86_64-linux-gnu'))
    before = helpers.iso_inventory(tool, env, image)
    helpers.prepare_base(image, args.base_dir, before)
    with gzip.open(args.base_dir / 'initramfs.gz', 'rb') as source:
        raw = source.read(MAX_UNCOMPRESSED + 1)
    if len(raw) > MAX_UNCOMPRESSED:
        parser.error('Base initramfs exceeds its uncompressed bound')
    rows = archive(raw)
    dns_fixture_audit = dns_fixture_overlay(rows, replacements, args.profile)
    for target, (_, mode) in replacements.items():
        if target == 'etc/aegis/image-kind' and args.profile == 'engineering':
            if target in rows:
                parser.error('Unexpected image label in the reviewed engineering base')
        else:
            regular(rows[target], mode)
    if digest(rows['usr/bin/aegis']['data']) != BASE_CONTROLLER_SHA256:
        parser.error('Base controller differs from the reviewed 0.3.1 release')
    old_release, release = release_transition(rows['etc/aegis/release.json']['data'], replacements['etc/aegis/release.json'][0])
    module_replacements, module_audit = kernel_modules(rows, args.profile, args.tool_root, env, before['/boot/vmlinuz']['sha256'])
    replacements.update(module_replacements)
    rebuilt, audit = repack_records(rows, replacements, args.source_date_epoch)
    args.output_dir.mkdir(parents=True, mode=0o700)
    initramfs = args.output_dir / ('aegis-validation-initramfs.cpio.gz' if args.profile == 'engineering' else 'initramfs.gz')
    with initramfs.open('xb') as output:
        with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0, compresslevel=6) as zipped:
            zipped.write(rebuilt)
    with gzip.open(initramfs, 'rb') as stream:
        if stream.read(MAX_UNCOMPRESSED + 1) != rebuilt:
            raise ValueError('Serialized initramfs differs from checked newc records')
    kernel = args.output_dir / 'vmlinuz'
    kernel.write_bytes((args.base_dir / 'vmlinuz').read_bytes())
    checksums = args.output_dir / 'SHA256SUMS'
    checksums.write_text(file_digest(kernel) + '  vmlinuz\n' + file_digest(initramfs) + '  initramfs.gz\n')
    for path in (initramfs, kernel, checksums):
        path.chmod(0o644)
        os.utime(path, (args.source_date_epoch, args.source_date_epoch))
    output_iso = args.output_dir / ('aegis-validation-x86_64-bios.iso' if args.profile == 'engineering' else 'aegis-source-x86_64.iso')
    timestamp = datetime.datetime.fromtimestamp(args.source_date_epoch, datetime.timezone.utc).strftime('%Y%m%d%H%M%S00')
    layout = (['-assess_indev_features', 'replay', '-compliance', 'no_emul_toc']
              if args.profile == 'engineering' else ['-compliance', 'no_emul_toc_off'])
    built = helpers.xorriso(tool, env, ['-indev', str(image), '-outdev', str(output_iso), *layout,
        '-boot_image', 'any', 'replay', '-iso_nowtime', timestamp,
        '-volume_date', 'c', timestamp, '-volume_date', 'm', timestamp, '-volume_date', 'uuid', timestamp,
        '-map', str(initramfs), '/boot/initramfs.gz', '-map', str(checksums), '/boot/SHA256SUMS',
        '-alter_date', 'b-c', timestamp, '/boot/initramfs.gz', '/boot/SHA256SUMS', '--',
        '-alter_date', 'c', timestamp, '/boot/initramfs.gz', '/boot/SHA256SUMS', '--', '-end'])
    (args.output_dir / 'xorriso.log').write_text(built.stdout + built.stderr)
    after = helpers.iso_inventory(tool, env, output_iso)
    changed = sorted(name for name in before if before[name]['sha256'] != after.get(name, {}).get('sha256'))
    if set(before) != set(after) or changed != ['/boot/SHA256SUMS', '/boot/initramfs.gz']:
        raise ValueError('Unexpected ISO payload change: ' + repr(changed))
    if after['/boot/initramfs.gz']['sha256'] != file_digest(initramfs) or after['/boot/SHA256SUMS']['sha256'] != file_digest(checksums):
        raise ValueError('ISO does not contain the checked replacement payloads')
    if file_digest(image) != args.expected_input_sha256 or any(file_digest(path) != sha for path, sha in inputs.items()):
        raise ValueError('Frozen build input changed during image construction')
    report = {'schema_version': 1, 'operation': 'reviewed-milestone-overlay', 'profile': args.profile,
        'fresh_buildroot_build': False, 'base_release': old_release, 'release': release,
        'input_iso_sha256': args.expected_input_sha256, 'output_iso_sha256': file_digest(output_iso),
        'input_iso_bytes': image.stat().st_size, 'output_iso_bytes': output_iso.stat().st_size,
        'input_initramfs_sha256': before['/boot/initramfs.gz']['sha256'],
        'output_initramfs_sha256': file_digest(initramfs), 'controller_sha256': args.expected_controller_sha256,
        'kernel_sha256': file_digest(kernel), 'source_date_epoch': args.source_date_epoch,
        'iso_changed_regular_files': changed, 'all_other_iso_regular_payloads_byte_identical': True,
        'iso_boot_metadata': 'Reviewed El Torito/system-area layout replayed; bootloader payloads unchanged',
        'iso_payload_inventory_before': before, 'iso_payload_inventory_after': after,
        'elf_userland_binaries_and_libraries_unchanged_except_aegis': True,
        'appliance_shell_entrypoints_replaced': sorted(name for name, (_, mode) in OVERLAY.items() if mode == 0o100755),
        'embedded_dns_fixture_overlay': dns_fixture_audit,
        'public_update_trust_unchanged': True,
        'signed_update_bundle_created': False, 'kernel_support': module_audit,
        'build_inputs': [{'path': str(path.relative_to(project)) if path.is_relative_to(project) else path.name,
                          'sha256': sha} for path, sha in sorted(inputs.items())],
        'xorriso_sha256': file_digest(tool), 'qualification': 'Exact-image runtime gates required separately', **audit}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as output:
        output.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'profile': args.profile, 'iso': str(output_iso), 'iso_sha256': report['output_iso_sha256'],
                      'bytes': report['output_iso_bytes'], 'changed_newc_records': audit['changed_entries'],
                      'added_newc_records': audit['added_entry_count']}))


if __name__ == '__main__':
    main()
