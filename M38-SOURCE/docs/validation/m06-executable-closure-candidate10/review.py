#!/usr/bin/env python3
"""Read-only image10 executable closure review; never executes image programs.

The pure-Python reader inspects the retained exact newc archive and compares
every selected byte stream with the actual SquashFS inventory. ELF analysis
uses program/dynamic headers, not ldd or a dynamic loader invocation.
"""
from pathlib import Path
import gzip
import hashlib
import json
import posixpath
import stat
import struct

BASE = Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
IMAGE = BASE / 'aegis-engineering06-candidate10'
HERE = Path(__file__).resolve().parent
PATH_DIRS = ['/usr/sbin', '/usr/bin', '/sbin', '/bin']
LIB_DIRS = ['/lib/x86_64-linux-gnu', '/usr/lib/x86_64-linux-gnu',
            '/lib64', '/usr/lib64', '/lib', '/usr/lib']


def identity(path):
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': digest}


def parse_elf(data):
    assert data[:7] == b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<H', data, 18)[0] == 62
    offset = struct.unpack_from('<Q', data, 32)[0]
    size, count = struct.unpack_from('<HH', data, 54)
    assert size == 56 and count <= 128 and offset + size * count <= len(data)
    headers = [struct.unpack_from('<IIQQQQQQ', data, offset + i * size)
               for i in range(count)]
    dynamic = {}
    for header in headers:
        assert header[2] + header[5] <= len(data)
        if header[0] == 2:
            assert header[5] % 16 == 0
            for at in range(header[2], header[2] + header[5], 16):
                tag, value = struct.unpack_from('<qQ', data, at)
                if tag == 0:
                    break
                dynamic.setdefault(tag, []).append(value)
    def cstring(at, limit):
        assert 0 <= at < len(data) and 0 < limit <= len(data) - at
        end = data.index(b'\0', at, at + limit)
        return data[at:end].decode('ascii')
    strings = string_size = 0
    if 5 in dynamic:
        address = dynamic[5][0]
        string_size = dynamic[10][0]
        header = next(h for h in headers
                      if h[0] == 1 and h[3] <= address < h[3] + h[5])
        strings = header[2] + address - header[3]
        assert strings + string_size <= len(data)
    def values(tag):
        return [cstring(strings + at, string_size - at)
                for at in dynamic.get(tag, [])]
    interpreters = [cstring(h[2], h[5]) for h in headers if h[0] == 3]
    assert len(interpreters) <= 1
    return {'needed': values(1), 'rpath': values(15), 'runpath': values(29),
            'interpreter': interpreters[0] if interpreters else None}


def read_archive(inventory):
    elf, scripts, regular, other_elf = {}, {}, {}, []
    expanded = 0
    with gzip.open(IMAGE / 'root-staging.cpio.gz', 'rb') as stream:
        while True:
            header = stream.read(110)
            assert header[:6] == b'070701'
            fields = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
            assert 1 <= fields[11] <= 4096 and fields[6] <= 32 * 1024 * 1024
            raw_name = stream.read(fields[11])
            assert raw_name.endswith(b'\0')
            name = raw_name[:-1].decode('utf-8')
            stream.read((-(110 + fields[11])) % 4)
            data = stream.read(fields[6])
            assert len(data) == fields[6]
            stream.read((-fields[6]) % 4)
            if name == 'TRAILER!!!':
                break
            assert name and not name.startswith('/') and '..' not in name.split('/')
            expanded += len(data)
            assert expanded <= 256 * 1024 * 1024
            if not stat.S_ISREG(fields[1]):
                continue
            assert name not in regular
            digest = hashlib.sha256(data).hexdigest()
            regular[name] = {'bytes': len(data), 'sha256': digest}
            assert inventory[name]['sha256'] == digest, name
            assert int(inventory[name]['size_or_device']) == len(data), name
            if data.startswith(b'\x7fELF\x02\x01\x01') and \
                    struct.unpack_from('<H', data, 16)[0] in (2, 3):
                elf[name] = parse_elf(data)
            elif data.startswith(b'\x7fELF'):
                other_elf.append(name)
            elif data.startswith(b'#!'):
                scripts[name] = data.decode('utf-8')
    return elf, scripts, regular, other_elf


def main():
    inventory_path = IMAGE / 'candidate10-root-inventory.json'
    assert identity(inventory_path)['sha256'] == \
        '85c8a2be9de9e016d0c485e64d4d12d968669c6017bffdbb14a6d0be988f13c4'
    inventory = json.loads(inventory_path.read_text())
    archive_id = identity(IMAGE / 'root-staging.cpio.gz')
    assert archive_id['sha256'] == \
        'df34de5513b47599d6d7316c80d2437ee945879ef2693af7b775e6826a2c3e0c'
    source_paths = ['src/' + name + '.rs' for name in [
        'network', 'bridge_vlan', 'qos', 'runtime', 'services', 'detection',
        'sensor', 'utm', 'advanced', 'ssh', 'worker', 'auth', 'maintenance', 'updates']]
    source_paths += ['appliance/validation/build-initramfs.py',
                     'appliance/validation/install.sh']
    source_paths += [str(p.relative_to(REPO)) for p in sorted(
        (REPO / 'appliance/buildroot/board/x86_64/overlay').rglob('*'))
        if p.is_file() and ('/usr/sbin/' in str(p) or '/etc/init.d/' in str(p)
                           or '/usr/share/udhcpc/' in str(p))]
    sources_before = {p: identity(REPO / p) for p in source_paths}
    elf, scripts, regular, other_elf = read_archive(inventory)

    def resolve(value):
        path = posixpath.normpath('/' + value.lstrip('/')).lstrip('/')
        for _ in range(40):
            parts = path.split('/')
            for index in range(len(parts)):
                key = '/'.join(parts[:index + 1])
                entry = inventory.get(key)
                if entry and entry['mode'].startswith('l'):
                    target = entry['target']
                    target = target if target.startswith('/') else \
                        posixpath.join(posixpath.dirname(key), target)
                    path = posixpath.normpath('/' + posixpath.join(
                        target.lstrip('/'), *parts[index + 1:])).lstrip('/')
                    break
            else:
                return path if path in inventory else None
        raise AssertionError('image symlink loop: ' + value)

    required = []
    def program(name, choices, reason):
        resolved = [(p, resolve(p)) for p in choices]
        available = [(p, r) for p, r in resolved if r is not None]
        assert available, (name, choices)
        selected, path = available[0]
        entry = inventory[path]
        assert entry['mode'].startswith('-') and 'x' in entry['mode'], (name, path)
        assert path in elf or path in scripts, (name, path)
        required.append({'name': name, 'configured_or_first_available_path': selected,
                         'resolved_path': '/' + path, 'reason': reason,
                         'other_available_choices': [p for p, _ in available[1:]],
                         'unneeded_absent_alternatives': [p for p, r in resolved if r is None],
                         **regular[path]})
    def search(name, reason):
        program(name, [p + '/' + name for p in PATH_DIRS], reason)
    for name in ['ip', 'tc', 'bridge', 'nft']:
        search(name, 'Typed network/firewall/QoS compiler and bounded native lifecycle')
    for name in ['squid', 'clamd', 'freshclam', 'redis-server', 'openssl', 'aegis']:
        # UTM discovers only /usr/sbin and /usr/bin first; both are present here.
        program(name, ['/usr/sbin/' + name, '/usr/bin/' + name,
                       '/usr/local/sbin/' + name, '/usr/local/bin/' + name],
                'UTM NativePrograms::discover and fixed credential/worker callers')
    for name, path, reason in [
        ('suricata', '/usr/bin/suricata', 'sensor::SENSOR_BINARY, IDS/IPS/rule validation'),
        ('Squid certificate helper', '/usr/libexec/squid/security_file_certgen',
         'Exact generated sslcrtd_program; fallback discovery alone is insufficient'),
        ('chronyd', '/usr/sbin/chronyd', 'Advanced NTS/time service'),
        ('chronyc', '/usr/bin/chronyc', 'Advanced time readiness/status'),
        ('dhcpcd', '/usr/sbin/dhcpcd', 'Advanced DHCPv6 prefix delegation'),
        ('wg', '/usr/bin/wg', 'Advanced WireGuard configuration/readback'),
        ('zebra', '/usr/lib/frr/zebra', 'Advanced managed FRR daemon'),
        ('bgpd', '/usr/lib/frr/bgpd', 'Advanced managed FRR daemon'),
        ('ospfd', '/usr/lib/frr/ospfd', 'Advanced managed FRR daemon'),
        ('ospf6d', '/usr/lib/frr/ospf6d', 'Advanced managed FRR daemon'),
        ('keepalived', '/usr/sbin/keepalived', 'Advanced VRRP with fixed Aegis notify helper'),
        ('conntrackd', '/usr/sbin/conntrackd', 'Advanced state synchronization/helper'),
        ('syslog-ng', '/usr/sbin/syslog-ng', 'Advanced authenticated TLS audit export'),
        ('sshd', '/usr/sbin/sshd', 'Managed administrator SSH'),
        ('ssh-keygen', '/usr/bin/ssh-keygen', 'Managed SSH native public key preflight'),
        ('sshd-session', '/usr/lib/openssh/sshd-session', 'Packaged OpenSSH split session helper'),
        ('sshd-auth', '/usr/lib/openssh/sshd-auth', 'Packaged OpenSSH split authentication helper'),
        ('shell', '/bin/sh', 'Startup/service script and administrator login interpreter'),
        ('busybox', '/bin/busybox', 'Fixed init/reboot/arping applet invocations'),
        ('flock', '/usr/bin/flock', 'Fixed credential, startup and boot-slot locks'),
        ('grub-editenv', '/usr/bin/grub-editenv', 'Fixed authenticated boot-slot helper'),
        ('blkid', '/usr/sbin/blkid', 'Installer storage identity probing'),
        ('sfdisk', '/usr/sbin/sfdisk', 'Installer partitioning'),
        ('mkfs.vfat', '/usr/sbin/mkfs.vfat', 'Installer EFI filesystem'),
        ('mke2fs', '/usr/sbin/mke2fs', 'Installer boot/state filesystem'),
        ('grub-install', '/usr/sbin/grub-install', 'Installer fixed BIOS bootloader'),
        ('cmp', '/usr/bin/cmp', 'Installer bounded blank-device checks'),
    ]:
        program(name, [path], reason)
    program('dnsmasq', ['/usr/sbin/dnsmasq', '/usr/bin/dnsmasq', '/sbin/dnsmasq'],
            'DNS/DNSSEC, DHCPv4/relay and IPv6 RA/DHCPv6')
    shell_tools = ['awk', 'grep', 'cat', 'chmod', 'chown', 'mkdir', 'mv', 'rm', 'cp',
                   'sleep', 'date', 'sysctl', 'hostname', 'sort', 'tr', 'sed', 'head',
                   'tail', 'cut', 'wc', 'sha256sum', 'mkfifo', 'stty', 'findfs',
                   'mount', 'umount', 'udhcpc', 'modprobe', 'id', 'mktemp', 'sync',
                   'ln', 'dd', 'getty', 'reboot', 'logger', 'find', 'readlink']
    for name in shell_tools:
        search(name, 'Reviewed startup, supervisor, credential or DHCP shell command')

    script_rows = []
    metadata_shebangs = []
    for path, content in sorted(scripts.items()):
        interpreter = content.splitlines()[0][2:].strip().split()[0]
        resolved = resolve(interpreter)
        if path in ['usr/lib/grub/i386-pc/modinfo.sh', 'usr/lib/grub/x86_64-efi/modinfo.sh']:
            # Vendor build-variable metadata, not an Aegis exec target. The
            # exact vendor reader source is not retained in this audit input.
            # Do not claim an absent Bash interpreter is present.
            metadata_shebangs.append({'path': '/' + path, 'declared_interpreter': interpreter,
                                      'interpreter_present': resolved is not None,
                                      'configured_exec_target': False,
                                      'vendor_indirect_reader_source_review': 'not performed; exact source not locally available',
                                      **regular[path]})
            continue
        assert resolved in elf, (path, interpreter)
        script_rows.append({'path': '/' + path, 'interpreter': interpreter,
                            'resolved_interpreter': '/' + resolved, **regular[path]})
    startup_scripts = [name for name in scripts if name == 'init'
                       or name.startswith('etc/init.d/')
                       or name.startswith('usr/sbin/aegis-')
                       or name in ['usr/sbin/passwd', 'usr/share/udhcpc/default.script',
                                   'usr/lib/dhcpcd/dhcpcd-run-hooks']]
    assert all(inventory[p]['mode'].startswith('-rwx') for p in startup_scripts)

    dependencies = []
    for path, info in sorted(elf.items()):
        if info['interpreter']:
            interpreter = resolve(info['interpreter'])
            assert interpreter in elf, (path, info['interpreter'])
        origin = '/' + posixpath.dirname(path)
        dirs = [p.replace('${ORIGIN}', origin).replace('$ORIGIN', origin)
                for value in (info['runpath'] or info['rpath']) for p in value.split(':')]
        # Do not depend on the launcher's working directory for a closure proof.
        # The packaged Suricata has a literal relative '--as-needed' RUNPATH;
        # all its libraries also resolve in the normal image directories.
        unrelied_paths = [p for p in dirs if not p.startswith('/') or '$' in p]
        dirs = [p for p in dirs if p.startswith('/') and '$' not in p]
        edges = []
        for name in info['needed']:
            choices = [name] if '/' in name else [posixpath.join(p, name) for p in dirs + LIB_DIRS]
            chosen = next(((p, resolve(p)) for p in choices if resolve(p)), None)
            assert chosen and chosen[1] in elf, (path, name, choices)
            edges.append({'needed': name, 'resolved_path': '/' + chosen[1]})
        dependencies.append({'path': '/' + path, **regular[path], **info,
                             'unrelied_relative_or_unknown_search_paths': unrelied_paths,
                             'resolved': edges})

    # These configured modules are dlopen dependencies rather than DT_NEEDED.
    modules = ['usr/lib/syslog-ng/4.8/' + name for name in [
        'libaffile.so', 'libafsocket.so', 'libdisk-buffer.so', 'libsyslogformat.so',
        'libbasicfuncs.so']]
    for path in modules:
        assert path in elf and inventory[path]['mode'].startswith('-r')
    support = ['etc/ssl/certs/ca-certificates.crt', 'etc/nsswitch.conf',
               'usr/lib/dhcpcd/dhcpcd-run-hooks', 'usr/share/udhcpc/default.script',
               'etc/aegis/suricata.yaml', 'etc/protocols', 'etc/services']
    assert all(resolve(p) in regular for p in support)
    assert (REPO / 'src/ssh.rs').read_text().count('Subsystem sftp internal-sftp') == 1
    assert 'pinger_enable off' in (REPO / 'src/utm.rs').read_text()
    assert 'nohook resolv.conf,hostname,ntp.conf' in (REPO / 'src/advanced.rs').read_text()
    sources_after = {p: identity(REPO / p) for p in source_paths}
    assert sources_after == sources_before

    report = {
        'schema_version': 1, 'result': 'PASS',
        'scope': 'Bounded read-only executable/interpreter/ELF dependency closure audit of exact engineering image10; not a native functional gate',
        'image': {name: identity(IMAGE / name) for name in [
            'IMAGE-MANIFEST.json', 'candidate10-root-inventory.json', 'rootfs.squashfs',
            'aegis-validation-x86_64-bios.iso', 'vmlinuz', 'ROOT-STAGING-RESTORATION.json']},
        'archive': archive_id, 'source_files': sources_before, 'source_files_unchanged': True,
        'review_script': identity(Path(__file__).resolve()),
        'image_programs_executed': False, 'guest_or_service_started': False,
        'compiler_or_build_started': False, 'host_network_changed': False,
        'method': 'Pure Python gzip/newc and ELF64 program-header/dynamic-table parser; image-root symlink resolution; encoded RUNPATH/RPATH plus image default library directories; no ldd, loader or image-program invocation',
        'actual_squashfs_inventory_byte_matches': len(regular),
        'archive_not_containing_generated_nonexecutable_root_layout_marker':
            [p for p, row in inventory.items() if row['mode'].startswith('-') and p not in regular],
        'required_program_selections': required,
        'script_interpreters': script_rows,
        'vendor_metadata_shebangs_not_invoked_by_aegis': metadata_shebangs,
        'elf_objects_checked': len(dependencies),
        'elf_needed_edges_checked': sum(len(row['resolved']) for row in dependencies),
        'elf_dependency_closure': dependencies,
        'explicit_dynamic_modules': [{'path': '/' + p, **regular[p]} for p in modules],
        'selected_support_files': [{'path': '/' + p, **regular[resolve(p)]} for p in support],
        'distinctions': [
            'Missing fallback paths are not omissions when the production selector finds its required first path. The generated Squid cert helper and Suricata sensor require their exact configured paths, both verified.',
            'Managed SSH uses internal-sftp, UsePAM no, and no authorized-key command. Split sshd-session/sshd-auth are present; no external sftp-server, PAM authentication stack or key-command backend is required by this generated policy.',
            'All packaged syslog-ng shared modules were covered by the ELF closure scan; the generated file/network/TLS/reliable-buffer modules are also enumerated explicitly.',
            'dhcpcd default resolver/hostname/NTP hooks are disabled by generated configuration. The retained systemd-timesyncd hook returns before any command when systemd or its executable is absent. Systemd/OpenRC/service alternatives are not Aegis service requirements.',
            'Squid pinger is explicitly disabled. Unused authentication, eCAP and optional helper modes are not inferred to be enabled merely because their engine supports them.',
            'vtysh, conntrack and syslog-ng-ctl are packaged diagnostic/operational observation tools. FRR and HA production startup use the fixed daemons and Aegis-owned helpers; no generic watchfrr/systemd launcher is required.',
            'Source unit-test sleep/touch/shell helpers, Kea/BIND diagnostic peers, test ELF files and host Python/Cargo are not production engine requirements.',
            'The two vendor GRUB modinfo.sh build-variable metadata files declare /bin/bash, which is absent. Aegis does not invoke these files; its installer executes grub-install and fixed grub-editenv. The exact vendor reader source is not locally retained, so indirect-reader behavior is source-pending rather than claimed verified. This does not establish a required runtime omission and does not present every packaged script as directly executable.',
            'BusyBox applet symlinks are installed from the exact selected BusyBox --list during image construction, rather than a handwritten applet list. This review checks their inventory resolution and static BusyBox ELF; it does not re-execute applet options.',
        ],
        'missing_required_programs': [], 'missing_required_interpreters': [],
        'missing_elf_dependencies': [],
        'limits': [
            'Presence and static dependency resolution do not prove successful daemon startup, packet behavior, performance, protocol negotiation, optional plugin behavior or all possible configurations.',
            'This does not execute native loaders, inspect runtime-loaded libraries from a running process, or replace the named final-image native and installation gates.',
            'Kernel/GRUB relocatable and non-x86_64 ELF objects are outside this userland loader audit; their immutable bytes remain bound by the existing image inventory.',
            'The separate expanded Buildroot source-userland profile is not built or qualified by this engineering-image review.',
        ],
        'excluded_relocatable_or_other_class_elf_count': len(other_elf),
    }
    (HERE / 'RESULTS.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'result': report['result'], 'required_selections': len(required),
                      'scripts': len(script_rows), 'elf_objects': len(dependencies),
                      'needed_edges': report['elf_needed_edges_checked'],
                      'receipt': identity(HERE / 'RESULTS.json')}))


if __name__ == '__main__':
    main()
