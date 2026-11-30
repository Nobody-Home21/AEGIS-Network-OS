#!/usr/bin/env python3
"""Build the explicitly labelled Debian-userland engineering guest (not Buildroot).

No root privileges, loop devices, host network changes, or shell interpolation.
Copies exact ELF dependency closure, selected kernel modules and AEGIS fixtures.
"""
import argparse
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import native_squid_override

parser = argparse.ArgumentParser()
parser.add_argument('--deb-root', type=Path, required=True)
parser.add_argument('--kernel-version', default='6.12.117+deb13-amd64')
parser.add_argument('--kernel-image', type=Path, help='Explicit separately built kernel; requires matching modules and provenance')
parser.add_argument('--module-root', type=Path, help='Exact lib/modules/KERNEL_VERSION directory for --kernel-image')
parser.add_argument('--kernel-provenance', type=Path, help='Complete kernel/module build manifest')
parser.add_argument('--binary', type=Path)
parser.add_argument('--release-identity', type=Path, help='Explicit factory release identity for a separately labelled build/test fixture')
parser.add_argument('--suricata', action='store_true', help='Include the real sensor plus clearly marked self-test rules')
parser.add_argument('--engine-root', type=Path, help='Verified extracted native networking/proxy engine packages')
parser.add_argument('--engine-provenance', type=Path, help='Signed-index package verification receipt for --engine-root')
parser.add_argument('--engine-source-origins', type=Path,
                    help='Matching source-package origin map from the signature-verified binary index')
parser.add_argument('--squid-override-root', type=Path,
                    help='Explicit source-built Squid replacement; preserves separate Debian package provenance')
parser.add_argument('--squid-override-manifest', type=Path,
                    help='Hash-bound source, local patch and four-executable Squid replacement manifest')
parser.add_argument('--ssh-engine-root', type=Path, help='Separately verified OpenSSH runtime extraction')
parser.add_argument('--ssh-engine-provenance', type=Path, help='Signed-index OpenSSH package receipt')
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
project = Path(__file__).resolve().parents[2]
debian = args.deb_root.resolve()
engine = args.engine_root.resolve() if args.engine_root else None
ssh_engine = args.ssh_engine_root.resolve() if args.ssh_engine_root else None
if bool(ssh_engine) != bool(args.ssh_engine_provenance) or (ssh_engine and not engine):
    parser.error('OpenSSH requires its separate root/provenance and the main native engine root')
if ssh_engine:
    ssh_proof = json.loads(args.ssh_engine_provenance.read_text())
    ssh_lock = json.loads(Path(__file__).with_name('native-ssh-packages.json').read_text())
    if (ssh_proof.get('inrelease_signature_verified') is not True
            or ssh_proof.get('packages') != ssh_lock['packages']
            or any(ssh_proof.get(key) != ssh_lock[key] for key in ['inrelease_sha256', 'index_sha256'])
            or ssh_proof.get('maintainer_scripts_executed') is not False
            or ssh_proof.get('host_packages_installed') is not False):
        parser.error('OpenSSH extraction provenance differs from its pinned signed package lock')
squid_override = any([args.squid_override_root, args.squid_override_manifest])
if squid_override and not all([engine, args.squid_override_root, args.squid_override_manifest]):
    parser.error('Squid replacement requires --engine-root and both --squid-override arguments')
if bool(engine) != bool(args.engine_provenance):
    parser.error('--engine-root and --engine-provenance must be supplied together')
if engine:
    engine_proof = json.loads(args.engine_provenance.read_text())
    if engine_proof.get('inrelease_signature_verified') is not True:
        parser.error('Native engine package index has not been signature-verified')
    engine_origins = args.engine_source_origins or Path(__file__).with_name('native-engine-source-origins.json')
    origin_proof = json.loads(engine_origins.read_text())
    if (origin_proof.get('inrelease_signature_verified') is not True
            or origin_proof.get('index_sha256') != engine_proof.get('index_sha256')
            or set(origin_proof.get('packages', {})) != set(engine_proof['packages'])):
        parser.error('Native source-origin map does not match the verified package closure')
    for name, record in engine_proof['packages'].items():
        source = origin_proof['packages'][name]
        if source['binary_version'] != record['Version'] or source['binary_sha256'] != record['SHA256']:
            parser.error('Native source origin differs from its binary package identity: ' + name)
if squid_override:
    squid_source_verification = Path(__file__).with_name('squid-source-repository') / 'VERIFICATION.json'
    squid_proof, squid_paths, squid_patch, squid_rotation_probe = native_squid_override.load(
        args.squid_override_root, args.squid_override_manifest, squid_source_verification,
        engine_proof['packages']['squid-openssl']['Version'])
kernel_override = any([args.kernel_image, args.module_root, args.kernel_provenance])
if kernel_override:
    if not all([args.kernel_image, args.module_root, args.kernel_provenance]):
        parser.error('--kernel-image, --module-root and --kernel-provenance must be supplied together')
    kernel_proof = json.loads(args.kernel_provenance.read_text())
    if (kernel_proof.get('kernel_version') != args.kernel_version
            or kernel_proof.get('all_selected_modules_rebuilt') is not True
            or hashlib.sha256(args.kernel_image.read_bytes()).hexdigest() != kernel_proof.get('kernel_sha256')):
        parser.error('Explicit kernel differs from its complete build manifest')
    for record in kernel_proof['modules']:
        relative = Path(record['path'])
        if relative.is_absolute() or '..' in relative.parts:
            parser.error('Invalid kernel module provenance path')
        path = args.module_root / relative
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != record['sha256']:
            parser.error('Kernel module differs from its build manifest: ' + str(relative))
library_roots = ([ssh_engine / 'usr/lib/x86_64-linux-gnu'] if ssh_engine else []) + ([engine / 'usr/lib/x86_64-linux-gnu', engine / 'usr/lib/x86_64-linux-gnu/frr',
                  engine / 'usr/lib/syslog-ng'] if engine else []) + [debian / 'usr/lib/x86_64-linux-gnu']
env = dict(os.environ, LD_LIBRARY_PATH=':'.join(str(p) for p in library_roots))
if squid_override:
    squid_features = native_squid_override.native_features(squid_paths['usr/sbin/squid'], env)
output = args.output.resolve()
output.mkdir(parents=True, exist_ok=True)
root = output / 'root'
if root.exists():
    # Rebuild only a directory previously owned by this builder. A mistyped
    # output path must not recursively remove an unrelated directory named root.
    previous_manifest = output / 'BUILD-MANIFEST.json'
    marker = output / '.aegis-initramfs-build-root'
    known = marker.is_file() and marker.read_text() == 'aegis-initramfs-root-v1\n'
    if not known and previous_manifest.is_file():
        known = json.loads(previous_manifest.read_text()).get('kind') == 'engineering-validation-initramfs'
    if root.is_symlink() or not known:
        raise RuntimeError('Refusing to replace an unrecognized build root: ' + str(root))
    shutil.rmtree(root)
(output / '.aegis-initramfs-build-root').write_text('aegis-initramfs-root-v1\n')
root.mkdir()
manifest = []

def put_file(source, destination):
    source = Path(source)
    dest = root / destination.lstrip('/')
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source.resolve(), dest)
    manifest.append({'path': destination, 'source': str(source),
                     'sha256': hashlib.sha256(dest.read_bytes()).hexdigest()})
    return dest

seen = set()
def put_elf(source, destination):
    source = Path(source).resolve()
    key = str(source)
    put_file(source, destination)
    if key in seen:
        return
    seen.add(key)
    result = subprocess.run(['ldd', str(source)], env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if 'not found' in result.stdout:
        raise RuntimeError('Missing ELF dependency: ' + result.stdout)
    for line in result.stdout.splitlines():
        match = re.search(r'=> (/.+?) \(', line) or re.search(r'^\s*(/[^ ]+) \(', line)
        if match:
            dependency = Path(match[1])
            # Preserve loader's standard absolute path; libraries use /lib/x86_64-linux-gnu.
            name = dependency.name
            local = next((directory / name for directory in library_roots if (directory / name).exists()), None)
            if local is None:
                raise RuntimeError('Dependency is not in the pinned Debian extraction: ' + name)
            dependency = local
            dest = '/lib64/' + name if name.startswith('ld-linux') else '/lib/x86_64-linux-gnu/' + name
            put_elf(dependency, dest)

for directory in ['dev', 'proc', 'sys', 'run', 'tmp', 'etc', 'root', 'var/log',
                  'var/lib/aegis', 'etc/netns', 'usr/bin', 'usr/sbin', 'bin', 'sbin']:
    (root / directory).mkdir(parents=True, exist_ok=True)
put_file(debian / 'usr/bin/busybox', '/bin/busybox')
applets = subprocess.check_output([str(debian / 'usr/bin/busybox'), '--list'], text=True).splitlines()
for applet in applets:
    dest = root / 'bin' / applet
    if not dest.exists():
        dest.symlink_to('/bin/busybox')
put_elf(debian / 'usr/sbin/nft', '/usr/sbin/nft')
put_elf(debian / 'usr/sbin/dnsmasq', '/usr/sbin/dnsmasq')
put_file(debian / 'usr/share/dnsmasq-base/trust-anchors.conf', '/etc/dnsmasq.d/trust-anchors.conf')
put_elf(debian / 'usr/sbin/ip', '/usr/sbin/ip')
put_elf(debian / 'usr/sbin/tc', '/usr/sbin/tc')
put_elf(debian / 'usr/sbin/bridge', '/usr/sbin/bridge')
# The login shell can put /bin first. Do not let BusyBox's reduced ip applet
# shadow the full namespace, tunnel, VRF and address-management command.
(root / 'bin/ip').unlink(missing_ok=True)
(root / 'bin/ip').symlink_to('/usr/sbin/ip')
put_elf(debian / 'usr/bin/openssl', '/usr/bin/openssl')
put_elf(debian / 'usr/bin/curl', '/usr/bin/curl')
for utility in ['sfdisk', 'blkid', 'mke2fs', 'e2fsck', 'mkfs.vfat', 'grub-install', 'grub-probe']:
    put_elf(debian / 'usr/sbin' / utility, '/usr/sbin/' + utility)
for utility in ['flock', 'cmp', 'grub-editenv', 'setpriv']:
    put_elf(debian / 'usr/bin' / utility, '/usr/bin/' + utility)
put_file(debian / 'etc/mke2fs.conf', '/etc/mke2fs.conf')
# GRUB's BIOS target modules support installation to the dedicated GPT boot area.
shutil.copytree(debian / 'usr/lib/grub/i386-pc', root / 'usr/lib/grub/i386-pc')
shutil.copytree(debian / 'usr/lib/grub/x86_64-efi', root / 'usr/lib/grub/x86_64-efi')
put_elf(debian / 'usr/lib/grub/i386-pc/grub-bios-setup', '/usr/lib/grub/i386-pc/grub-bios-setup')
put_file(project / 'appliance/buildroot/board/x86_64/grub-ab.cfg', '/usr/share/aegis-installer/grub-ab.cfg')
efi_config = output / 'installed-efi.cfg'
efi_config.write_text('search --no-floppy --label AEGIS_BOOT --set=root\nset prefix=($root)/grub\nconfigfile /grub/grub.cfg\n')
efi_binary = output / 'installed-bootx64.efi'
subprocess.run([str(debian / 'usr/bin/grub-mkstandalone'), '-O', 'x86_64-efi',
                '-d', str(debian / 'usr/lib/grub/x86_64-efi'), '--locales=', '--fonts=',
                '--modules=part_gpt fat ext2 normal configfile search search_label loadenv test linux boot echo',
                '-o', str(efi_binary), 'boot/grub/grub.cfg=' + str(efi_config)], env=env, check=True)
put_file(efi_binary, '/usr/share/aegis-installer/bootx64.efi')
put_file(debian / 'usr/lib/syslinux/mbr/mbr.bin', '/usr/share/aegis-installer/mbr.bin')
put_file(debian / 'usr/lib/syslinux/modules/bios/ldlinux.c32', '/usr/share/aegis-installer/ldlinux.c32')
put_file(debian / 'etc/ssl/openssl.cnf', '/usr/lib/ssl/openssl.cnf')
ca_bundle = root / 'etc/ssl/certs/ca-certificates.crt'
ca_bundle.parent.mkdir(parents=True, exist_ok=True)
ca_sources = sorted((debian / 'usr/share/ca-certificates').rglob('*.crt'))
if not ca_sources:
    raise RuntimeError('Pinned Debian ca-certificates data is missing')
ca_bundle.write_bytes(b'\n'.join(p.read_bytes() for p in ca_sources))
manifest.append({'path':'/etc/ssl/certs/ca-certificates.crt',
                 'source':'Concatenated pinned Debian ca-certificates PEM files',
                 'sha256':hashlib.sha256(ca_bundle.read_bytes()).hexdigest()})
put_file(debian / 'etc/protocols', '/etc/protocols')
put_file(debian / 'etc/services', '/etc/services')
put_elf(debian / 'usr/bin/kmod', '/usr/bin/kmod')
for command in ['modprobe', 'insmod', 'rmmod', 'lsmod', 'modinfo', 'depmod']:
    (root / 'sbin' / command).symlink_to('/usr/bin/kmod')
if args.binary:
    put_elf(args.binary, '/usr/bin/aegis')
    (root / 'usr/bin/aegis').chmod(0o755)
if args.suricata:
    put_elf(debian / 'usr/bin/suricata', '/usr/bin/suricata')
    for name in ['classification.config', 'reference.config', 'threshold.config']:
        put_file(debian / 'etc/suricata' / name, '/etc/suricata/' + name)
    put_file(Path(__file__).with_name('suricata.yaml'), '/tests/suricata.yaml')
    put_file(Path(__file__).with_name('selftest.rules'), '/tests/selftest.rules')

if engine:
    # No distribution service unit or package maintainer script is installed or
    # executed. AEGIS remains the only configuration and process owner.
    engines = {
        'usr/sbin/squid-openssl': 'usr/sbin/squid',
        'usr/lib/squid/security_file_certgen': 'usr/libexec/squid/security_file_certgen',
        'usr/lib/squid/unlinkd': 'usr/lib/squid/unlinkd',
        'usr/lib/squid/pinger': 'usr/lib/squid/pinger',
        'usr/sbin/clamd': 'usr/sbin/clamd', 'usr/bin/freshclam': 'usr/bin/freshclam',
        'usr/bin/redis-server': 'usr/bin/redis-server',
        'usr/sbin/chronyd': 'usr/sbin/chronyd', 'usr/bin/chronyc': 'usr/bin/chronyc',
        'usr/sbin/dhcpcd': 'usr/sbin/dhcpcd', 'usr/bin/wg': 'usr/bin/wg',
        'usr/lib/frr/zebra': 'usr/lib/frr/zebra', 'usr/lib/frr/bgpd': 'usr/lib/frr/bgpd',
        'usr/lib/frr/ospfd': 'usr/lib/frr/ospfd', 'usr/lib/frr/ospf6d': 'usr/lib/frr/ospf6d',
        'usr/bin/vtysh': 'usr/bin/vtysh',
        'usr/sbin/keepalived': 'usr/sbin/keepalived',
        'usr/sbin/conntrackd': 'usr/sbin/conntrackd', 'usr/sbin/conntrack': 'usr/sbin/conntrack',
        'usr/sbin/syslog-ng': 'usr/sbin/syslog-ng',
        'usr/sbin/syslog-ng-ctl': 'usr/sbin/syslog-ng-ctl',
    }
    for source, destination in engines.items():
        if squid_override and destination in squid_paths:
            put_elf(squid_paths[destination], '/' + destination)
            if native_squid_override.digest(root / destination) != squid_proof['files'][destination]['sha256']:
                raise RuntimeError('Source-built Squid changed while copying: ' + destination)
        else:
            put_elf(engine / source, '/' + destination)
    if squid_override:
        put_file(args.squid_override_manifest, '/usr/share/doc/aegis/squid-source-override.json')
        put_file(squid_source_verification, '/usr/share/doc/aegis/squid-source-verification.json')
        put_file(squid_patch, '/usr/share/doc/aegis/squid-local.patch')
        put_file(squid_rotation_probe, '/usr/share/doc/aegis/squid-native-rotation-probe.json')
        if native_squid_override.digest(root / 'usr/share/doc/aegis/squid-local.patch') != squid_proof['local_patch']['sha256']:
            raise RuntimeError('Local Squid patch changed while copying')
        if native_squid_override.digest(root / 'usr/share/doc/aegis/squid-native-rotation-probe.json') != squid_proof['rotation_probe']['sha256']:
            raise RuntimeError('Native Squid rotation receipt changed while copying')
        feature_path = root / 'usr/share/doc/aegis/squid-native-features.txt'
        feature_path.write_text(squid_features)
        manifest.append({'path': '/usr/share/doc/aegis/squid-native-features.txt',
                         'source': 'Bounded source-built Squid -v query',
                         'sha256': native_squid_override.digest(feature_path)})
    # The packaged vtysh is built with libpam. Its helper configuration and
    # dynamically loaded permit module are part of the binary's runtime
    # closure; access to FRR control sockets remains restricted by Unix mode
    # and the frrvty group. Do not enable a separate distribution daemon owner.
    put_file(engine / 'etc/frr/vtysh.conf', '/etc/frr/vtysh.conf')
    put_file(engine / 'etc/pam.d/frr', '/etc/pam.d/frr')
    put_elf(engine / 'usr/lib/x86_64-linux-gnu/security/pam_permit.so',
            '/usr/lib/x86_64-linux-gnu/security/pam_permit.so')
    # syslog-ng loads these modules dynamically; ldd alone cannot discover them.
    for module in sorted((engine / 'usr/lib/syslog-ng').rglob('*.so*')):
        if not module.is_file():
            continue
        put_elf(module, '/' + str(module.relative_to(engine)))
    for directory in ['usr/share/squid', 'usr/share/squid-langpack', 'usr/share/clamav',
                      'usr/share/zoneinfo', 'usr/share/syslog-ng', 'usr/lib/dhcpcd',
                      'usr/share/yang']:
        source = engine / directory
        if source.is_dir():
            shutil.copytree(source, root / directory, dirs_exist_ok=True, symlinks=True)
    for name in ['etc/ssl/certs/ca-certificates.crt', 'usr/share/dns/root.key', 'usr/share/dnsmasq-base/trust-anchors.conf']:
        source = next((base / name for base in [engine, debian] if (base / name).is_file()), None)
        if source:
            put_file(source, '/' + name)
    put_file(engine / 'etc/keepalived/keepalived.config-opts', '/etc/keepalived/keepalived.config-opts')
    put_file(args.engine_provenance, '/usr/share/doc/aegis/native-engine-provenance.json')
    put_file(engine_origins, '/usr/share/doc/aegis/native-engine-source-origins.json')
    for copyright_file in sorted((engine / 'usr/share/doc').glob('*/copyright')):
        if copyright_file.is_file():
            put_file(copyright_file, '/' + str(copyright_file.relative_to(engine)))

if ssh_engine:
    # Only the managed server, its required helpers, and ordinary client/key
    # utilities are shipped. The distribution startup unit, default config,
    # maintainer scripts and set-ID ssh-keysign are deliberately absent.
    ssh_programs = ['usr/sbin/sshd', 'usr/lib/openssh/sshd-session',
                    'usr/lib/openssh/sshd-auth', 'usr/lib/openssh/sftp-server',
                    'usr/lib/openssh/ssh-sk-helper', 'usr/bin/ssh',
                    'usr/bin/ssh-keygen', 'usr/bin/ssh-keyscan', 'usr/bin/scp', 'usr/bin/sftp']
    for name in ssh_programs:
        source = ssh_engine / name
        if source.is_symlink() or not source.is_file() or source.stat().st_mode & 0o6000:
            raise RuntimeError('OpenSSH program must be an ordinary non-set-ID file: ' + name)
        put_elf(source, '/' + name)
        (root / name).chmod(0o755)
    for name in ['sshd-session', 'sshd-auth', 'sftp-server', 'ssh-sk-helper']:
        target = root / 'usr/libexec' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to('../lib/openssh/' + name)
    put_file(ssh_engine / 'etc/ssh/moduli', '/etc/ssh/moduli')
    put_file(args.ssh_engine_provenance, '/usr/share/doc/aegis/native-ssh-provenance.json')
    origins = args.ssh_engine_provenance.parent / 'native-engine-source-origins.json'
    put_file(origins, '/usr/share/doc/aegis/native-ssh-source-origins.json')
    for copyright_file in sorted((ssh_engine / 'usr/share/doc').glob('*/copyright')):
        if copyright_file.is_file():
            put_file(copyright_file, '/' + str(copyright_file.relative_to(ssh_engine)))

# Preserve component copyright notices and their referenced common licenses.
for copyright_file in sorted((debian / 'usr/share/doc').glob('*/copyright')):
    if copyright_file.is_file() and not (root / copyright_file.relative_to(debian)).exists():
        put_file(copyright_file, '/' + str(copyright_file.relative_to(debian)))
for license_file in sorted((debian / 'usr/share/common-licenses').glob('*')):
    if license_file.is_file():
        put_file(license_file, '/' + str(license_file.relative_to(debian)))
put_file(project / 'LICENSE', '/usr/share/doc/aegis/LICENSE')
package_lock = Path(__file__).with_name('debian-packages.json')
if package_lock.exists():
    put_file(package_lock, '/usr/share/doc/aegis/validation-debian-packages.json')

module_root = args.module_root.resolve() if kernel_override else debian / 'usr/lib/modules' / args.kernel_version
if not (module_root / 'modules.dep').exists():
    subprocess.run([str(debian / 'usr/sbin/depmod'), '-b', str(debian), args.kernel_version], env=env, check=True)
deps = {}
for line in (module_root / 'modules.dep').read_text().splitlines():
    module, dependencies = line.split(':', 1)
    deps[module] = dependencies.split()
selected = {p for p in deps if '/net/netfilter/' in p or '/net/ipv4/netfilter/' in p
            or '/net/ipv6/netfilter/' in p or '/drivers/virtio/' in p
            or '/crypto/crc' in p
            or any(name in p for name in ['/virtio_net.', '/virtio_blk.', '/e1000.', '/e1000e.',
                                          '/vmxnet3.', '/igb.', '/igc.', '/ext4.', '/fat.', '/vfat.', '/nls_cp437.', '/nls_ascii.', '/nls_iso8859-1.', '/efivarfs.', '/veth.', '/tun.', '/8021q.', '/bridge.', '/isofs.',
                                          '/ata_piix.', '/ahci.', '/sd_mod.', '/sr_mod.',
                                          '/virtio_scsi.', '/vmw_pvscsi.', '/nvme.',
                                          '/mptspi.', '/mptsas.', '/mpt3sas.',
                                          '/loop.', '/squashfs.', '/sch_htb.', '/sch_fq_codel.', '/sch_ingress.',
                                          '/cls_fw.', '/cls_flower.', '/cls_matchall.', '/act_skbedit.',
                                          '/act_mirred.', '/act_pedit.', '/act_csum.', '/ifb.', '/dummy.', '/vrf.',
                                          '/wireguard.', '/ip_gre.', '/gre.', '/ipip.', '/sit.',
                                          '/ip6_gre.', '/vxlan.',
                                          '/xen-blkfront.'])}
pending = list(selected)
while pending:
    for dep in deps.get(pending.pop(), []):
        if dep not in selected:
            selected.add(dep)
            pending.append(dep)
for module in sorted(selected):
    source = module_root / module
    target = '/lib/modules/' + args.kernel_version + '/' + module.removesuffix('.xz')
    dest = root / target.lstrip('/')
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(lzma.decompress(source.read_bytes()) if module.endswith('.xz') else source.read_bytes())
for name in ['modules.builtin', 'modules.builtin.modinfo', 'modules.order']:
    put_file(module_root / name, '/lib/modules/' + args.kernel_version + '/' + name)
subprocess.run([str(debian / 'usr/sbin/depmod'), '-b', str(root), args.kernel_version], env=env, check=True)

overlay = project / 'appliance/buildroot/board/x86_64/overlay'
shutil.copytree(overlay, root, dirs_exist_ok=True)
# Source ZIP exports do not always retain executable mode bits. Every shipped
# overlay command has an explicit shell interpreter and must remain callable,
# including the network monitor supervised by init.
for directory in ['usr/sbin', 'etc/init.d', 'usr/share/udhcpc']:
    for source in (overlay / directory).glob('*'):
        if source.is_file() and source.read_bytes().startswith(b'#!/'):
            (root / source.relative_to(overlay)).chmod(0o755)
if args.release_identity:
    identity = json.loads(args.release_identity.read_text())
    if identity.get('product') != 'aegis-network-os' or identity.get('architecture') != 'x86_64' or identity.get('compatibility') != 'aegis-x86_64-grub-v1' or not isinstance(identity.get('sequence'), int):
        raise RuntimeError('Invalid explicit release identity')
    put_file(args.release_identity, '/etc/aegis/release.json')
fixture_dir = project / 'tests/policy-fixtures'
if fixture_dir.exists():
    shutil.copytree(fixture_dir, root / 'tests/policy-fixtures')
put_file(Path(__file__).with_name('init'), '/init')
put_file(Path(__file__).with_name('selftest.sh'), '/usr/sbin/aegis-guest-selftest')
put_file(Path(__file__).with_name('worker-selftest.sh'), '/usr/sbin/aegis-worker-selftest')
put_file(Path(__file__).with_name('udhcpc.script'), '/usr/share/udhcpc/default.script')
put_file(Path(__file__).with_name('iso-storage.py'), '/usr/share/aegis-installer/iso-storage.py')
put_file(Path(__file__).with_name('install.sh'), '/usr/sbin/aegis-auto-install')
for p in [root / 'init', root / 'usr/sbin/aegis-guest-selftest', root / 'usr/sbin/aegis-worker-selftest', root / 'usr/share/udhcpc/default.script',
          root / 'etc/init.d/S40aegis', root / 'etc/init.d/S41aegis-console',
          root / 'usr/sbin/aegis-console-credentials', root / 'usr/sbin/aegis-console-info', root / 'usr/sbin/passwd', root / 'usr/sbin/aegis-auto-install', root / 'usr/sbin/aegis-boot-slot', root / 'usr/sbin/aegis-kernel-hardening']:
    p.chmod(0o755)
(root / 'etc/passwd').write_text('admin:x:0:0:AEGIS administrator:/root:/bin/sh\nroot:x:0:0:root:/root:/bin/sh\naegis-sensor:x:65530:65530:AEGIS sensor:/:/bin/false\naegis-web:x:65531:65531:AEGIS web service:/:/bin/false\naegis-rulecheck:x:65533:65533:AEGIS rule validator:/:/bin/false\naegis-ai:x:65532:65532:AI proposal worker:/:/bin/false\nnobody:x:65534:65534:nobody:/:/bin/false\n')
(root / 'etc/group').write_text('root:x:0:\ntty:x:5:\naegis-sensor:x:65530:\naegis-web:x:65531:\naegis-rulecheck:x:65533:\naegis-ai:x:65532:\nnogroup:x:65534:\nnobody:x:65534:\n')
(root / 'etc/shadow').write_text('root:*:1:0:99999:7:::\nadmin:*:1:0:99999:7:::\n')
(root / 'etc/shadow').chmod(0o600)
# Keep source-build and engineering service identities identical.
supplementary_memberships = []
for line in (project / 'appliance/buildroot/board/x86_64/users.txt').read_text().splitlines():
    if not line.strip() or line.lstrip().startswith('#'):
        continue
    username, uid, group, gid, password, home, shell, supplementary, comment = line.split(None, 8)
    if supplementary != '-':
        supplementary_memberships.append((username, supplementary.split(',')))
    passwd = (root / 'etc/passwd').read_text()
    groups = (root / 'etc/group').read_text()
    existing = next((row.split(':') for row in passwd.splitlines() if row.split(':')[0] == username), None)
    if existing:
        if existing[2:4] != [uid, gid]:
            raise RuntimeError('Conflicting fixed service identity: ' + username)
    else:
        if any(row.split(':')[2] == uid for row in passwd.splitlines()):
            raise RuntimeError('Fixed service UID is already in use: ' + uid)
        with (root / 'etc/passwd').open('a') as stream:
            stream.write(f'{username}:x:{uid}:{gid}:{comment}:{"/" if home == "-" else home}:{shell}\n')
        with (root / 'etc/shadow').open('a') as stream:
            stream.write(f'{username}:*:1:0:99999:7:::\n')
    if not any(row.split(':')[0] == group for row in groups.splitlines()):
        with (root / 'etc/group').open('a') as stream:
            stream.write(f'{group}:x:{gid}:\n')
    elif next(row.split(':')[2] for row in groups.splitlines() if row.split(':')[0] == group) != gid:
        raise RuntimeError('Conflicting fixed service group identity: ' + group)
# Resolve supplementary memberships only after every fixed group exists; FRR
# requires the routing UID to belong to its compiled vty control group.
group_rows = [row.split(':') for row in (root / 'etc/group').read_text().splitlines()]
for username, additional in supplementary_memberships:
    for name in additional:
        row = next((row for row in group_rows if row[0] == name), None)
        if row is None:
            raise RuntimeError('Undefined supplementary service group: ' + name)
        members = set(filter(None, row[3].split(',')))
        members.add(username)
        row[3] = ','.join(sorted(members))
(root / 'etc/group').write_text(''.join(':'.join(row) + '\n' for row in group_rows))
(root / 'etc/inittab').write_text('tty1::respawn:/bin/getty -f /run/aegis/console.issue 0 tty1 linux\n::respawn:/usr/sbin/aegis-network-monitor\n::ctrlaltdel:/bin/reboot\n::shutdown:/bin/umount -a -r\n')
(root / 'etc/aegis/network-monitor-init').write_text('AEGIS network monitor is supervised by BusyBox init.\n')
(root / 'etc/hosts').write_text('127.0.0.1 localhost aegis\n::1 localhost\n')
(root / 'etc/resolv.conf').write_text('nameserver 127.0.0.1\n')
(root / 'etc/issue').write_text('AEGIS engineering appliance; unattended installation or live operation\n')
(root / 'etc/ld.so.conf').write_text('/lib/x86_64-linux-gnu\n')
(root / 'etc/nsswitch.conf').write_text('hosts: files dns\npasswd: files\ngroup: files\n')
(root / 'var/lib/aegis').chmod(0o711)
(root / 'root').chmod(0o700)

def cpio_record(stream, name, mode, data=b'', inode=1, major=0, minor=0):
    encoded = name.encode() + b'\0'
    values = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(encoded), 0]
    header = b'070701' + b''.join(f'{v:08x}'.encode() for v in values)
    stream.write(header + encoded)
    stream.write(b'\0' * ((-len(header)-len(encoded)) % 4))
    stream.write(data)
    stream.write(b'\0' * ((-len(data)) % 4))

archive = output / 'aegis-validation-initramfs.cpio.gz'
with archive.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0, compresslevel=6) as stream:
    for inode, path in enumerate(sorted(root.rglob('*')), 1):
        name = str(path.relative_to(root))
        meta = path.lstat()
        data = os.readlink(path).encode() if path.is_symlink() else path.read_bytes() if path.is_file() else b''
        cpio_record(stream, name, meta.st_mode, data, inode)
    cpio_record(stream, 'dev/console', stat.S_IFCHR | 0o600, inode=900001, major=5, minor=1)
    cpio_record(stream, 'dev/null', stat.S_IFCHR | 0o666, inode=900002, major=1, minor=3)
    cpio_record(stream, 'TRAILER!!!', 0, inode=900003)
shutil.copy2(args.kernel_image if kernel_override else debian / 'boot' / ('vmlinuz-' + args.kernel_version), output / 'vmlinuz')
immutable = output / 'immutable-root'
if immutable.exists():
    # This directory is inside the already recognized, owned build output.
    if immutable.is_symlink() or not (immutable / 'BUILD-MANIFEST.json').is_file():
        raise RuntimeError('Refusing to replace an unrecognized immutable build output')
    shutil.rmtree(immutable)
subprocess.run(['python3', str(Path(__file__).with_name('build-squashfs-root.py')),
                '--input-initramfs', str(archive), '--expected-input-sha256', hashlib.sha256(archive.read_bytes()).hexdigest(),
                '--mksquashfs', str(debian / 'usr/bin/mksquashfs'), '--output-dir', str(immutable)],
               env=env, check=True)
# These aliases share one owned output filesystem. Keep one immutable payload
# inode rather than consuming another root-image-sized allocation during build.
archive.unlink()
os.link(immutable / 'initramfs.gz', archive)
root_alias = output / 'rootfs.squashfs'
root_alias.unlink(missing_ok=True)
os.link(immutable / 'rootfs.squashfs', root_alias)
(output / 'BUILD-MANIFEST.json').write_text(json.dumps({'kind':'engineering-validation-initramfs',
    'kernel':args.kernel_version,'not_buildroot_release':True,
    'kernel_provenance': kernel_proof if kernel_override else 'Pinned Debian distribution package',
    'runtime_root': 'verified-read-only-squashfs', 'native_engine_packages_included': bool(engine),
    'native_squid_override': squid_proof if squid_override else None,
    'native_ssh_packages': ssh_proof if ssh_engine else None,
    'files':manifest,
    'image_file_hashes':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in sorted(root.rglob('*')) if p.is_file() and not p.is_symlink()}},indent=2))
print(json.dumps({'kernel':str(output/'vmlinuz'),'initramfs':str(archive),'bytes':archive.stat().st_size}))
