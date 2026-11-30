#!/usr/bin/env python3
"""Validate unattended BIOS/UEFI installation using disposable QEMU disk files only.

No host block device, loop device, mount, bridge or firewall is used. Every VM
uses VGA for installer choices. Fault-injection boots can record serial output. Failed
post-install credential or topology checks may use authenticated console diagnostics.
The existing VGA/QMP
helper reads display state; installation evidence is inspected with read-only
debugfs after QEMU exits. Temporary disk files and screenshots are removed.
"""
import argparse
import base64
import copy
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import secrets


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def ssh_ingress_counter(value):
    """Read the exact protected native input rule, including a stable identity."""
    if not isinstance(value, dict) or not isinstance(value.get('nftables'), list):
        raise RuntimeError('SSH ingress observation is not native nftables JSON')
    rules = [entry['rule'] for entry in value['nftables']
             if isinstance(entry, dict) and isinstance(entry.get('rule'), dict)
             and entry['rule'].get('comment') == 'protected:ssh-source']
    if len(rules) != 1:
        raise RuntimeError('Expected one protected SSH source rule')
    rule = rules[0]
    if (rule.get('family'), rule.get('table'), rule.get('chain')) != ('inet', 'aegis', 'input'):
        raise RuntimeError('Protected SSH rule has the wrong native location')
    expressions = rule.get('expr')
    expected_match = {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 22}}
    if (not isinstance(expressions, list) or not all(isinstance(part, dict) for part in expressions)
            or expected_match not in expressions
            or {'drop': None} not in expressions):
        raise RuntimeError('Protected SSH rule does not drop TCP port22')
    counters = [part['counter'] for part in expressions
                if isinstance(part, dict) and isinstance(part.get('counter'), dict)]
    if len(counters) != 1 or set(counters[0]) != {'packets', 'bytes'} or any(type(counters[0].get(key)) is not int
                               or not 0 <= counters[0][key] < 2**64 for key in ['packets', 'bytes']):
        raise RuntimeError('Protected SSH rule has no unambiguous native packet counter')
    canonical = copy.deepcopy(rule)
    for part in canonical['expr']:
        if 'counter' in part:
            part['counter'] = {'packets': 0, 'bytes': 0}
    return {**counters[0], 'handle': rule.get('handle'),
            'rule_sha256': hashlib.sha256(json.dumps(canonical, sort_keys=True,
                                                    separators=(',', ':')).encode()).hexdigest()}


def sparse(path, size=512 * 1024 * 1024):
    with path.open('wb') as stream:
        stream.truncate(size)


def sparse_copy(source, target):
    """Keep large disposable blank areas sparse, including duplicate disks."""
    with source.open('rb') as reader, target.open('wb') as writer:
        while block := reader.read(4 * 1024 * 1024):
            if any(block):
                writer.write(block)
            else:
                writer.seek(len(block), 1)
        writer.truncate()


class InitialDiagnosticComplete(Exception):
    pass


AUTH_DIAGNOSTIC_STAGES = (
    'login_rate_limit', 'login_credential', 'login_salt', 'login_hash', 'login_session', 'login_worker',
    'change_credential', 'change_salt', 'change_current_hash', 'change_new_hash', 'change_console',
    'change_store', 'change_marker', 'change_sessions', 'change_worker',
)
AUTH_DIAGNOSTIC_REASONS = (
    'helper_start', 'helper_input', 'helper_wait', 'helper_deadline', 'helper_output',
    'helper_output_limit', 'helper_exit', 'credential_state', 'hash_format', 'hash_output',
    'session_state', 'worker_join', 'credential_write', 'marker_remove',
)
AUTH_DIAGNOSTIC_PATTERN = ('^AEGIS_AUTH_UNAVAILABLE stage=(' + '|'.join(AUTH_DIAGNOSTIC_STAGES)
                           + ') reason=(' + '|'.join(AUTH_DIAGNOSTIC_REASONS) + ')$')
AUTH_DIAGNOSTIC_SCAN_BYTES = 16384
AUTH_DIAGNOSTIC_RECORD_LIMIT = 8
AUTH_DIAGNOSTIC_PAYLOAD_BYTES = 1024


def fixed_auth_diagnostic_records(encoded):
    """Accept only fixed enum records that were already filtered inside the guest."""
    try:
        if not isinstance(encoded, str) or len(encoded) > 4 * ((AUTH_DIAGNOSTIC_PAYLOAD_BYTES + 2) // 3):
            raise ValueError
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) > AUTH_DIAGNOSTIC_PAYLOAD_BYTES:
            raise ValueError
        lines = raw.decode('ascii').split('\n') if raw else []
        if lines and lines[-1] == '':
            lines.pop()
        if len(lines) > AUTH_DIAGNOSTIC_RECORD_LIMIT:
            raise ValueError
        records = []
        for line in lines:
            matched = re.fullmatch(AUTH_DIAGNOSTIC_PATTERN, line)
            if matched is None:
                raise ValueError
            records.append({'stage': matched.group(1), 'reason': matched.group(2)})
        return records
    except (ValueError, UnicodeError, TypeError):
        # Never include the rejected payload or decoder error in the report.
        raise ValueError('Malformed fixed authentication diagnostic observation') from None


def credential_record(path, method, phase, label, status, response, elapsed, secrets_to_remove,
                      transport_error=None):
    """Keep only bounded outcome metadata; never retain request secrets or tokens."""
    record = {'operation': 'credential_http', 'path': path, 'method': method,
              'phase': phase, 'credential_kind': label, 'http_status': status,
              'elapsed_seconds': round(elapsed, 3)}
    values = list(secrets_to_remove)
    if isinstance(response, dict):
        if isinstance(response.get('token'), str):
            values.append(response['token'])
        record['administrator_username'] = response.get('username') == 'admin'
        for key in ['default_password', 'shared_console_password', 'changed', 'audit_recorded']:
            if key in response:
                value = response[key]
                record[key] = value if type(value) is bool else None
                if type(value) is not bool:
                    record[key + '_type'] = type(value).__name__
        message = response.get('error', '')
        if not isinstance(message, str):
            message = 'Non-string error field (' + type(message).__name__ + ')'
        record['error'] = message
    if transport_error is not None:
        record['transport_error'] = str(transport_error)
    for key in ['error', 'transport_error']:
        if key in record:
            for value in sorted({v for v in values if isinstance(v, str) and v}, key=len, reverse=True):
                record[key] = record[key].replace(value, '<redacted>')
            record[key] = re.sub(r'\$6\$(?:rounds=\d+\$)?[A-Za-z0-9./]+\$[A-Za-z0-9./]+',
                                 '<redacted-hash>', record[key])
            record[key] = re.sub(r'(?i)\b[0-9a-f]{64,}\b', '<redacted-opaque-value>', record[key])
            record[key] = re.sub(r'(?i)\b(?:bearer\s+|(?:token|cookie)\s*[:=]\s*)[^\s;,]+',
                                 '<redacted-credential>', record[key])
            record[key] = record[key][:500]
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--iso', type=Path, help='Explicit ISO path, including a source-built Buildroot ISO')
    parser.add_argument('--initramfs', type=Path, help='Exact initramfs payload used by the explicit ISO')
    parser.add_argument('--rootfs', type=Path, help='Exact immutable root; verify its installed slot payload as well')
    parser.add_argument('--disk-size-mib', type=int, default=4096,
                        help='Disposable disk size; 0.6 requires at least 4096 MiB')
    parser.add_argument('--memory-mib', type=int, default=2048)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--firmware', choices=['bios','uefi'], default='bios')
    parser.add_argument('--vcpus', type=int, choices=[1, 2], default=2,
                        help='One vCPU selects explicit single-thread TCG; two preserves the historical emulator default')
    parser.add_argument('--verify-state', action='store_true',
                        help='Wait for automatic two-NIC startup and verify administrator/controller persistence across a full boot')
    parser.add_argument('--verify-topology', action='store_true',
                        help='Also confirm a managed bridge and VLAN through HTTPS and prove kernel reconstruction after disk-only boot')
    parser.add_argument('--verify-core', action='store_true',
                        help='Persist explicit bridge VLAN membership, IPv4/IPv6 routes and typed DNS records across full boots')
    parser.add_argument('--verify-extensions', action='store_true',
                        help='Also persist an uploaded Geo database, active country choices, ingress/egress queues and VLAN PCP maps')
    parser.add_argument('--verify-ssh', action='store_true',
                        help='Also enable public-key SSH through its API and prove pinned host identity/login after restart and disk-only boot')
    parser.add_argument('--ssh-client-root', type=Path,
                        help='Verified OpenSSH extraction containing usr/bin/ssh and ssh-keygen')
    parser.add_argument('--ssh-library-root', type=Path,
                        help='Verified native engine extraction supplying the SSH client loader/library closure')
    parser.add_argument('--geo-csv', type=Path,
                        help='Optional ordinary CSV uploaded through bounded authenticated chunks during extension qualification')
    parser.add_argument('--initial-topology-only', action='store_true',
                        help='Diagnostic only: stop after initial installation/topology; do not claim disk-only or full-matrix qualification')
    parser.add_argument('--initial-credentials-only', action='store_true',
                        help='Diagnostic only: stop after the initial password-change/login checkpoint; no topology or disk-only claim')
    parser.add_argument('--legacy-iso', type=Path,
                        help='Additionally install this older ISO, prove newer-media RAM isolation, then boot the old disk again')
    parser.add_argument('--preserve-from-iso', type=Path,
                        help='Exercise Live, upgrade, reinstall and clean installation on a disposable older compatible AEGIS disk')
    parser.add_argument('--m27-consent', action='store_true',
                        help='Exercise the actual GRUB Install entry, both consent outcomes and two disk-only boots')
    parser.add_argument('--power-cuts', action='store_true',
                        help='Also hard-stop five direct-kernel diagnostic boots at installer phase announcements')
    args = parser.parse_args()
    if args.preserve_from_iso and (not args.verify_state or not args.rootfs or not args.initramfs or not args.iso
                                   or args.legacy_iso or args.m27_consent or args.verify_topology
                                   or args.initial_credentials_only or args.initial_topology_only):
        parser.error('--preserve-from-iso requires --verify-state and exact --iso, --initramfs and --rootfs inputs')
    if args.power_cuts and not args.m27_consent:
        parser.error('--power-cuts requires --m27-consent')
    if args.m27_consent and (not args.verify_state or not args.rootfs or not args.iso or not args.initramfs
            or args.legacy_iso or args.initial_credentials_only or args.initial_topology_only):
        parser.error('--m27-consent requires exact ISO, initramfs, rootfs and --verify-state')
    if not 512 <= args.disk_size_mib <= 16384 or not 768 <= args.memory_mib <= 16384:
        parser.error('Disk and memory sizes are outside the bounded qualification range')
    disk_size = args.disk_size_mib * 1024 * 1024
    if args.verify_core and not args.verify_topology:
        parser.error('--verify-core requires --verify-topology')
    if args.verify_extensions and not args.verify_core:
        parser.error('--verify-extensions requires --verify-core')
    if args.verify_ssh and not (args.verify_extensions and args.ssh_client_root and args.ssh_library_root):
        parser.error('--verify-ssh requires extension qualification and both explicit SSH tool roots')
    if (args.ssh_client_root or args.ssh_library_root) and not args.verify_ssh:
        parser.error('SSH tool roots are accepted only with --verify-ssh')
    if args.geo_csv and (not args.verify_extensions or args.geo_csv.is_symlink()
                         or not args.geo_csv.is_file()
                         or not 1 <= args.geo_csv.stat().st_size <= 1024 * 1024 * 1024):
        parser.error('--geo-csv requires extension qualification and a regular CSV of at most 1 GiB')
    if args.legacy_iso and not args.verify_state:
        parser.error('--legacy-iso requires --verify-state')
    if args.verify_topology and not args.verify_state:
        parser.error('--verify-topology requires --verify-state')
    if args.initial_topology_only and (not args.verify_topology or args.legacy_iso):
        parser.error('--initial-topology-only requires --verify-topology and cannot be combined with --legacy-iso')
    if args.initial_credentials_only and (not args.verify_state or args.verify_topology
                                         or args.legacy_iso or args.initial_topology_only):
        parser.error('--initial-credentials-only requires --verify-state and excludes topology/legacy diagnostics')
    legacy_iso = args.legacy_iso.resolve() if args.legacy_iso else None
    if legacy_iso is not None and not legacy_iso.is_file():
        parser.error('Legacy ISO is not a regular file')
    os.environ.setdefault('OMP_THREAD_LIMIT', '1')
    tool = args.tool_root.resolve()
    image = args.image_dir.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    (output / 'installer-failure-screen.txt').unlink(missing_ok=True)
    iso = args.iso.resolve() if args.iso else image / 'aegis-validation-x86_64-bios.iso'
    initramfs = args.initramfs.resolve() if args.initramfs else image / 'aegis-validation-initramfs.cpio.gz'
    harness_sha256 = sha(Path(__file__))
    frozen_paths = {'iso': iso, 'initramfs': initramfs, 'harness': Path(__file__).resolve(),
                    'vga_helpers': Path(__file__).with_name('boot-check.py').resolve(),
                    'console_helpers': Path(__file__).with_name('origin-boot-check.py').resolve()}
    if args.preserve_from_iso:
        frozen_paths['prior_iso'] = args.preserve_from_iso.resolve(strict=True)
    if args.rootfs:
        frozen_paths['rootfs'] = args.rootfs.resolve()
    if args.geo_csv:
        frozen_paths['geo_csv'] = args.geo_csv.resolve()
    if legacy_iso is not None:
        frozen_paths['legacy_iso'] = legacy_iso
    ssh_prefix = None
    ssh_client = ssh_keygen = None
    ssh_environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}
    if args.verify_ssh:
        ssh_root = args.ssh_client_root.resolve()
        ssh_libraries = args.ssh_library_root.resolve()
        loader = ssh_libraries / 'usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'
        ssh_client, ssh_keygen = (ssh_root / 'usr/bin' / name for name in ['ssh', 'ssh-keygen'])
        for name, path in [('loader', loader), ('client', ssh_client), ('keygen', ssh_keygen)]:
            if path.is_symlink() or not path.is_file():
                parser.error('SSH qualification requires an ordinary pinned ' + name)
            frozen_paths['ssh_' + name] = path
        library_dirs = [ssh_root / 'usr/lib/x86_64-linux-gnu',
                        ssh_libraries / 'usr/lib/x86_64-linux-gnu']
        ssh_prefix = [str(loader), '--library-path', ':'.join(map(str, library_dirs))]
        dependencies = set()
        for program in [ssh_client, ssh_keygen]:
            resolved = subprocess.run(ssh_prefix + ['--list', str(program)],
                                      text=True, capture_output=True, timeout=15, check=True,
                                      env=ssh_environment)
            if 'not found' in resolved.stdout + resolved.stderr:
                parser.error('Pinned SSH client library closure is incomplete')
            for value in re.findall(r'=> (/[^\n]+?) \(', resolved.stdout):
                path = Path(value).resolve()
                if not any(path.is_relative_to(root) for root in [ssh_root, ssh_libraries]):
                    parser.error('SSH client resolved an unpinned host library')
                dependencies.add(path)
        for index, path in enumerate(sorted(dependencies)):
            frozen_paths['ssh_library_' + str(index)] = path
    cut_markers = ('Repartitioning the disk confirmed', 'Creating boot and persistent-state',
                   'Copying and checking the installed kernel', 'Installing BIOS and UEFI boot support',
                   'Committing the installation and mounted persistent state')
    disk_checks = []
    if args.power_cuts:
        frozen_paths['fault_kernel'] = (image / 'bzImage').resolve(strict=True)
    input_hashes = {name: sha(path) for name, path in frozen_paths.items()}
    spec = importlib.util.spec_from_file_location('aegis_vga_helpers', Path(__file__).with_name('boot-check.py'))
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    spec = importlib.util.spec_from_file_location('aegis_install_console_helpers', frozen_paths['console_helpers'])
    console_helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(console_helpers)
    env = dict(os.environ, LD_LIBRARY_PATH=str(tool / 'usr/lib/x86_64-linux-gnu'))
    results = []
    phase = 'initialization'
    topology_diagnostic_requested = False
    credential_diagnostic_requested = False
    credential_diagnostic_password = None
    credential_console_observations = {}
    failure_diagnostic_keyboard = False
    topology_stage_observations = []
    inspection_copy_recovered = False
    current_ssh_port = None
    current_wan_ssh_port = None
    ssh_key_directory = None
    ssh_client_public_key = None
    ssh_host_identity = None
    ssh_observations = []

    def capture_topology_failure(vga):
        nonlocal failure_diagnostic_keyboard
        failure_diagnostic_keyboard = True
        print('DIAGNOSTIC: Capturing the failed topology operation through authenticated VGA.', flush=True)
        try:
            vga.type('admin\n')
            vga.wait(lambda t: 'Password:' in t, 'diagnostic password prompt', timeout=60, visible=True)
            time.sleep(.5)
            for character in changed_password + '\n':
                vga.type(character)
                time.sleep(.06)
            vga.wait(lambda t: 'aegis#' in t, 'authenticated diagnostic shell', timeout=90)
            identity = console_helpers.framed_probe(vga, "printf 'uid='; id -u; printf ';tty='; tty; printf ';'")
            if identity != {'uid': '0', 'tty': '/dev/tty1'}:
                raise RuntimeError('The failed-topology diagnostic console identity differs')
            for source in ['/var/log/aegis-network-operation.log', '/var/log/aegis-network-operation.previous.log',
                           '/var/log/aegis-network.log', '/run/aegis/network.plan',
                           '/run/aegis/network-status.json']:
                value = console_helpers.framed_probe(vga,
                    "printf 'data='; tail -c 768 " + source + " 2>/dev/null | openssl base64 -A; printf ';'")
                raw = base64.b64decode(value.get('data', ''), validate=True).decode(errors='replace')
                (output / ('failure-topology-' + Path(source).name + '.txt')).write_text(
                    helpers.sanitized(raw, [changed_password]))
            value = console_helpers.framed_probe(vga,
                "printf 'data='; for n in br-persist vlan37; do for f in ifalias address group; do "
                "printf '%s.%s=' \"$n\" \"$f\"; cat /sys/class/net/\"$n\"/\"$f\" 2>/dev/null; done; done "
                "| head -c 768 | openssl base64 -A; printf ';'")
            raw = base64.b64decode(value.get('data', ''), validate=True).decode(errors='replace')
            (output / 'failure-topology-identities.txt').write_text(helpers.sanitized(raw, [changed_password]))
        except Exception as error:
            (output / 'failure-topology-capture.txt').write_text(helpers.sanitized(str(error), [changed_password]))

    def check(ok, name):
        if not ok:
            raise RuntimeError(name)
        results.append({'test': name, 'result': 'PASS'})
        print('PASS:', name, flush=True)

    def check_credential(ok, name, password, api, status_token=None):
        nonlocal credential_diagnostic_requested, credential_diagnostic_password
        if not ok:
            credential_diagnostic_requested = True
            credential_diagnostic_password = password
            credential_console_observations['failed_checkpoint'] = name
            # This protected, read-only request cannot refresh/retry a login or
            # change the credential. Without a usable token, 401 is expected
            # and says nothing about the stored password/default marker.
            try:
                api('/api/auth/status', token=status_token)
            except Exception:
                pass
        check(ok, name)

    def capture_credential_failure(vga):
        nonlocal failure_diagnostic_keyboard
        failure_diagnostic_keyboard = True
        print('DIAGNOSTIC: Capturing credential outcome metadata through authenticated VGA.', flush=True)
        try:
            vga.type('admin\n')
            vga.wait(lambda text: 'Password:' in text, 'credential diagnostic password prompt',
                     timeout=60, visible=True)
            time.sleep(.5)
            for character in credential_diagnostic_password + '\n':
                vga.type(character)
                time.sleep(.06)
            vga.wait(lambda text: 'aegis#' in text, 'credential diagnostic administrator shell', timeout=90)
            identity = console_helpers.framed_probe(vga, "printf 'uid='; id -u; printf ';tty='; tty; printf ';'")
            if identity != {'uid': '0', 'tty': '/dev/tty1'}:
                raise RuntimeError('Credential diagnostic did not establish the administrator console identity')
            credential_console_observations['authenticated_console'] = True
            credential_console_observations['identity'] = identity
            auth_codes = {'supplemental': True, 'scan_bytes_per_log': AUTH_DIAGNOSTIC_SCAN_BYTES,
                          'max_records_per_log': AUTH_DIAGNOSTIC_RECORD_LIMIT, 'logs': {}}
            credential_console_observations['fixed_auth_diagnostics'] = auth_codes
            for label, path in [('current', '/var/log/aegis.log'),
                                ('previous', '/var/log/aegis.previous.log')]:
                # Only strict fixed grammar crosses the guest/host boundary.
                # Reject symlinks/nonregular files and inspect at most 16 KiB.
                observed = console_helpers.framed_probe(vga,
                    "if [ -f " + path + " ] && [ ! -L " + path + " ]; then "
                    "printf 'present=1;data='; tail -c " + str(AUTH_DIAGNOSTIC_SCAN_BYTES) + ' ' + path
                    + " 2>/dev/null | grep -E '" + AUTH_DIAGNOSTIC_PATTERN + "' | tail -n "
                    + str(AUTH_DIAGNOSTIC_RECORD_LIMIT) + " | openssl base64 -A; "
                    "else printf 'present=0;data='; fi; printf ';'")
                auth_codes['logs'][label] = {'present': observed.get('present') == '1',
                    'records': fixed_auth_diagnostic_records(observed.get('data', ''))}
            metadata = console_helpers.framed_probe(vga,
                "printf 'default_marker='; if [ -f /var/lib/aegis/controller/admin-default-password ]; then printf 1; else printf 0; fi; "
                "printf ';hash_metadata='; stat -c '%u:%g:%a:%s' /var/lib/aegis/controller/console-password.hash; "
                "printf ';shadow_matches='; awk -F: 'BEGIN {getline h < \"/var/lib/aegis/controller/console-password.hash\"} "
                "$1==\"admin\" {print ($2==h ? 1 : 0)}' /etc/shadow; printf ';'")
            credential_console_observations['credential_files'] = metadata
            helpers_seen = console_helpers.framed_probe(vga,
                "printf 'openssl='; if [ -x /usr/bin/openssl ]; then printf 1; else printf 0; fi; "
                "printf ';console_helper='; if [ -x /usr/sbin/aegis-console-credentials ]; then printf 1; else printf 0; fi; "
                "printf ';pending='; aegis network-pending --state-dir /var/lib/aegis/controller; "
                "printf ';uptime='; cut -d ' ' -f 1 /proc/uptime; printf ';'")
            credential_console_observations['helpers_and_phase'] = helpers_seen
            processes = console_helpers.framed_probe(vga,
                "for n in controller-supervisor controller web network-monitor; do "
                "key=$(printf '%s' \"$n\" | tr '-' '_'); printf '%s=' \"$key\"; "
                "p=$(cat /run/aegis/\"$n\".pid 2>/dev/null); "
                "case \"$p\" in ''|*[!0-9]*) printf unavailable;; *) "
                "awk '{printf \"pid:%s,state:%s,ppid:%s,start_ticks:%s\", $1,$3,$4,$22}' /proc/\"$p\"/stat 2>/dev/null;; esac; printf ';'; done")
            credential_console_observations['processes'] = processes
            # Record fixed outcome counts, not log bodies that could carry
            # credentials, cookies, tokens, or password hashes.
            for label, path in [('actuator', '/var/log/aegis.log'), ('web', '/var/log/aegis-web.log'),
                                ('network', '/var/log/aegis-network-operation.log'),
                                ('network_previous', '/var/log/aegis-network-operation.previous.log'),
                                ('network_monitor', '/var/log/aegis-network.log')]:
                outcome = console_helpers.framed_probe(vga,
                    "printf 'bytes='; wc -c <" + path + " 2>/dev/null; "
                    "printf ';errors='; grep -Eic 'error|failed|panic|denied|unavailable|timeout|timed out' " + path + " 2>/dev/null; "
                    "printf ';credential_mentions='; grep -Eic 'credential|authentication|sign-in' " + path + " 2>/dev/null; "
                    "printf ';bind_errors='; grep -Eic 'address already in use|cannot bind|bind failed' " + path + " 2>/dev/null; printf ';'")
                credential_console_observations.setdefault('log_outcomes', {})[label] = outcome
        except Exception as error:
            credential_console_observations['capture_error'] = helpers.sanitized(
                str(error)[:500], [changed_password, legacy_password, live_password, credential_diagnostic_password])

    def boot(disks, marker, temp, cd=True, on_ready=None, media=None, consent=None, cut_at=None, shutdown_password=None):
        nonlocal phase, current_ssh_port, current_wan_ssh_port
        phase = ('ISO startup: ' if cd else 'disk startup: ') + marker
        ports = []
        while len(ports) < (5 if args.verify_ssh else 3):
            candidate = helpers.free_port()
            if candidate not in ports:
                ports.append(candidate)
        port, https_port, fallback_port = ports[:3]
        current_ssh_port = ports[3] if args.verify_ssh else None
        current_wan_ssh_port = ports[4] if args.verify_ssh else None
        command = [str(tool / 'usr/bin/qemu-system-x86_64'), '-L', str(tool / 'usr/share/qemu'),
                   '-machine', 'pc' if args.firmware == 'bios' else 'q35',
                   '-accel', 'tcg,thread=single' if args.vcpus == 1 else 'tcg',
                   '-cpu', 'max', '-m', str(args.memory_mib), '-smp', str(args.vcpus), '-vga', 'none',
                   '-device', 'VGA,romfile=' + str(tool / 'usr/share/seabios/vgabios-stdvga.bin'),
                   '-display', 'none', '-serial', 'none', '-monitor', 'none',
                   '-qmp', f'tcp:127.0.0.1:{port},server=on,wait=off', '-no-reboot', '-no-shutdown',
                   '-boot', 'd' if cd else 'c']
        if shutdown_password:
            command.remove('-no-shutdown')
        if args.firmware == 'bios':
            command += ['-bios', str(tool / 'usr/share/seabios/bios-256k.bin')]
        else:
            variables = temp / 'OVMF_VARS.fd'
            shutil.copyfile(tool / 'usr/share/OVMF/OVMF_VARS_4M.fd', variables)
            command += ['-drive', 'if=pflash,format=raw,readonly=on,file=' + str(tool / 'usr/share/OVMF/OVMF_CODE_4M.fd'),
                        '-drive', 'if=pflash,format=raw,file=' + str(variables)]
        if cut_at is not None:
            # Only the diagnostic boot adds a serial console. The normal matrix uses real GRUB.
            serial_log = temp/'fault-console'
            serial_log.unlink(missing_ok=True)
            command[command.index('-serial') + 1] = 'file:' + str(serial_log)
            command += ['-kernel',str(frozen_paths['fault_kernel']),'-initrd',str(initramfs),'-append',
                        'console=tty0 console=ttyS0,115200 quiet net.ifnames=0 aegis.ephemeral=1 aegis.autoinstall=1 aegis.confirmwipe=1']
        if cd:
            command += ['-cdrom', str(media or iso)]
        if args.verify_state:
            ssh_forward = (f',hostfwd=tcp:127.0.0.1:{current_ssh_port}-192.168.0.240:22'
                           if current_ssh_port else '')
            wan_ssh_forward = (f',hostfwd=tcp:127.0.0.1:{current_wan_ssh_port}-10.0.2.15:22'
                               if current_wan_ssh_port else '')
            command += ['-netdev', 'user,id=wan,restrict=on' + wan_ssh_forward,
                        '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
                        '-netdev', f'user,id=lan,restrict=on,net=192.168.0.0/24,host=192.168.0.254,dhcpstart=192.168.0.240,hostfwd=tcp:127.0.0.1:{https_port}-192.168.0.240:8443,hostfwd=tcp:127.0.0.1:{fallback_port}-192.168.0.1:8443' + ssh_forward,
                        '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02']
        else:
            command += ['-nic', 'none']
        for disk in disks:
            command += ['-drive', f'file={disk},format=raw,if=virtio']
        with (temp / 'qemu.stderr').open('wb') as stderr:
            process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=stderr)
            qmp = None
            try:
                qmp = helpers.Qmp(port, process)
                vga = helpers.Vga(qmp, temp)
                if consent is not None and cut_at is None:
                    # GRUB defaults to Live. Send menu keys only after observing the actual menu.
                    vga.wait(lambda t: 'install aegis' in t.lower(), 'Install menu', timeout=90, visible=True)
                    qmp.call('send-key', {'keys':[{'type':'qcode','data':'down'}]})
                    time.sleep(.2)
                    vga.type('\n')
                if consent is not None and consent != 'blank':
                    vga.wait(lambda t: 'exact disk name' in t.lower(), 'local disk selection', timeout=360, visible=True)
                    vga.type('vda\n')
                    vga.wait(lambda t: 'type erase' in t.lower(), 'named erase prompt', timeout=40, visible=True)
                    if consent in ('UPGRADE', 'REINSTALL'):
                        vga.wait(lambda t: ('type ' + consent.lower()) in t.lower(), 'preserve choice', timeout=60, visible=True)
                        vga.type(consent + ' vda\n')
                    else:
                        vga.type('ERASE vda\n' if consent else '\n')
                if cut_at is not None:
                    until = time.monotonic() + 420
                    # Observe status from the unmodified installer at the phase boundary.
                    with serial_log.open('rb') as serial:
                        recent = b''
                        while time.monotonic() < until:
                            recent = (recent + serial.read(65536))[-65536:]
                            if cut_markers[cut_at].encode() in recent:
                                import signal
                                process.send_signal(signal.SIGSTOP)
                                os.waitpid(process.pid,os.WUNTRACED)
                                recent += serial.read()
                                process.kill()
                                process.wait(timeout=10)
                                if any(m.encode() in recent for m in (*cut_markers[cut_at+1:],'Installation complete.')):
                                    raise RuntimeError('Missed requested interruption phase')
                                check(True,'Guest hard-stopped at observed phase: '+cut_markers[cut_at])
                                return
                            if process.poll() is not None: raise RuntimeError('Guest exited before power cut')
                            time.sleep(.002)
                    raise RuntimeError('No observed phase for power cut: '+cut_markers[cut_at])
                # Includes kernel/install work and the product's bounded
                # 300-second native-engine startup interval.
                until = time.monotonic() + 420
                while time.monotonic() < until:
                    screen = vga.text() if args.firmware == 'bios' else vga.visible_ocr()
                    # EFI's framebuffer has no VGA text scrollback; getty clears
                    # the completed installer message. Disk/payload/API assertions
                    # below establish installation success, while login proves
                    # automatic startup progressed without a keypress.
                    import re
                    ready = marker in screen or (args.firmware == 'uefi' and re.search(r'login\s*:', screen, re.I))
                    if ready:
                        # Preserve actual framebuffer verification, no key input.
                        qmp.call('screendump', {'filename': str(temp / 'installer-screen.ppm')})
                        if args.verify_state:
                            import re
                            vga.wait(lambda text: bool(re.search(r'login\s*:', text, re.I)),
                                     'automatic local login after installation/startup', timeout=120, visible=True)
                        if on_ready:
                            on_ready(https_port, fallback_port)
                        if shutdown_password:
                            vga.type('admin\n')
                            vga.wait(lambda t: 'password:' in t.lower(), 'shutdown login', timeout=60, visible=True)
                            time.sleep(.5)
                            vga.type(shutdown_password + '\n')
                            vga.wait(lambda t: 'aegis#' in t, 'shutdown shell', timeout=90, visible=True)
                            vga.type('sync && /sbin/poweroff\n')
                            process.wait(timeout=120)
                            check(process.returncode == 0, 'Guest completed an orderly shutdown')
                        return
                    if process.poll() is not None:
                        raise RuntimeError('QEMU stopped before installer milestone')
                    time.sleep(.2)
                # Only display text; this harness never authenticates or reads tokens.
                (output / 'installer-failure-screen.txt').write_text(
                    helpers.sanitized(screen, [changed_password, legacy_password, live_password]))
                raise RuntimeError('Timed out waiting for VGA installer milestone: ' + marker)
            except Exception:
                if qmp:
                    try:
                        if credential_diagnostic_requested:
                            capture_credential_failure(vga)
                        elif topology_diagnostic_requested:
                            capture_topology_failure(vga)
                        (output / 'installer-failure-screen.txt').write_text(helpers.sanitized(
                            vga.text() if args.firmware == 'bios' else vga.visible_ocr(),
                            [changed_password, legacy_password, live_password]))
                    except Exception:
                        pass
                raise
            finally:
                if qmp:
                    try:
                        qmp.call('quit')
                    except Exception:
                        pass
                    qmp.close()
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def partition(disk, index, target):
        nonlocal inspection_copy_recovered
        with disk.open('rb') as src:
            mbr = src.read(512)
            check(mbr[510:512] == b'\x55\xaa', 'Disk has a valid BIOS MBR signature')
            check(mbr[450] == 0xee, 'Installed disk has a protective GPT MBR')
            header = src.read(512)
            check(header[:8] == b'EFI PART', 'Installed disk has a GPT header')
            entries_lba = struct.unpack_from('<Q', header, 72)[0]
            entry_size = struct.unpack_from('<I', header, 84)[0]
            if entry_size < 128 or entry_size > 4096:
                raise RuntimeError('Unexpected GPT entry size')
            src.seek(entries_lba * 512 + index * entry_size)
            entry = src.read(entry_size)
            start, end = struct.unpack_from('<QQ', entry, 32)
            sectors = end - start + 1
            check(start >= 2048 and sectors > 0, 'Installed partition has a bounded nonempty extent')
            src.seek(start * 512)
            remaining = sectors * 512
            with target.open('wb') as dest:
                while remaining:
                    data = src.read(min(4 * 1024 * 1024, remaining))
                    if not data:
                        raise RuntimeError('Truncated installed disk')
                    # Preserve sparse areas in the temporary inspection copy.
                    if any(data):
                        dest.write(data)
                    else:
                        dest.seek(len(data), 1)
                    remaining -= len(data)
                dest.truncate()
        # QMP termination models a power cut. Replay the journal on this private
        # inspection copy before debugfs follows directory entries; never fsck
        # the original disk or a host device. Otherwise journaled atomic renames
        # may appear as stale paths even though a normal mount recovers them.
        recovered = subprocess.run([str(tool / 'usr/sbin/e2fsck'), '-p', str(target)],
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if recovered.returncode not in (0, 1):
            raise RuntimeError('Inspection filesystem cannot recover its journal: ' + recovered.stdout.decode(errors='replace')[-1000:])
        inspection_copy_recovered = True

    def read_file(filesystem, path):
        result = subprocess.run([str(tool / 'usr/sbin/debugfs'), '-R', 'cat ' + path, str(filesystem)],
                                env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode != 0 or 'File not found' in result.stderr:
            raise RuntimeError('Cannot inspect installed filesystem file: ' + path)
        return result.stdout

    def api_client(port):
        # Trust-on-first-use is restricted to the isolated disposable fixture.
        # Subsequent requests verify that pinned certificate and the DHCP IP.
        until = time.monotonic() + 30
        while True:
            try:
                raw = socket.create_connection(('127.0.0.1', port), timeout=3)
                with ssl._create_unverified_context().wrap_socket(raw, server_hostname='192.168.0.240') as tls:
                    cert = ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True))
                break
            except (OSError, ssl.SSLError):
                if time.monotonic() >= until:
                    raise
                time.sleep(.25)
        context = ssl.create_default_context(cadata=cert)

        def request(path, method='GET', payload=None, token=None):
            nonlocal credential_diagnostic_requested, credential_diagnostic_password
            body = b'' if payload is None else json.dumps(payload).encode()
            headers = 'Host: 192.168.0.240:8443\r\nConnection: close\r\n'
            if payload is not None:
                headers += 'Content-Type: application/json\r\n'
            if token:
                headers += 'Authorization: Bearer ' + token + '\r\n'
            headers += f'Content-Length: {len(body)}\r\n'
            started = time.monotonic()
            label = None
            if isinstance(payload, dict) and 'password' in payload:
                label = next((kind for kind, value in [
                    ('factory', 'aegis'), ('changed', changed_password),
                    ('legacy', legacy_password), ('fresh_live_session', live_password)]
                    if payload['password'] == value), 'unspecified')
            private_values = ['aegis', changed_password, legacy_password, live_password, token]
            credential_request = path.startswith('/api/auth/') or path == '/api/status'
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
                    with context.wrap_socket(raw, server_hostname='192.168.0.240') as tls:
                        tls.sendall((method + ' ' + path + ' HTTP/1.1\r\n' + headers + '\r\n').encode() + body)
                        # Two bounded 15-second hashes plus the 8-second console
                        # helper fit without retrying a credential operation.
                        if method == 'POST' and path in ['/api/auth/login', '/api/auth/password']:
                            tls.settimeout(45)
                        if method == 'PUT' and path in ['/api/geo', '/api/qos', '/api/ssh']:
                            tls.settimeout(600)
                        if method == 'POST' and path == '/api/geo/import':
                            tls.settimeout(180)
                        response = http.client.HTTPResponse(tls)
                        response.begin()
                        data = json.loads(response.read(1024 * 1024))
                        status = response.status
            except Exception as error:
                if credential_request:
                    credential_observations.append(credential_record(
                        path, method, phase, label, None, None, time.monotonic() - started,
                        private_values, transport_error=error))
                if path in ['/api/auth/login', '/api/auth/password']:
                    credential_diagnostic_requested = True
                    credential_diagnostic_password = payload.get('password', payload.get('new_password'))
                    credential_console_observations['failed_checkpoint'] = path + ' transport'
                raise
            if credential_request:
                credential_observations.append(credential_record(
                    path, method, phase, label, status, data, time.monotonic() - started, private_values))
                credential_observations[-1]['authorization_present'] = bool(token)
            return status, data
        return request

    changed_password = secrets.token_urlsafe(24)

    persistence_observations = []
    topology_observations = []
    credential_observations = []
    legacy_observations = []
    extension_observations = []
    # Synthetic documentation-network ranges are uploaded through the same
    # bounded API as a user database. No country file is baked into the image.
    geo_csv = (b'"3405803776","3405803903","US","United States"\n'
               b'"3405803904","3405804031","CA","Canada"\n')
    if args.geo_csv:
        geo_csv = args.geo_csv.read_bytes()
    geo_digest = hashlib.sha256(geo_csv).hexdigest()
    geo_country_count = None
    geo_country_names = {}
    geo_upload_observation = None
    legacy_password = secrets.token_urlsafe(24)
    live_password = secrets.token_urlsafe(24)

    def provision_legacy(port, _fallback):
        api = api_client(port)
        code, result = api('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
        check(code == 200, 'Older fixture installs and accepts its factory administrator credential')
        token = result['token']
        code, result = api('/api/auth/password', 'POST',
                           {'current_password': 'aegis', 'new_password': legacy_password}, token)
        check(code == 200 and result.get('changed') is True,
              'Older installed fixture has a distinct saved administrator password before the newer media boots')

    def verify_isolated_media(port, _fallback):
        api = api_client(port)
        code, _ = api('/api/auth/login', 'POST', {'username': 'admin', 'password': legacy_password})
        check(code == 401, 'Newer media does not load the older installed administrator credential')
        code, result = api('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
        check(code == 200 and result.get('default_password') is True,
              'Incompatible media provides the requested fresh RAM administrator and automatic web console')
        token = result['token']

        def observation(api, token):
            code, result = api('/api/system/installation', token=token)
            check(code == 200 and result['installer']['status'] == 'live_incompatible_installation'
                  and result['state']['persistent'] is False and result['state']['mounted'] is False
                  and result['boot_storage']['mounted'] is False
                  and result['compatibility']['state_reuse_allowed'] is False
                  and result['compatibility']['status'] == 'different_release',
                  'Newer media explicitly reports detached old storage and a nonpersistent fresh RAM session')
            legacy_observations.append(result)

        observation(api, token)
        code, services = api('/api/services', token=token)
        check(code == 200, 'Fresh RAM session exposes functional service configuration')
        services['dns']['local_records'].append({'name': 'migration-session.' + services['dns']['local_domain'],
                                                 'address': '198.51.100.92'})
        code, staged = api('/api/services', 'PUT', {
            'expected_revision': services['policy_revision'], 'dns': services['dns'],
            'dhcp': services['dhcp'], 'dhcp_reservations': services['dhcp_reservations']}, token)
        check(code == 200 and staged.get('commit_id'), 'Fresh RAM DNS change stages a real supervised service restart')
        deadline = time.monotonic() + 310
        while True:
            try:
                api = api_client(port)
                code, login = api('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
                if code == 200:
                    token = login['token']
                    code, network = api('/api/network', token=token)
                    pending = network.get('pending') or {}
                    if code == 200 and pending.get('phase') == 'applied' and pending.get('id') == staged['commit_id']:
                        break
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError('Fresh RAM service restart did not finish within its bound')
            time.sleep(.5)
        code, result = api('/api/network/confirm', 'POST', {'id': staged['commit_id']}, token)
        check(code == 200 and result.get('confirmed') is True,
              'Fresh RAM service restart confirms without remounting the preserved installation')
        observation(api, token)
        code, result = api('/api/auth/password', 'POST',
                           {'current_password': 'aegis', 'new_password': live_password}, token)
        check(code == 200 and result.get('changed') is True,
              'Fresh RAM password changes remain possible without modifying the installed credential')

    def verify_legacy_return(port, _fallback):
        api = api_client(port)
        for password in ('aegis', live_password):
            code, _ = api('/api/auth/login', 'POST', {'username': 'admin', 'password': password})
            check(code == 401, 'Older disk rejects a factory or fresh-session password after newer media is removed')
        code, result = api('/api/auth/login', 'POST', {'username': 'admin', 'password': legacy_password})
        check(code == 200 and result.get('default_password') is False,
              'Original installed password and controller still boot after the newer RAM session')

    def verify_persistence(api, token, expected_source):
        code, observed = api('/api/system/installation', token=token)
        check(code == 200 and observed.get('mode') == 'appliance',
              'Authenticated installation API reports appliance observations')
        state = observed.get('state', {})
        check(state.get('persistent') is True and state.get('mounted') is True
              and state.get('device_identity_matches') is True
              and state.get('filesystem') == 'ext4' and state.get('read_only') is False,
              'Installation API proves a writable ext4 block-device mount for controller state')
        boot = observed.get('boot', {})
        check(boot.get('source') == expected_source and boot.get('firmware') == args.firmware,
              'Installation API distinguishes ' + expected_source + ' boot under ' + args.firmware.upper())
        if args.rootfs:
            immutable = observed.get('immutable_root', {})
            check(immutable.get('filesystem') == 'squashfs'
                  and immutable.get('read_only') is True
                  and immutable.get('verified_at_boot') is True
                  and immutable.get('payload_sha256') == sha(args.rootfs),
                  'Actual running immutable root and early-boot digest match the exact image after ' + expected_source)
        if expected_source == 'installed_disk':
            check(boot.get('running_slot') == 'a', 'Installed disk boot identifies its actual slot a command line')
        installed = observed.get('installation', {})
        check(installed.get('complete') is True and installed.get('initramfs_sha256') == sha(initramfs),
              'Installation API exposes the committed exact-image disk payload identity')
        progress = observed.get('installer', {})
        check(progress.get('phase') == 'complete' and progress.get('progress_percent') == 100,
              'Installer progress reaches a structured complete phase')
        disks = observed.get('disks', {}).get('devices', [])
        check(any(row.get('name') == 'vda' and row.get('bytes') == disk_size
                  and row.get('supported_geometry') is True for row in disks),
              'Disk inventory reads real sysfs geometry without claiming unverified blankness')
        persistence_observations.append({'boot': boot, 'state': state, 'installation': installed,
                                         'installer': progress, 'disks': disks})

    def verify_topology(api, token, boot_source):
        code, network = api('/api/network', token=token)
        check(code == 200 and network.get('pending') is None,
              'Persistent topology has no unconfirmed transaction after ' + boot_source)
        inventory = {i['name']: i for i in network['inventory']}
        bridge = inventory.get('br-persist', {})
        vlan = inventory.get('vlan37', {})
        physical = inventory.get('lan0', {})
        check(bridge.get('kind') == 'bridge' and bridge.get('addresses') == ['192.168.0.240/24']
              and physical.get('master') == 'br-persist' and physical.get('addresses') == [],
              'Actual kernel reconstructs the saved management bridge and address-free physical member after ' + boot_source)
        check(vlan.get('kind') == 'vlan' and vlan.get('parent') == 'br-persist' and vlan.get('vlan_id') == 37
              and vlan.get('addresses') == ['192.168.37.1/24'],
              'Actual kernel reconstructs the saved VLAN tag, parent and subnet after ' + boot_source)
        check('bridge-persist' in network['config']['management']['interfaces']
              and next(i for i in network['config']['interfaces'] if i['id'] == 'bridge-persist').get('stp', True) is True,
              'Saved management identity and enabled STP remain attached to the persistent bridge')
        if args.verify_core:
            view = next((b for b in network.get('bridge_vlan', {}).get('bridges', []) if b['id'] == 'bridge-persist'), {})
            check(view.get('matches_configuration') is True,
                  'Persistent bridge VLAN membership is verified from the kernel after ' + boot_source)
            routes = network.get('routing', {}).get('configured', [])
            check(len(routes) == 2 and all(r.get('installed') is True for r in routes),
                  'Persistent IPv4 and IPv6 static routes are exactly installed after ' + boot_source)
            code, services = api('/api/services', token=token)
            check(code == 200 and services['dns'].get('client_enabled') is True
                  and services['system_dns']['state'] == 'running'
                  and {'name': 'persistent.home.arpa', 'text': 'core05-persisted'} in services['dns'].get('txt_records', []),
                  'Independent DNS client intent and typed TXT record persist after ' + boot_source)
        topology_observations.append({'boot_source': boot_source,
                                      'inventory': [inventory[name] for name in ['lan0', 'br-persist', 'vlan37']],
                                      'management': network['config']['management']})

    def verify_ssh(api, token, boot_source):
        nonlocal ssh_host_identity
        code, status = api('/api/ssh', token=token)
        host = status.get('host_key') or {}
        check(code == 200 and status.get('enabled') is True and status.get('live') is True
              and status.get('port') == 22 and status.get('username') == 'admin'
              and status.get('service', {}).get('state') == 'running'
              and status.get('config', {}).get('password_authentication') is False
              and status.get('config', {}).get('authorized_keys') == [ssh_client_public_key],
              'Managed public-key SSH is running with its saved configuration after ' + boot_source)
        public_key = host.get('public_key')
        fingerprint = host.get('fingerprint')
        check(host.get('available') is True and isinstance(public_key, str)
              and len(public_key.encode()) <= 512
              and re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?\n?', public_key) is not None
              and isinstance(fingerprint, str) and fingerprint.startswith('SHA256:'),
              'Authenticated status supplies a bounded Ed25519 public host identity after ' + boot_source)
        public_blob = base64.b64decode(public_key.split()[1], validate=True)
        check(len(public_blob) == 51 and public_blob[:15] == b'\x00\x00\x00\x0bssh-ed25519'
              and public_blob[15:19] == b'\x00\x00\x00\x20'
              and fingerprint == 'SHA256:' + base64.b64encode(hashlib.sha256(public_blob).digest()).decode().rstrip('='),
              'SSH status fingerprint matches the independently decoded public host key after ' + boot_source)
        identity = {'public_key': public_key.strip(), 'fingerprint': fingerprint}
        known_hosts = ssh_key_directory / 'known_hosts'
        if ssh_host_identity is None:
            ssh_host_identity = identity
            known_hosts.write_text('aegis-installed-ssh ' + identity['public_key'] + '\n')
            known_hosts.chmod(0o600)
        else:
            check(identity == ssh_host_identity,
                  'SSH public host identity remains exactly pinned after ' + boot_source)
        client_options = ssh_prefix + [str(ssh_client), '-F', '/dev/null', '-T',
            '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no',
            '-o', 'KbdInteractiveAuthentication=no', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'ClearAllForwardings=yes',
            '-o', 'PermitLocalCommand=no', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'HostKeyAlias=aegis-installed-ssh',
            '-o', 'UserKnownHostsFile=' + str(known_hosts), '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'ConnectionAttempts=1', '-o', 'ConnectTimeout=5',
            '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=1',
            '-o', 'LogLevel=ERROR', '-i', str(ssh_key_directory / 'client-key')]

        def request(port, remote, timeout=20):
            command = client_options + ['-p', str(port), 'admin@127.0.0.1', remote]
            return subprocess.run(command, stdin=subprocess.DEVNULL, text=True,
                                  capture_output=True, timeout=timeout, env=ssh_environment)

        def positive(label):
            nonce = secrets.token_hex(16)
            result = request(current_ssh_port, "printf '%s\\n' " + nonce + '; id -u')
            if result.returncode != 0 or result.stdout != nonce + '\n0\n':
                ssh_observations.append({'boot_source': boot_source, 'checkpoint': label,
                    'host_fingerprint': fingerprint, 'client_exit': result.returncode,
                    'authenticated': False,
                    'bounded_client_diagnostic': helpers.sanitized(result.stderr,
                        [changed_password, legacy_password, live_password])[-2048:],
                    'private_client_key_logged_or_retained': False})
            check(result.returncode == 0 and result.stdout == nonce + '\n0\n',
                  'Actual LAN SSH authenticates admin with the saved key and strict host pin ' + label + ' after ' + boot_source)

        def native_json(remote):
            observed = request(current_ssh_port, remote)
            if observed.returncode != 0 or not 1 <= len(observed.stdout.encode()) <= 262144:
                raise RuntimeError('Bounded authenticated SSH native observation failed')
            return json.loads(observed.stdout)

        positive('before the WAN refusal control')
        addresses = native_json('/usr/sbin/ip -j -4 address show dev wan0')
        check(isinstance(addresses, list) and len(addresses) == 1
              and addresses[0].get('ifname') == 'wan0'
              and any(address.get('local') == '10.0.2.15'
                      for address in addresses[0].get('addr_info', [])),
              'Guest WAN actually owns the exact restricted-netdev SSH probe address after ' + boot_source)
        before = ssh_ingress_counter(native_json('/usr/sbin/nft --json --handle list chain inet aegis input'))
        denied = request(current_wan_ssh_port, 'id -u', timeout=12)
        after = ssh_ingress_counter(native_json('/usr/sbin/nft --json --handle list chain inet aegis input'))
        positive('after the WAN refusal control')
        wan_observation = {'ingress_interface': 'wan0', 'guest_destination': '10.0.2.15:22',
                           'transport': 'separate localhost forward on the restricted QEMU WAN netdev',
                           'same_correct_key_and_strict_host_pin': True,
                           'client_exit': denied.returncode, 'stdout_empty': not denied.stdout,
                           'counter_before': before, 'counter_after': after,
                           'packet_delta': after['packets'] - before['packets'],
                           'bounded_client_diagnostic': helpers.sanitized(denied.stderr,
                               [changed_password, legacy_password, live_password])[-1024:],
                           'scope': 'actual observed WAN-interface denial only; other source networks excluded'}
        ssh_observations.append({'boot_source': boot_source, 'host_fingerprint': fingerprint,
                                 'public_key_sha256': hashlib.sha256(public_key.strip().encode()).hexdigest(),
                                 'service_pid': status['service'].get('pid'), 'username': 'admin',
                                 'remote_uid': 0, 'strict_host_key_checking': True,
                                  'wan_refusal': wan_observation,
                                 'private_client_key_logged_or_retained': False})
        check(denied.returncode == 255 and not denied.stdout
              and before['rule_sha256'] == after['rule_sha256']
              and after['packets'] > before['packets'],
              'Actual WAN SSH is refused by the unchanged protected kernel rule while LAN logins remain healthy after ' + boot_source)

    def provision_ssh(api, token):
        code, disabled = api('/api/ssh', token=token)
        check(code == 200 and disabled.get('enabled') is False,
              'Fresh installed SSH service is disabled before explicit authenticated configuration')
        code, policy = api('/api/policy', token=token)
        check(code == 200, 'Current revision is observed before enabling managed SSH')
        config = {'authorized_keys': [ssh_client_public_key], 'password_authentication': False,
                  'login_grace_seconds': 30, 'max_auth_tries': 3, 'max_sessions': 4,
                  'max_startups': 10, 'client_alive_interval_seconds': 60,
                  'client_alive_count_max': 3}
        code, staged = api('/api/ssh', 'PUT', {'expected_revision': policy['revision'],
                                               'enabled': True, 'config': config}, token)
        check(code == 200 and isinstance(staged.get('commit_id'), str)
              and staged.get('confirmation_workspace') == 'interfaces',
              'SSH policy stages through the authenticated network service transaction')
        until = time.monotonic() + 310
        while time.monotonic() < until:
            try:
                code, network = api('/api/network', token=token)
                if code == 401:
                    code, login = api('/api/auth/login', 'POST',
                                      {'username': 'admin', 'password': changed_password})
                    if code == 200:
                        token = login['token']
                        code, network = api('/api/network', token=token)
                pending = network.get('pending') or {}
                if code == 200 and pending.get('id') == staged['commit_id'] and pending.get('phase') == 'applied':
                    code, confirmed = api('/api/network/confirm', 'POST', {'id': staged['commit_id']}, token)
                    check(code == 200 and confirmed.get('confirmed') is True,
                          'Ready managed SSH policy is explicitly confirmed before its rollback deadline')
                    return token
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
                pass
            time.sleep(.5)
        raise RuntimeError('Managed SSH did not enter its bounded confirmation window')

    def verify_extensions(api, token, boot_source):
        code, geo = api('/api/geo', token=token)
        check(code == 200 and geo.get('live_apply') is True
              and geo.get('database_error') is None and geo.get('compile_error') is None
              and geo.get('recovery') is False
              and geo.get('database', {}).get('sha256') == geo_digest
              and geo.get('config', {}).get('enabled') is True,
              'Exact uploaded country database and active policy are available after ' + boot_source)
        countries = {row['code']: row for row in geo.get('countries', [])}
        check(countries.get('US', {}).get('name') == geo_country_names.get('US')
              and countries['US'].get('status') == 'blocked'
              and countries.get('CA', {}).get('name') == geo_country_names.get('CA')
              and countries['CA'].get('status') == 'allowed'
              and len(countries) == geo_country_count
              and geo['config'].get('unknown_action') == 'allow',
              'Country names and explicit allowed/blocked status survive ' + boot_source)
        code, qos = api('/api/qos', token=token)
        links = qos.get('links', [])
        check(code == 200 and qos.get('live') is True and qos.get('configured', {}).get('enabled') is True
              and len(links) == 2
              and {row.get('direction') for row in links} == {'ingress', 'egress'}
              and all(row.get('available') is True
                      and any(q.get('kind') == 'htb' for q in row.get('state', {}).get('qdisc', []))
                      and any(q.get('kind') == 'fq_codel' for q in row.get('state', {}).get('qdisc', []))
                      for row in links),
              'Native HTB and FQ-CoDel trees are reconstructed for both directions after ' + boot_source)
        mappings = qos.get('vlan_priority_maps', [])
        check(len(mappings) == 1 and mappings[0].get('available') is True
              and mappings[0].get('interface') == 'vlan37'
              and mappings[0].get('state') == {'ingress': {'6': 9}, 'egress': {'5': 6}},
              'Native VLAN PCP priority mappings are reconstructed after ' + boot_source)
        extension_observations.append({'boot_source': boot_source,
            'geo': {'sha256': geo_digest, 'countries': geo['countries'], 'config': geo['config']},
            'qos': qos})
        if args.verify_ssh:
            verify_ssh(api, token, boot_source)

    def provision_extensions(api, token):
        nonlocal geo_country_count, geo_country_names, geo_upload_observation
        code, current = api('/api/policy', token=token)
        check(code == 200 and current['geo']['enabled'] is False and current['qos']['enabled'] is False,
              'Fresh installation leaves geographic restrictions and QoS disabled by default')
        code, opened = api('/api/updates/upload', 'POST', {'expected_bytes': len(geo_csv)}, token)
        check(code == 200 and opened.get('id'), 'Authenticated CSV upload opens a bounded private ticket')
        chunk_bytes = opened.get('max_chunk_bytes')
        check(type(chunk_bytes) is int and 1 <= chunk_bytes <= 262144,
              'The running appliance advertises a bounded upload chunk size')
        chunks = 0
        for offset in range(0, len(geo_csv), chunk_bytes):
            data = geo_csv[offset:offset + chunk_bytes]
            code, chunk = api('/api/updates/chunk', 'POST',
                              {'id': opened['id'], 'offset': offset, 'data_hex': data.hex()}, token)
            if (code != 200 or chunk.get('offset') != offset + len(data)
                    or chunk.get('complete') is not (offset + len(data) == len(geo_csv))):
                raise RuntimeError('Country CSV chunk upload did not acknowledge its exact offset')
            chunks += 1
        check(chunk.get('complete') is True and chunk.get('offset') == len(geo_csv),
              'Exact country CSV bytes are uploaded through bounded authenticated appliance chunks')
        code, imported = api('/api/geo/import', 'POST', {'upload_id': opened['id'], 'family': 'ipv4'}, token)
        check(code == 200 and imported.get('activated') is False
              and imported.get('database', {}).get('sha256') == geo_digest
              and type(imported['database'].get('country_count')) is int
              and 2 <= imported['database']['country_count'] <= 300
              and (args.geo_csv is not None or imported['database']['country_count'] == 2),
              'Aegis itself parses the uploaded CSV without activating restrictions')
        geo_country_count = imported['database']['country_count']
        geo_upload_observation = {'sha256': geo_digest, 'bytes': len(geo_csv),
            'chunks': chunks, 'maximum_chunk_bytes': chunk_bytes,
            'country_count': geo_country_count, 'row_count': imported['database'].get('row_count'),
            'source': 'explicit supplied CSV' if args.geo_csv else 'synthetic documentation ranges',
            'processed_inside_running_appliance': True}

        def save(kind, config):
            code, policy = api('/api/policy', token=token)
            check(code == 200, 'Current revision is observed before the ' + kind + ' transaction')
            code, staged = api('/api/' + kind, 'PUT',
                               {'expected_revision': policy['revision'], 'config': config}, token)
            check(code == 200 and isinstance(staged.get('commit_id'), str),
                  'Native ' + kind + ' configuration applies through the authenticated policy transaction')
            code, confirmed = api('/api/policy/confirm', 'POST', {'id': staged['commit_id']}, token)
            check(code == 200 and confirmed.get('confirmed') is True,
                  'Reachable ' + kind + ' policy is explicitly confirmed')

        geo = {'enabled': False, 'database_sha256': geo_digest, 'blocked_countries': [],
               'unknown_action': 'allow', 'scopes': [{'id': 'persist-wan', 'enabled': True,
                   'chain': 'forward', 'direction': 'inbound', 'interfaces': ['wan0']}]}
        save('geo', geo)
        code, allowed = api('/api/geo', token=token)
        check(code == 200 and len(allowed.get('countries', [])) == geo_country_count
              and all(row.get('status') == 'allowed' for row in allowed['countries']),
              'Every uploaded country initially has an allowed badge state')
        geo_country_names = {row['code']: row.get('name') for row in allowed['countries']}
        check(all(isinstance(geo_country_names.get(country), str)
                  and len(geo_country_names[country]) > 2 for country in ['US', 'CA']),
              'The appliance exposes human-readable names for both persistence control countries')
        geo.update(enabled=True, blocked_countries=['US'])
        save('geo', geo)
        qos = {'enabled': True, 'links': [
            {'interface': 'vlan37', 'direction': direction, 'bandwidth_kbit': 10000,
             'default_class': 2, 'classes': [{'id': 2, 'rate_kbit': 10000, 'ceil_kbit': 10000}]}
            for direction in ['ingress', 'egress']], 'rules': [],
            'vlan_priority_maps': [{'interface': 'vlan37', 'ingress': [{'from': 6, 'to': 9}],
                                    'egress': [{'from': 5, 'to': 6}]}]}
        save('qos', qos)
        if args.verify_ssh:
            token = provision_ssh(api, token)
        verify_extensions(api, token, 'initial extension transaction')
        return token

    def provision_topology(port):
        api = api_client(port)
        code, login = api('/api/auth/login', 'POST', {'username': 'admin', 'password': changed_password})
        check(code == 200, 'Saved administrator can configure persistent topology before disk-only reboot')
        token = login['token']

        def stage(config, service_payload=None):
            nonlocal api, token, topology_diagnostic_requested
            if service_payload is None:
                code, staged = api('/api/network', 'PUT', {'expected_revision': config['revision'], 'config': config}, token)
            else:
                code, staged = api('/api/services', 'PUT', service_payload, token)
            check(code == 200 and isinstance(staged.get('commit_id'), str),
                  'Persistent topology change stages through the authenticated network API')
            # Observe the separate bounded services-starting phase; confirm
            # immediately after readiness opens its fresh 120-second window.
            until = time.monotonic() + 310
            last_observation = None
            while time.monotonic() < until:
                try:
                    code, network = api('/api/network', token=token)
                    if code == 401:
                        code, login = api('/api/auth/login', 'POST', {'username': 'admin', 'password': changed_password})
                        if code == 200:
                            token = login['token']
                            code, network = api('/api/network', token=token)
                    pending = network.get('pending') or {}
                    last_observation = {'http_status': code, 'pending': pending,
                                        'error': str(network.get('error', ''))[:300]}
                    if code == 200 and pending.get('id') == staged['commit_id'] and pending.get('phase') == 'applied':
                        code, confirmed = api('/api/network/confirm', 'POST', {'id': staged['commit_id']}, token)
                        check(code == 200 and confirmed.get('confirmed') is True,
                              'Reachable persistent topology is confirmed before its rollback deadline')
                        return network
                except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as error:
                    last_observation = {'error': str(error)[:300], 'type': type(error).__name__}
                time.sleep(.5)
            topology_stage_observations.append({'commit_id': staged['commit_id'], 'last_observation': last_observation})
            topology_diagnostic_requested = True
            raise RuntimeError('Persistent topology did not apply within its bounded confirmation window')

        code, network = api('/api/network', token=token)
        check(code == 200, 'Installed appliance exposes current interface configuration')
        config = copy.deepcopy(network['config'])
        lan = next(i for i in config['interfaces'] if i['role'] == 'lan')
        lan_id = lan['id']
        # The bridge has a stable generated MAC, so make the already observed
        # lease address explicit before migration instead of guessing a new lease.
        lan.update(ipv4_mode='static', addresses=['192.168.0.240/24'], fallback_address=None, dhcp_server=False)
        network = stage(config)
        config = copy.deepcopy(network['config'])
        lan = next(i for i in config['interfaces'] if i['id'] == lan_id)
        bridge = copy.deepcopy(lan)
        bridge.update(id='bridge-persist', mac='', kind='bridge', name='br-persist', label='Persistent bridge',
                      members=[lan_id], parent=None, vlan_id=None, stp=True)
        lan.update(ipv4_mode='disabled', addresses=[], fallback_address=None, dhcp_server=False)
        config['management']['interfaces'] = ['bridge-persist' if i == lan_id else i for i in config['management']['interfaces']]
        config['interfaces'].append(bridge)
        config['interfaces'].append({'id': 'vlan-persist', 'mac': '', 'kind': 'vlan', 'name': 'vlan37',
            'label': 'Persistent VLAN', 'parent': 'bridge-persist', 'vlan_id': 37, 'members': [], 'stp': True,
            'role': 'lan', 'enabled': True, 'mtu': 1500, 'ipv4_mode': 'static',
            'addresses': ['192.168.37.1/24'], 'fallback_address': None, 'dhcp_server': False})
        if args.verify_core:
            bridge['bridge_vlan'] = {'ports': [{'interface_id': lan_id, 'mode': 'hybrid', 'pvid': 1, 'tagged': [37]}],
                                     'router': {'pvid': 1, 'tagged': [37]}}
            config['routes'] = [
                {'id': 'persist4', 'enabled': True, 'destination': '10.77.0.0/16', 'interface_id': 'bridge-persist',
                 'gateway': None, 'metric': 150, 'kind': 'unicast'},
                {'id': 'persist6', 'enabled': True, 'destination': '2001:db8:77::/48', 'interface_id': None,
                 'gateway': None, 'metric': 150, 'kind': 'blackhole'}]
        stage(config)
        if args.verify_extensions:
            token = provision_extensions(api, token)
        if args.verify_core:
            code, services = api('/api/services', token=token)
            check(code == 200, 'Installed service configuration is available before core persistence setup')
            services['dns']['client_enabled'] = True
            services['dns']['txt_records'] = [{'name': 'persistent.home.arpa', 'text': 'core05-persisted'}]
            stage(None, {'expected_revision': services['policy_revision'], 'dns': services['dns'],
                         'dhcp': services['dhcp'], 'dhcp_reservations': services['dhcp_reservations']})
        verify_topology(api, token, 'initial ISO installation')
        if args.verify_extensions:
            verify_extensions(api, token, 'controlled network service restart')

    def provision_password(port, _fallback):
        api = api_client(port)
        code, result = api('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
        check_credential(code == 200 and result.get('username') == 'admin' and result.get('default_password') is True,
              'Unattended installed appliance accepts the requested admin/aegis web login', 'aegis', api,
              result.get('token') if code == 200 else None)
        token = result['token']
        verify_persistence(api, token, 'live_media')
        code, result = api('/api/auth/password', 'POST',
                           {'current_password': 'aegis', 'new_password': changed_password}, token)
        credential_observations[-1]['checkpoint'] = 'initial_shared_password_change'
        credential_observations[-1]['visible_local_login_reached_before_api'] = True
        check_credential(code == 200 and result.get('changed') is True,
              'Administrator changes the shared password through authenticated HTTPS',
              changed_password if code == 200 else 'aegis', api, token)
        code, _ = api('/api/status', token=token)
        check_credential(code == 401, 'Password change revokes the previous web session', changed_password, api, token)
        code, result = api('/api/auth/login', 'POST', {'username': 'admin', 'password': changed_password})
        check_credential(code == 200 and result.get('default_password') is False,
              'Changed administrator password authenticates before the cold boot', changed_password, api,
              result.get('token') if code == 200 else None)
        if args.verify_topology:
            provision_topology(port)

    def verify_password(port, _fallback, expected_source='installed_disk'):
        api = api_client(port)
        code, _ = api('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
        check_credential(code == 401, 'Cold boot does not restore the factory password after it was changed', changed_password, api)
        code, result = api('/api/auth/login', 'POST', {'username': 'admin', 'password': changed_password})
        check_credential(code == 200 and result.get('default_password') is False,
              'Changed administrator password authenticates after ' +
              ('a full disk-only boot' if expected_source == 'installed_disk' else 'same-version optical state reuse'),
              changed_password, api, result.get('token') if code == 200 else None)
        verify_persistence(api, result['token'], expected_source)
        if args.verify_topology:
            verify_topology(api, result['token'], expected_source)
        if args.verify_extensions:
            verify_extensions(api, result['token'], expected_source)

    def verify_live_saved(port, _fallback):
        api = api_client(port)
        code, login = api('/api/auth/login', 'POST', {'username':'admin','password':changed_password})
        check(code == 200, 'Saved administrator credential works in the live session')
        code, view = api('/api/system/installation', token=login['token'])
        check(code == 200 and view['installer']['status'] == 'live_saved'
              and view['state']['persistent'] is False and view['state']['filesystem'] == 'overlay',
              'Live uses a volatile overlay with saved settings')

    def verify_ambiguous_live(port, _fallback):
        api = api_client(port)
        code, login = api('/api/auth/login', 'POST', {'username':'admin','password':'aegis'})
        check(code == 200, 'Ambiguous Live session uses defaults')
        code, view = api('/api/system/installation', token=login['token'])
        check(code == 200 and view['state']['persistent'] is False
              and view['installer']['status'] == 'live_incompatible_installation',
              'Ambiguous Live session reports unavailable configuration')

    failure = None
    failure_type = None
    try:
        with tempfile.TemporaryDirectory(prefix='aegis-install-check-') as directory:
            temp = Path(directory)
            if args.verify_ssh:
                ssh_key_directory = temp / 'ssh-client'
                ssh_key_directory.mkdir(mode=0o700)
                subprocess.run(ssh_prefix + [str(ssh_keygen), '-q', '-t', 'ed25519',
                                '-N', '', '-C', 'aegis-disposable-install-fixture',
                                '-f', str(ssh_key_directory / 'client-key')],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=20, check=True, env=ssh_environment)
                (ssh_key_directory / 'client-key').chmod(0o600)
                ssh_client_public_key = (ssh_key_directory / 'client-key.pub').read_text().strip()
                if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2} aegis-disposable-install-fixture',
                                    ssh_client_public_key):
                    raise RuntimeError('Pinned client tool did not generate the expected ordinary public key')
            disk = temp / 'install.raw'
            protected = temp / 'existing-data.raw'
            sparse(disk, disk_size)
            sparse(protected, disk_size)
            with protected.open('r+b') as stream:
                stream.seek(400 * 1024 * 1024)
                stream.write(b'AEGIS TEST: EXISTING RAW DATA MUST SURVIVE')
            protected_hash = sha(protected)
            if args.preserve_from_iso:
                def observation(status, slot=None, password=None):
                    def verify(port, _fallback):
                        api = api_client(port)
                        code, result = api('/api/auth/login', 'POST', {
                            'username':'admin', 'password':password or legacy_password})
                        check(code == 200, 'Expected administrator credential works after ' + status)
                        token = result['token']
                        code, view = api('/api/system/installation', token=token)
                        check(code == 200 and view['installer']['status'] == status,
                              'Observed requested installer result ' + status)
                        check(view['state']['persistent'] == (status in ('existing','installed')),
                              'Observed correct state persistence for ' + status)
                        check(view['immutable_root']['verified_at_boot'] is True
                              and view['immutable_root']['payload_sha256'] == sha(args.rootfs),
                              'Booted the root payload from the exact candidate ISO')
                        if slot:
                            check(view['boot']['running_slot'] == slot, 'Disk boot selected OS slot ' + slot)
                        if status == 'installed':
                            code, _ = api('/api/auth/login', 'POST', {'username':'admin','password':legacy_password})
                            check(code == 401, 'Clean installation removed the previous administrator credential')
                    return verify

                def regions():
                    # Cover GPT/EFI/BIOS and the complete state partition through backup GPT.
                    with disk.open('rb') as stream:
                        prefix = hashlib.sha256(stream.read(137216 * 512)).hexdigest()
                        stream.seek(2234368 * 512)
                        h = hashlib.sha256()
                        for block in iter(lambda: stream.read(4*1024**2), b''):
                            h.update(block)
                        return prefix, h.hexdigest()

                boot([disk], 'login:', temp, media=frozen_paths['prior_iso'], consent='blank',
                     on_ready=provision_legacy, shutdown_password=legacy_password)
                baseline = sha(disk)
                boot([disk], 'login:', temp, on_ready=observation('live_saved'))
                check(sha(disk) == baseline, 'Live with saved credentials preserved the entire disk')
                for verb, slot in [('UPGRADE','b'), ('REINSTALL','a')]:
                    before = regions()
                    boot([disk], 'login:', temp, consent=verb, on_ready=observation('os_replaced'))
                    check(regions() == before, verb + ' preserved partitions, firmware and every state byte')
                    boot([disk], 'login:', temp, cd=False, on_ready=observation('existing', slot),
                         shutdown_password=legacy_password)
                boot([disk,protected], 'login:', temp, consent=True, on_ready=observation('installed', password='aegis'))
                check(sha(protected) == protected_hash, 'Clean install preserved the separate data disk')
                raise InitialDiagnosticComplete()
            if args.m27_consent:
                def verify_live(port, _fallback):
                    api = api_client(port)
                    code, login = api('/api/auth/login', 'POST', {'username':'admin','password':'aegis'})
                    check(code == 200, 'Live boot permits management after decline')
                    code, view = api('/api/system/installation', token=login['token'])
                    check(code == 200 and view['state']['persistent'] is False
                          and view['installer']['status'] == 'live_data_preserved',
                          'Decline reaches fresh RAM settings and reports preservation')
                boot([disk], 'Installation complete.', temp, consent='blank', on_ready=provision_password)
                for _ in range(2):
                    boot([disk], 'Existing AEGIS installation reused', temp, cd=False, on_ready=verify_password, shutdown_password=changed_password)
                for label in ('dos','gpt'):
                    # Every writable target is a new regular file under this temporary directory.
                    assert disk.is_file() and disk.parent == temp
                    with disk.open('wb') as stream: stream.truncate(disk_size)
                    subprocess.run(['sfdisk','--no-reread','--no-tell-kernel',str(disk)],
                        input=f'label: {label}\nstart=2048, size=8192\n', text=True, check=True, capture_output=True)
                    with disk.open('r+b') as stream:
                        stream.seek(2048*512)
                        stream.write(b'AEGIS M27 user partition preservation fixture')
                    before = sha(disk)
                    boot([disk,protected], 'login:', temp, consent=False, on_ready=verify_live)
                    disk_checks.append(dict(layout=label,decision='decline',target_sha256=before,protected_sha256=protected_hash))
                    check(sha(disk)==before and sha(protected)==protected_hash,
                          f'{label} decline preserves both complete disk hashes')
                    boot([disk,protected], 'Installation complete.', temp, consent=True, on_ready=provision_password)
                    for reboot in range(2):
                        boot([disk,protected], 'Existing AEGIS installation reused', temp, cd=False, on_ready=verify_password, shutdown_password=changed_password)
                        check(sha(protected)==protected_hash, f'{label} install preserves the other disk through boot {reboot+1}')
                    before=sha(disk)
                    boot([disk,protected], 'login:', temp, consent=False, on_ready=verify_live_saved)
                    check(sha(disk)==before and sha(protected)==protected_hash,
                          'Declining reinstallation of AEGIS leaves both disks unchanged')
                    disk_checks.append(dict(layout=label,decision='decline_reinstall',target_sha256=before,
                                            protected_sha256=protected_hash))
                if args.power_cuts:
                    for index, stage in enumerate(cut_markers):
                        with disk.open('wb') as stream:
                            stream.truncate(disk_size)
                            stream.seek(2048*512)
                            stream.write(b'AEGIS existing data for interrupted installation')
                        boot([disk,protected],stage,temp,consent=True,cut_at=index)
                        interrupted = sha(disk)
                        boot([disk,protected],'login:',temp,consent=False,on_ready=verify_live)
                        check(sha(disk)==interrupted and sha(protected)==protected_hash,
                              'Declining recovery preserves both disks after '+stage)
                        disk_checks.append(dict(phase=stage,target_sha256=interrupted,protected_sha256=protected_hash))
                raise InitialDiagnosticComplete()
            boot([disk], 'Installation complete.', temp, consent='blank',
                 on_ready=provision_password if args.verify_state else None)
            check(True, 'Selected Install entry installs automatically to its single entirely blank disk')
            check(sha(protected) == protected_hash, 'Nonzero raw data far beyond the partition table is preserved byte-for-byte')
            if args.initial_topology_only or args.initial_credentials_only:
                raise InitialDiagnosticComplete()
            bootfs = temp / 'boot.inspect'
            statefs = temp / 'state.inspect'
            partition(disk, 2, bootfs)
            partition(disk, 3, statefs)
            config = read_file(bootfs, '/grub/grub.cfg')
            check('aegis.installed=1' in config and 'console=tty0' in config and 'ttyS' not in config,
                  'Installed bootloader selects unattended disk boot and VGA console')
            record = json.loads(read_file(statefs, '/installation.json'))
            check(record['complete'] is True, 'Persistent state contains a committed installation record')
            check(record['initramfs_sha256'] == sha(initramfs),
                  'Installed boot payload identity matches the tested ISO initramfs')
            if args.rootfs:
                copied_root = temp / 'installed-rootfs.squashfs'
                subprocess.run([str(tool / 'usr/sbin/debugfs'), '-R',
                                'dump /slots/a/rootfs.squashfs ' + str(copied_root), str(bootfs)],
                               env=env, text=True, capture_output=True, check=True)
                check(copied_root.is_file() and sha(copied_root) == sha(args.rootfs),
                      'Installed slot contains the exact verified immutable root payload')
                copied_root.unlink()
            state_record = dict(record)
            if args.verify_state:
                credential = read_file(statefs, '/controller/console-password.hash')
                controller = json.loads(read_file(statefs, '/controller/state.json'))
                network = json.loads(read_file(statefs, '/controller/network.json'))
                check(credential.startswith('$6$') and 'policy' in controller,
                      'Automatic startup provisions administrator credentials and controller state on the installed disk')
            boot([disk, protected], 'Existing AEGIS installation reused', temp, cd=False,
                 on_ready=verify_password if args.verify_state else None,
                 shutdown_password=changed_password if args.verify_state else None)
            check(True, 'Installed disk boots through ' + args.firmware.upper() + ' without an attached ISO and reuses persistent state')
            check(sha(protected) == protected_hash, 'Existing data disk remains unchanged after disk-only boot')
            partition(disk, 3, statefs)
            check(json.loads(read_file(statefs, '/installation.json')) == state_record,
                  'Committed installation identity survives a full disk-only boot')
            if args.verify_state:
                check(read_file(statefs, '/controller/console-password.hash') == credential,
                      'Administrator credential hash survives a full disk-only reboot unchanged')
                after = json.loads(read_file(statefs, '/controller/state.json'))
                check(after['policy']['hostname'] == controller['policy']['hostname'],
                      'Persisted controller configuration is present after disk-only reboot')
                check(json.loads(read_file(statefs, '/controller/network.json'))['config'] == network['config'],
                      'All saved interface names, roles, addressing and management settings survive the full boot')
                before_live = sha(disk)
                boot([disk, protected], 'login:', temp, on_ready=verify_live_saved)
                check(sha(disk) == before_live, 'Saved-configuration live boot leaves the entire disk unchanged')
                check(True, 'Matching-release ISO reuses saved state and credentials instead of falling back to fresh RAM')
                duplicate = temp / 'duplicate-installed.raw'
                sparse_copy(disk, duplicate)
                installed_hash = sha(disk)
                boot([disk, duplicate], 'login:', temp, on_ready=verify_ambiguous_live)
                check(sha(disk) == installed_hash and sha(duplicate) == installed_hash,
                      'Ambiguous existing state does not reset administrator credentials or write either disk')
            first = temp / 'ambiguous-first.raw'
            second = temp / 'ambiguous-second.raw'
            sparse(first, disk_size)
            sparse(second, disk_size)
            empty_hash = sha(first)
            boot([first, second], 'login:', temp)
            check(sha(first) == empty_hash and sha(second) == empty_hash,
                  'Two blank disks cause no prompt and no disk writes')
            if legacy_iso is not None:
                legacy_disk = temp / 'legacy-installed.raw'
                sparse(legacy_disk, disk_size)
                boot([legacy_disk], 'Installation complete.', temp, on_ready=provision_legacy, media=legacy_iso)
                original_disk_hash = sha(legacy_disk)
                boot([legacy_disk], 'login:', temp,
                     on_ready=verify_isolated_media)
                check(sha(legacy_disk) == original_disk_hash,
                      'Every byte of the older disk is preserved across newer-media login, service restart and password change')
                boot([legacy_disk], 'Existing AEGIS installation reused', temp, cd=False,
                     on_ready=verify_legacy_return)
    except InitialDiagnosticComplete:
        pass
    except Exception as exc:
        failure = str(exc)
        failure_type = type(exc).__name__
    inputs_unchanged = input_hashes == {name: sha(path) for name, path in frozen_paths.items()}
    if not inputs_unchanged and failure is None:
        failure = 'A frozen installer qualification input changed during this run'
        failure_type = 'RuntimeError'
    report = {'iso_sha256': sha(iso), 'iso_file': iso.name, 'initramfs_sha256': sha(initramfs),
              'harness_sha256': harness_sha256, 'passed': len(results), 'failure': failure,
              'input_sha256': input_hashes, 'inputs_unchanged': inputs_unchanged,
              'failure_type': failure_type, 'failure_phase': phase if failure else None,
              'checks': results, 'serial_device': False, 'startup_keyboard_input': bool(args.preserve_from_iso) or args.m27_consent,
              'keyboard_input': bool(args.preserve_from_iso) or args.m27_consent or failure_diagnostic_keyboard,
              'failure_console_diagnostics': failure_diagnostic_keyboard,
              'disk_size_bytes': disk_size,
              'diagnostic_only': args.initial_topology_only or args.initial_credentials_only,
              'qualification_complete': not (args.initial_topology_only or args.initial_credentials_only) and failure is None,
              'administrator_state_full_boot_checked': args.verify_state and not (args.initial_topology_only or args.initial_credentials_only) and failure is None,
              'initial_credentials_checkpoint_checked': args.verify_state and any(
                  row['test'] == 'Changed administrator password authenticates before the cold boot' for row in results),
              'installation_api_checked': args.verify_state and failure is None,
              'persistence_observations': persistence_observations,
              'credential_observations': credential_observations,
              'credential_failure_console_observations': credential_console_observations,
              'topology_full_boot_checked': args.verify_topology and not args.initial_topology_only and failure is None,
              'core_full_boot_checked': args.verify_core and not args.initial_topology_only and failure is None,
              'extensions_full_boot_checked': args.verify_extensions and not args.initial_topology_only and failure is None,
              'extension_observations': extension_observations,
              'ssh_full_boot_checked': args.verify_ssh and not args.initial_topology_only and failure is None,
              'ssh_observations': ssh_observations,
              'geo_upload_observation': geo_upload_observation,
              'topology_observations': topology_observations,
              'topology_stage_failure_observations': topology_stage_observations,
              'legacy_iso_sha256': sha(legacy_iso) if legacy_iso is not None else None,
              'legacy_storage_preservation_checked': legacy_iso is not None and failure is None,
              'legacy_media_observations': legacy_observations,
              'firmware': args.firmware,
              'emulator': {'accelerator': 'tcg', 'virtual_cpus': args.vcpus,
                           'thread_mode': 'single' if args.vcpus == 1 else 'default',
                           'cpu_model': 'max', 'memory_mib': args.memory_mib},
              'm38_preservation_matrix': bool(args.preserve_from_iso) and failure is None,
              'm27_consent_matrix': args.m27_consent,
              'm27_power_cut_requested': args.power_cuts, 'm27_disk_checks': disk_checks,
              'scope': args.firmware.upper() + ' appliance; disposable QEMU virtio disks only; no host device or mount'
                       + ('; initial-topology diagnostic only, no disk-only/UEFI/full-matrix qualification' if args.initial_topology_only else '')
                       + ('; initial-credentials diagnostic only, no topology/disk-only/UEFI/full-matrix qualification' if args.initial_credentials_only else ''),
              'temporary_disks_and_screenshots_removed': True,
              'journal_replayed_on_private_inspection_copy': inspection_copy_recovered}
    (output / ('installer-' + args.firmware + '-results.json')).write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': len(results), 'failure': failure, 'iso_sha256': report['iso_sha256']}))
    if failure:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
