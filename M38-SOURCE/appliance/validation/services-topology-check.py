#!/usr/bin/env python3
"""Exercise 0.4 service transactions and native bridge/VLAN support in QEMU.

The exact product ISO boots normally with two restricted user-network NICs, no
serial port and no writable disk. Configuration changes use authenticated HTTPS.
Separate read-only diagnostic media is mounted after VGA login. One temporary
client peer checks UDP DNS through the API-created product bridge and is removed
before rollback. The broader packet suite runs in an empty guest network
namespace. No host networking is changed.
"""
import argparse
import base64
import copy
import datetime
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
LAN = '192.168.77.10'
WAN = '10.0.2.15'
# Reviewed product identities from the frozen image bases. The source product
# applet differs from the separately mounted diagnostic BusyBox.
PRODUCT_BUSYBOX_SHA256 = {
    'engineering': '7ae95c260622412ceba6eb9f45d68f616cdc091a1d71d6c0a08b5875bb2c31dd',
    'source': '6865dcd04588dd9798c07dd02341137660da005d764a9151f45816048bfa081f',
}
# The applet has a one-second deadline. Allow two additional seconds for the
# namespace process launch and serialized TCG scheduling, rejecting a stalled
# completion without treating this diagnostic as a latency benchmark.
ARP_C1_COMPLETION_ALLOWANCE_SECONDS = 3.0


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helpers = load('aegis_m04_boot', HERE / 'boot-check.py')
origin = load('aegis_m04_console', HERE / 'origin-boot-check.py')
automatic = load('aegis_m04_network', HERE / 'automatic-network-check.py')
arp = load('aegis_m04_arp', HERE / 'arp-observations.py')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def wait_for(callback, label, timeout=100):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            result = callback()
            if result:
                return result
        except (OSError, ValueError, RuntimeError, http.client.HTTPException) as error:
            last = str(error)
        time.sleep(.5)
    raise RuntimeError('Timed out: ' + label + ('; ' + last if last else ''))


def startup_budget(transaction):
    """Recognize the bounded live-start contract without treating it as confirmation."""
    if transaction.get('confirmation_starts_when_ready') is not True:
        return 100
    if (transaction.get('startup_budget_seconds') != 300
            or transaction.get('confirm_within_seconds') != 120
            or transaction.get('live_apply') is not True):
        raise RuntimeError('Unexpected live startup/confirmation contract')
    return 310


def bind_applied_transaction(transaction, network, staged_at, ready_observed_at):
    """Pin the first applied deadline; later observations cannot renew it."""
    startup_budget(transaction)
    pending = network.get('pending') or {}
    deadline = pending.get('deadline')
    if (pending.get('id') != transaction.get('commit_id')
            or pending.get('phase') != 'applied'
            or type(deadline) is not int or deadline <= 0):
        raise RuntimeError('Applied transaction identity or deadline is invalid')
    modern = transaction.get('confirmation_starts_when_ready') is True
    if not modern and deadline != transaction.get('deadline'):
        raise RuntimeError('Legacy transaction changed its confirmation deadline')
    transaction['_host_staged_at'] = staged_at
    transaction['_host_ready_observed_at'] = ready_observed_at
    transaction['_host_confirmation_started_at'] = ready_observed_at if modern else staged_at
    transaction['_applied_deadline'] = deadline


def confirmation_window(transaction, pending, now):
    """Return remaining host allowance only for the exact pinned applied receipt."""
    same = (pending.get('id') == transaction.get('commit_id')
            and pending.get('phase') == 'applied'
            and pending.get('deadline') == transaction.get('_applied_deadline'))
    remaining = transaction['confirm_within_seconds'] - (
        now - transaction['_host_confirmation_started_at'])
    return same, remaining


def dns_a_tcp(port, name):
    transaction = secrets.randbelow(65536)
    question = b''.join(bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\0'
    packet = struct.pack('!HHHHHH', transaction, 0x0100, 1, 0, 0, 0) + question + struct.pack('!HH', 1, 1)
    with socket.create_connection(('127.0.0.1', port), timeout=5) as stream:
        stream.sendall(struct.pack('!H', len(packet)) + packet)

        def exact(length):
            value = bytearray()
            while len(value) < length:
                chunk = stream.recv(length - len(value))
                if not chunk:
                    raise RuntimeError('Truncated DNS/TCP frame')
                value.extend(chunk)
            return bytes(value)

        size = struct.unpack('!H', exact(2))[0]
        if not 12 <= size <= 4096:
            raise RuntimeError('DNS/TCP frame exceeds its bounds')
        data = exact(size)
    if len(data) < 12:
        raise RuntimeError('Short DNS reply')
    identity, flags, questions, answers, _, _ = struct.unpack_from('!HHHHHH', data)
    if identity != transaction or not flags & 0x8000 or flags & 15 or questions != 1:
        raise RuntimeError('Invalid DNS reply header')

    def skip_name(offset):
        for _ in range(128):
            if offset >= len(data):
                break
            length = data[offset]
            if length == 0:
                return offset + 1
            if length & 0xc0 == 0xc0 and offset + 1 < len(data):
                return offset + 2
            if length > 63 or offset + length + 1 > len(data):
                break
            offset += length + 1
        raise RuntimeError('Invalid bounded DNS name')

    offset = skip_name(12) + 4
    result = []
    for _ in range(min(answers, 32)):
        offset = skip_name(offset)
        if offset + 10 > len(data):
            raise RuntimeError('Truncated DNS answer')
        kind, klass, ttl, length = struct.unpack_from('!HHIH', data, offset)
        offset += 10
        if offset + length > len(data):
            raise RuntimeError('Truncated DNS payload')
        if kind == 1 and klass == 1 and length == 4:
            result.append({'address': socket.inet_ntoa(data[offset:offset + 4]), 'ttl': ttl})
        offset += length
    return result


def diagnostic_get(port, path):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        connection.request('GET', path)
        response = connection.getresponse()
        data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise RuntimeError('Diagnostic response exceeds its size bound')
        return response.status, data
    finally:
        connection.close()


def appliance_resolver_target(policy):
    """Select only a generated name with one address on the managed LAN."""
    dns = policy.get('dns', {})
    name = policy.get('hostname', '') + '.' + dns.get('local_domain', '')
    interface = policy.get('management', {}).get('interface', '')
    if not (dns.get('enabled') and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', name)
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', interface)):
        return None
    records = {r.get('address') for r in dns.get('local_records', [])
               if r.get('name', '').lower().rstrip('.') == name.lower()}
    owners = [i for i in policy.get('interfaces', []) if i.get('name') == interface
              and i.get('zone') == 'lan' and any(a.partition('/')[0] == LAN for a in i.get('addresses', []))]
    if records != {LAN} or len(owners) != 1:
        return None
    return {'name': name, 'address': LAN, 'interface': interface}


def source_resolver_commands(target):
    """Keep each interactive command below the source shell's observed limit.

    The old 1168-character framed line was visibly truncated at character 1022.
    Each command here is at most 800 ASCII characters before the existing
    87-character observation wrapper, including its terminating newline.
    The offline regression measures the actual emitted wrapper as well.
    """
    name, interface = shlex.quote(target['name']), shlex.quote(target['interface'])
    identity = "resolver_hash=$(/run/m04-media/busybox sha256sum /bin/busybox | cut -d ' ' -f 1); "
    identity += "resolver_hosts=0; [ -r /etc/hosts ] && /bin/busybox awk -v name=" + name
    identity += " 'BEGIN {name=tolower(name)} {sub(/#.*/, \"\"); for(i=2;i<=NF;i++){n=tolower($i);sub(/[.]$/,\"\",n);if(n==name)found=1}} END {exit found ? 1 : 0}' /etc/hosts && resolver_hosts=1; "
    identity += "printf 'binary=%s;hosts_absent=%s;resolv_readable=' \"$resolver_hash\" \"$resolver_hosts\"; "
    identity += "if [ -r /etc/resolv.conf ]; then printf '1;'; else printf '0;'; fi"
    ownership = "resolver_owner=0; ip -o -4 address show dev " + interface
    ownership += " | /bin/busybox awk -v want=" + shlex.quote(LAN)
    ownership += " '{split($4,a,\"/\");if(a[1]==want)found=1} END {exit !found}' && resolver_owner=1; "
    ownership += "printf 'address_owned=%s;' \"$resolver_owner\""
    query = "if [ \"$resolver_hosts$resolver_owner\" = 11 ] && [ \"$resolver_hash\" = " + PRODUCT_BUSYBOX_SHA256['source'] + " ]; then "
    query += "resolver_text=$(/run/m04-media/busybox timeout -s KILL 8 /bin/busybox ping -n -c 1 -W 1 " + name + " 2>&1); "
    query += "printf 'probe_executed=1;exit=%s;output=' \"$?\"; printf '%s' \"$resolver_text\" | /run/m04-media/busybox head -c 640 | /run/m04-media/busybox base64; "
    query += "printf ';'; else printf 'probe_executed=0;'; fi"
    commands = (identity, ownership, query)
    if any(not command.isascii() or len(command) > 800 for command in commands):
        raise RuntimeError('Source resolver command exceeds its interactive input bound')
    return commands


def source_resolver_guards_pass(observed):
    return (observed.get('hosts_absent') == '1' and observed.get('address_owned') == '1'
            and observed.get('binary') == PRODUCT_BUSYBOX_SHA256['source'])


def observe_source_resolver(vga, target):
    """Observe prerequisites first; never emit the query when they fail."""
    if target is None:
        return {}, 0.0
    identity, ownership, query = source_resolver_commands(target)
    started = time.monotonic()
    observed = origin.framed_probe(vga, identity, timeout=25)
    observed.update(origin.framed_probe(vga, ownership, timeout=25))
    if source_resolver_guards_pass(observed):
        # The guest repeats the same guards before invoking its shipped applet.
        observed.update(origin.framed_probe(vga, query, timeout=25))
    return observed, round(time.monotonic() - started, 3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--iso', type=Path, required=True)
    parser.add_argument('--controller', type=Path, required=True)
    parser.add_argument('--services-probe', type=Path, required=True)
    parser.add_argument('--dns-query-probe', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--label', choices=['engineering', 'source'], required=True)
    parser.add_argument('--expected-version', default='0.5.0')
    parser.add_argument('--core', action='store_true', help='Include 0.5 core routes, bridge admission and independent DNS qualification')
    parser.add_argument('--core-services-probe', type=Path)
    parser.add_argument('--vcpus', type=int, choices=[1, 2], default=2,
                        help='One vCPU selects explicit single-thread TCG; two preserves the historical emulator default')
    parser.add_argument('--memory-mib', type=int, choices=[768, 2048, 4096, 6144], default=768,
                        help='Explicit recorded guest memory; 768 preserves the frozen legacy default')
    args = parser.parse_args()
    tools, iso, controller, probe, dns_probe = (p.resolve() for p in
        (args.tool_root, args.iso, args.controller, args.services_probe, args.dns_query_probe))
    fixture_sources = {
        'busybox': tools / 'usr/bin/busybox',
        'services-probe': probe,
        'services-m04-selftest.sh': HERE / 'services-m04-selftest.sh',
        'dns-query-probe': dns_probe,
        'product-dns-peer.sh': HERE / 'product-dns-peer.sh',
        'core-cli-composite-generation.json': HERE / 'fixtures/core-cli-composite/GENERATION.json',
    }
    for suffix in ['json', 'nft', 'dnsmasq.conf', 'actions.json']:
        name = '07-services-protocols.' + suffix
        fixture_sources['fixtures/' + name] = (HERE / 'fixtures/core-cli-composite/ipv4' / name
            if suffix == 'nft' else ROOT / 'tests/policy-fixtures' / name)
    if args.core:
        if args.core_services_probe is None:
            parser.error('--core requires --core-services-probe')
        fixture_sources.update({'core-services-probe': args.core_services_probe.resolve(),
            'core-m05-network-selftest.sh': HERE / 'core-m05-network-selftest.sh',
            'core-m05-services-selftest.sh': HERE / 'core-m05-services-selftest.sh',
            'core-m05-inspection-selftest.sh': HERE / 'core-m05-inspection-selftest.sh'})
        for name in ['dns-advanced.json', 'dns-client-only.json', 'dns-lan-only.json', 'dns-disabled.json']:
            fixture_sources['fixtures/' + name] = ROOT / 'tests/policy-fixtures' / name
        for family in ['ipv4', 'ipv6']:
            directory = 'inspection4' if family == 'ipv4' else 'inspection6'
            for name in ['01-default', '03-features-ips-closed', '04-features-ips-bypass']:
                for suffix in ['json', 'nft']:
                    filename = name + '.' + suffix
                    if suffix == 'nft':
                        source = HERE / 'fixtures/core-cli-composite' / family / filename
                    else:
                        source = ((ROOT / 'tests/policy-fixtures') if family == 'ipv4'
                                  else (HERE / 'fixtures/inspection-ipv6')) / filename
                    fixture_sources[directory + '/' + filename] = source
    frozen = {'iso': iso, 'controller': controller, 'harness': Path(__file__).resolve(),
              'vga_helpers': HERE / 'boot-check.py', 'console_helpers': HERE / 'origin-boot-check.py',
              'network_helpers': HERE / 'automatic-network-check.py',
              'arp_headers_helper': HERE / 'arp-observations.py',
              'services_probe_source': HERE / 'services-probe.rs', **fixture_sources}
    frozen['dns_query_probe_source'] = HERE / 'dns-query-probe.rs'
    if args.core:
        frozen['core_services_probe_source'] = HERE / 'core-m05-services-probe.rs'
    before = {name: sha(path) for name, path in frozen.items()}
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    output = args.output_dir.resolve() / (args.label + '-' + stamp + '-' + secrets.token_hex(3))
    output.mkdir(parents=True, exist_ok=False)
    # Raw traffic remains a private local diagnostic artifact. Public evidence
    # contains only bounded Ethernet/ARP headers and packet-order observations.
    pcap_path = output / 'private-lan.pcap'
    pcap_path.touch(mode=0o600, exist_ok=False)
    report = {'schema_version': 1, 'profile': args.label, 'inputs': before, 'checks': [], 'observations': {},
              'core_checks_enabled': args.core, 'expected_version': args.expected_version,
              'serial_device': False, 'writable_disk': False, 'startup_keyboard_input': False,
              'host_network_changes': False, 'failure': None, 'phase': 'initialization',
              'suricata_nfqueue_exercised': False, 'logical_rename_exercised': False,
              'automatic_deadline_rollback_exercised': False,
              'topology_cold_boot_exercised': False,
              'external_product_dns_transport': 'tcp',
              'product_dhcp_physical_lan_wire_exercised': False,
              'isolated_namespace_native_fixture_passed': False,
              'product_dns_udp_bridge_exercised': False,
              'passive_lan_capture': {'raw_capture_public': False, 'guest_corrective_announcement': False,
                                      'comparison_clock': 'packet sequence; no cross-clock wall-time comparison'},
              'emulator': {'accelerator': 'tcg', 'virtual_cpus': args.vcpus,
                           'thread_mode': 'single' if args.vcpus == 1 else 'default',
                           'cpu_model': 'max', 'memory_mib': args.memory_mib},
              'host_forwarded_udp_qualified': False,
              'host_forwarded_udp_note': 'Earlier frozen-image diagnostics returned correct guest-local DNS but timed out through libslirp UDP forwarding; preserved separately as a transport limitation.'}
    os.environ.setdefault('OMP_THREAD_LIMIT', '1')

    def save():
        (output / 'services-topology-results.json').write_text(json.dumps(report, indent=2) + '\n')

    def phase(name):
        report['phase'] = name
        save()
        print('M04 PROGRESS: ' + name, flush=True)

    def check(ok, name):
        report['checks'].append({'test': name, 'result': 'PASS' if ok else 'FAIL'})
        print('M04 ' + ('PASS: ' if ok else 'FAIL: ') + name, flush=True)
        if not ok:
            raise RuntimeError(name)

    with tempfile.TemporaryDirectory(prefix='aegis-m04-guest-') as temporary:
        temporary = Path(temporary)
        fixtures = temporary / 'fixtures'
        fixtures.mkdir()
        for name, path in fixture_sources.items():
            target = fixtures / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            target.chmod(0o644 if name.startswith(('fixtures/', 'inspection6/')) else 0o755)
        diagnostic_iso = temporary / 'diagnostic.iso'
        env = dict(os.environ, LD_LIBRARY_PATH=str(tools / 'usr/lib/x86_64-linux-gnu'))
        subprocess.run([str(tools / 'usr/bin/xorriso'), '-as', 'mkisofs', '-quiet', '-R',
                        '-V', 'AEGIS_M04_TEST', '-o', str(diagnostic_iso), str(fixtures)],
                       env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        ports = []
        while len(ports) < 5:
            port = helpers.free_port()
            if port not in ports:
                ports.append(port)
        qmp_port, lan_port, wan_port, dns_port, diagnostic_port = ports
        command = [str(tools / 'usr/bin/qemu-system-x86_64'), '-L', str(tools / 'usr/share/qemu'),
                   '-bios', str(tools / 'usr/share/seabios/bios-256k.bin'), '-machine', 'pc', '-cpu', 'max',
                   '-accel', 'tcg,thread=single' if args.vcpus == 1 else 'tcg',
                   '-m', str(args.memory_mib), '-smp', str(args.vcpus), '-vga', 'none',
                   '-device', 'VGA,romfile=' + str(tools / 'usr/share/seabios/vgabios-stdvga.bin'),
                   '-display', 'none', '-serial', 'none', '-monitor', 'none', '-no-reboot', '-no-shutdown',
                   '-qmp', f'tcp:127.0.0.1:{qmp_port},server=on,wait=off', '-boot', 'd', '-cdrom', str(iso),
                   '-drive', f'file={diagnostic_iso},format=raw,media=cdrom,readonly=on,index=3',
                   '-netdev', f'user,id=wan,restrict=on,net=10.0.2.0/24,dhcpstart={WAN},hostfwd=tcp:127.0.0.1:{wan_port}-{WAN}:8443',
                   '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
                   '-netdev', f'user,id=lan,restrict=on,net=192.168.77.0/24,host=192.168.77.254,dhcpstart={LAN},hostfwd=tcp:127.0.0.1:{lan_port}-{LAN}:8443,hostfwd=tcp:127.0.0.1:{dns_port}-{LAN}:53,hostfwd=tcp:127.0.0.1:{diagnostic_port}-{LAN}:18081',
                   '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02',
                   '-object', 'filter-dump,id=arpobserve,netdev=lan,file=' + str(pcap_path)]
        process = qmp = vga = None
        native_started = False
        console_authenticated = False
        diagnostic_media_ready = False
        private_values = []
        try:
            phase('Booting default media without keyboard input')
            with (temporary / 'qemu.stderr').open('wb') as stderr:
                process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=stderr)
            qmp = helpers.Qmp(qmp_port, process)
            vga = helpers.Vga(qmp, temporary)
            vga.wait(lambda t: bool(re.search(r'login\s*:', t, re.I)), 'automatic VGA login', timeout=180)
            check(bool(re.search(r'login\s*:', vga.visible_ocr(), re.I)), 'Default boot visibly reaches local VGA login without a serial console')
            web = helpers.GuestHttps(lan_port, LAN)
            token = None

            def login():
                nonlocal token
                code, raw = web.request('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
                if code != 200:
                    raise RuntimeError('Administrator login returned ' + str(code))
                token = json.loads(raw)['token']
                private_values.append(token)

            def api(path, method='GET', body=None):
                nonlocal token
                if token is None:
                    login()
                code, raw = web.request(path, method, body, token)
                if code == 401:
                    login()
                    code, raw = web.request(path, method, body, token)
                data = json.loads(raw)
                if code != 200:
                    raise RuntimeError(path + ' returned ' + str(code) + ': ' + str(data)[:250])
                return data

            wait_for(lambda: api('/api/status'), 'automatic authenticated HTTPS')
            health_code, health = web.get('/healthz')
            check(health_code == 200 and json.loads(health)['version'] == args.expected_version, 'Frozen expected controller serves automatic LAN HTTPS')
            check(automatic.no_web(wan_port, WAN), 'Default WAN cannot establish a management TLS session')
            check(api('/api/system/installation')['state']['persistent'] is False, 'Diskless runtime reports nonpersistent storage')
            vga.type('admin\n')
            vga.wait(lambda t: 'Password:' in t, 'visible administrator password prompt', timeout=60, visible=True)
            # Let login finish disabling echo/flushing its terminal input before
            # sending credential keystrokes under concurrent CPU-emulated QEMU.
            time.sleep(.5)
            for character in 'aegis\n':
                vga.type(character)
                time.sleep(.06)
            # Tesseract can read '#' as '_' at this VGA font size; the raw VGA
            # character buffer contains the exact shell prompt. Executed frame
            # identity below remains the actual authentication/command proof.
            vga.wait(lambda t: 'aegis#' in t, 'authenticated administrator shell', timeout=90)
            console_authenticated = True
            observed = origin.framed_probe(vga, "printf 'binary='; sha256sum /usr/bin/aegis | cut -d ' ' -f 1; printf ';tty='; tty; printf ';'")
            check(observed.get('binary') == before['controller'] and observed.get('tty') == '/dev/tty1',
                  'Authenticated VGA shell observes the exact frozen controller executable')
            setup = 'mkdir -p /run/m04-media /run/m04; mount -t iso9660 -o ro,nodev,nosuid /dev/sr1 /run/m04-media && '
            setup += "printf 'AEGIS_M04_%s\\n' MEDIA_READY\n"
            vga.type(setup)
            vga.wait(lambda t: 'AEGIS_M04_MEDIA_READY' in t, 'authenticated read-only diagnostic media')
            diagnostic_media_ready = True

            def applied(expected_id):
                value = api('/api/network')
                pending = value.get('pending') or {}
                report['observations']['last_network_pending'] = value.get('pending')
                return value if pending.get('id') == expected_id and pending.get('phase') == 'applied' else None

            def stage_network(config, confirm=True):
                started = time.monotonic()
                result = api('/api/network', 'PUT', {'expected_revision': config['revision'], 'config': config})
                observed = wait_for(lambda: applied(result['commit_id']), 'native network configuration apply',
                                    timeout=startup_budget(result))
                bind_applied_transaction(result, observed, started, time.monotonic())
                if confirm:
                    check(api('/api/network/confirm', 'POST', {'id': result['commit_id']}).get('confirmed') is True,
                          'Reachable native network change is explicitly confirmed')
                return result, observed

            def stage_services(value, confirm=True):
                body = {key: value[key] for key in ['dns', 'dhcp', 'dhcp_reservations']}
                body['expected_revision'] = value['policy_revision']
                result = api('/api/services', 'PUT', body)
                if result.get('changed') is False:
                    check(not result.get('commit_id') and result.get('policy_revision') == value['policy_revision'],
                          'Unchanged service settings explicitly return without a transaction or restart')
                    return result
                wait_for(lambda: applied(result['commit_id']), 'native DNS/DHCP service restart',
                         timeout=startup_budget(result))
                if confirm:
                    check(api('/api/network/confirm', 'POST', {'id': result['commit_id']}).get('confirmed') is True,
                          'Reachable native service change is explicitly confirmed')
                return result

            def rollback():
                api('/api/network/rollback', 'POST', {})
                return wait_for(lambda: (value if (value := api('/api/network')).get('pending') is None else None),
                                'native network rollback')

            phase('Applying static management and custom DNS/DHCP through HTTPS')
            network = api('/api/network')
            config = copy.deepcopy(network['config'])
            lan = next(i for i in config['interfaces'] if i['role'] == 'lan')
            lan_id = lan['id']
            lan.update(ipv4_mode='static', addresses=[LAN + '/24'], fallback_address=None, dhcp_server=False)
            stage_network(config)
            services = api('/api/services')
            record_name = 'm04-runtime.' + services['dns']['local_domain']
            services['dns'].update(enabled=True, listen_mode='manual', listen_interfaces=['lan0'], cache_size=4096, local_ttl=60)
            services['dns']['local_records'].append({'name': record_name, 'address': '198.51.100.42'})
            pool = {'interface': 'lan0', 'start': '192.168.77.100', 'end': '192.168.77.120',
                    'lease_seconds': 7200, 'gateway': LAN, 'dns_servers': [LAN]}
            reservation = {'interface': 'lan0', 'mac': '02:11:22:33:44:55', 'address': '192.168.77.150', 'hostname': 'reserved-probe'}
            services['dhcp'] = [pool]
            services['dhcp_reservations'] = [reservation]
            stage_services(services)
            check(dns_a_tcp(dns_port, record_name) == [{'address': '198.51.100.42', 'ttl': 60}],
                  'API-configured LAN DNS record and TTL are served over actual external DNS/TCP')
            policy = api('/api/policy')
            if args.label == 'source':
                # A separately identified source-only observation. The earlier
                # engineering qualification remains bound to its old harness.
                target = appliance_resolver_target(policy)
                resolver = {'status': 'omitted', 'target': target,
                            'scope': 'source system libc resolver; appliance-owned LAN destination only',
                            'resolver_files_changed': False, 'service_settings_changed': False}
                report['observations']['source_system_resolver'] = resolver
                if target is None:
                    resolver['reason'] = 'Current policy does not establish a unique generated appliance FQDN on the managed LAN'
                    print('M04 OMITTED: source system resolver observation has no verified appliance-owned target', flush=True)
                else:
                    phase('Observing source system hostname resolution to its own LAN address')
                    observed, elapsed = observe_source_resolver(vga, target)
                    resolver.update(observed=observed, host_elapsed_seconds=elapsed,
                                    command_deadline_seconds=8, console_observation_deadline_seconds=25,
                                    console_observation_deadline_scope='per framed command, after keyboard input',
                                    host_elapsed_scope='prerequisite observations, keyboard input and query; not DNS latency',
                                    deadline_wrapper='/run/m04-media/busybox timeout; existing pinned diagnostic helper',
                                    expected_binary_sha256=PRODUCT_BUSYBOX_SHA256['source'])
                    if source_resolver_guards_pass(observed) and observed.get('probe_executed') == '1':
                        text = base64.b64decode(observed.get('output', ''), validate=True).decode(errors='replace')
                        resolver['output'] = helpers.sanitized(text, private_values)
                        resolver['observed'].pop('output', None)
                        answer = re.search(r'^PING\s+\S+\s+\(([0-9.]+)\)', text, re.M)
                        resolver['status'] = 'executed'
                        save()
                        check(observed.get('exit') == '0' and answer is not None and answer[1] == LAN,
                              'Source system resolver resolves its DNS-only appliance FQDN to the kernel-owned LAN address')
                    else:
                        resolver['reason'] = 'Console preconditions could not establish hosts-file exclusion, current LAN ownership, and the shipped BusyBox identity; no ping executed'
                        print('M04 OMITTED: source resolver probe did not satisfy its read-only console guards', flush=True)
                save()
            route = next(r for r in policy['rules'] if r['id'].startswith('auto-route-') and r['in_interface'] == 'lan0')
            route.update(enabled=False, log=True)
            nat = next(r for r in policy['nat'] if r['id'].startswith('auto-nat-') and r['source'] == '192.168.77.0/24')
            nat['enabled'] = False
            changed = api('/api/policy', 'PUT', {'expected_revision': policy['revision'], 'policy': policy})
            check(api('/api/policy/confirm', 'POST', {'id': changed['commit_id']}).get('confirmed') is True,
                  'Operator route/NAT disable preferences are committed before topology migration')

            phase('Applying a managed bridge and VLAN to actual kernel interfaces')
            config = copy.deepcopy(api('/api/network')['config'])
            lan = next(i for i in config['interfaces'] if i['id'] == lan_id)
            bridge = copy.deepcopy(lan)
            bridge.update(id='bridge-probe', mac='', kind='bridge', name='br-probe', label='Probe bridge',
                          members=[lan_id], parent=None, vlan_id=None, stp=True)
            lan.update(ipv4_mode='disabled', addresses=[], fallback_address=None, dhcp_server=False)
            config['management']['interfaces'] = ['bridge-probe' if i == lan_id else i for i in config['management']['interfaces']]
            config['interfaces'].append(bridge)
            config['interfaces'].append({'id': 'vlan-probe', 'mac': '', 'kind': 'vlan', 'name': 'vlan37',
                'label': 'Probe VLAN', 'parent': 'bridge-probe', 'vlan_id': 37, 'members': [], 'stp': True,
                'role': 'lan', 'enabled': True, 'mtu': 1500, 'ipv4_mode': 'static',
                'addresses': ['192.168.37.1/24'], 'fallback_address': None, 'dhcp_server': False})
            transaction, network = stage_network(config, confirm=False)
            actual = {i['name']: i for i in network['inventory']}
            check(actual['br-probe']['kind'] == 'bridge' and actual['lan0']['master'] == 'br-probe'
                  and LAN + '/24' in actual['br-probe']['addresses'] and not actual['lan0']['addresses'],
                  'Kernel bridge owns the management address and physical LAN is an address-free member')
            check(actual['vlan37']['kind'] == 'vlan' and actual['vlan37']['parent'] == 'br-probe'
                  and actual['vlan37']['vlan_id'] == 37 and '192.168.37.1/24' in actual['vlan37']['addresses'],
                  'Kernel VLAN has the configured tag, parent and IPv4 prefix')
            pending = (api('/api/network').get('pending') or {})
            same_receipt, remaining = confirmation_window(transaction, pending, time.monotonic())
            report['observations']['topology_transaction'] = {
                'commit_id': transaction['commit_id'], 'pending_deadline': pending.get('deadline'),
                'staged_deadline': transaction['deadline'],
                'confirmation_starts_when_ready': transaction.get('confirmation_starts_when_ready', False),
                'applied_deadline': transaction['_applied_deadline'],
                'remaining_seconds_before_console_probe': round(remaining, 2),
                'remaining_scope': 'host monotonic allowance from the first applied receipt; the guest deadline remains authoritative',
            }
            check(same_receipt and remaining >= 45,
                  'The exact applied topology transaction has enough confirmation time for the bounded console probe')
            observed = origin.framed_probe(vga,
                "printf 'bridge_alias=%s;vlan_alias=%s;fd=%s;hello=%s;age=%s;stp=%s;forward=%s;' "
                '"$(cat /sys/class/net/br-probe/ifalias)" "$(cat /sys/class/net/vlan37/ifalias)" '
                '"$(cat /sys/class/net/br-probe/bridge/forward_delay)" "$(cat /sys/class/net/br-probe/bridge/hello_time)" '
                '"$(cat /sys/class/net/br-probe/bridge/max_age)" "$(cat /sys/class/net/br-probe/bridge/stp_state)" '
                '"$(cat /sys/class/net/lan0/brport/state)"')
            check(observed == {'bridge_alias': 'aegis-managed:bridge-probe', 'vlan_alias': 'aegis-managed:vlan-probe',
                               'fd': '400', 'hello': '100', 'age': '600', 'stp': '1', 'forward': '3'},
                  'Kernel sysfs confirms AEGIS ownership, valid STP timers and forwarding convergence')
            report['observations']['topology'] = {'inventory': [actual[n] for n in ['lan0', 'br-probe', 'vlan37']], 'sysfs': observed}
            transferred = api('/api/services')
            expected_pool, expected_reservation = dict(pool, interface='br-probe'), dict(reservation, interface='br-probe')
            check(transferred['dhcp'] == [expected_pool] and transferred['dhcp_reservations'] == [expected_reservation]
                  and transferred['dns']['listen_interfaces'] == ['br-probe'] and transferred['dns']['cache_size'] == 4096,
                  'Custom DHCP pool, reservation and manual DNS scope transfer unchanged to the bridge')
            check(dns_a_tcp(dns_port, record_name)[0]['address'] == '198.51.100.42', 'Actual management and DNS/TCP traffic traverse the configured bridge')
            migrated = api('/api/policy')
            bridge_mac = '02' + hashlib.sha256(b'AEGIS logical interface v1:bridge-probe').hexdigest()[:10]
            migrated_route = next(r for r in migrated['rules'] if r['id'].startswith('auto-route-' + bridge_mac + '-'))
            migrated_nat = next(r for r in migrated['nat'] if r['id'].startswith('auto-nat-' + bridge_mac + '-'))
            check(not migrated_route['enabled'] and migrated_route['log'] and not migrated_nat['enabled'],
                  'Disabled generated route/NAT and logging preferences survive the bridge MAC identity change')
            pending = api('/api/network').get('pending') or {}
            same_receipt, remaining = confirmation_window(transaction, pending, time.monotonic())
            check(same_receipt and remaining >= 45,
                  'The exact topology transaction retains a bounded window for real product UDP DNS and peer cleanup')
            before_peer_packet = arp.read_arp(pcap_path)['complete_packets']
            command = 'sh /run/m04-media/product-dns-peer.sh ' + shlex.quote(record_name) + ' 198.51.100.42 60 ' + str(pending['deadline'])
            command += " > /run/m04/product-dns-peer.log 2>&1; result=$?; printf 'AEGIS_PRODUCT_DNS_%s%s\\n' RESULT \"$result\"\n"
            vga.type(command)
            completed = vga.wait(lambda t: re.search(r'AEGIS_PRODUCT_DNS_RESULT([0-9]{1,3})', t),
                                 'bounded UDP DNS through the actual product LAN bridge', timeout=40)
            tail = origin.framed_probe(vga,
                "printf 'tail='; /run/m04-media/busybox tail -c 900 /run/m04/product-dns-peer.log | /run/m04-media/busybox base64; printf ';'")
            peer_log = base64.b64decode(tail.get('tail', ''), validate=True).decode(errors='replace')
            (output / 'product-dns-peer.log').write_text(helpers.sanitized(peer_log, private_values))
            check(completed.group(1) == '0' and 'AEGIS_PRODUCT_DNS_PEER_PASS' in peer_log,
                  'Real UDP DNS crosses the product LAN bridge with exact record/TTL and diagnostic peer cleanup')
            report['product_dns_udp_bridge_exercised'] = True
            report['observations']['product_udp_dns'] = {'transport': 'guest veth peer through the configured LAN bridge',
                'server': LAN, 'client': '192.168.77.250', 'record': record_name,
                'address': '198.51.100.42', 'ttl': 60, 'cleanup_confirmed': True}
            measurement = re.search(
                r'PRODUCT_ARPING_C1_PROOF source=192\.168\.77\.250 source_mac=([0-9a-f:]{17}) '
                r'binary_sha256=([0-9a-f]{64}) exit=([0-9]+) elapsed_seconds=([0-9]+\.[0-9]+) '
                r'requested_count=1 deadline_seconds=1', peer_log)
            if measurement is None:
                raise RuntimeError('Shipped one-frame ARP applet measurement is missing')
            peer_arp = arp.announcements(arp.read_arp(pcap_path), '192.168.77.250', measurement[1], before_peer_packet)
            report['observations']['shipped_arping_c1'] = {
                'scope': 'temporary peer namespace; announces only its own .250 address',
                'binary': '/bin/busybox', 'binary_sha256': measurement[2],
                'expected_binary_sha256': PRODUCT_BUSYBOX_SHA256[args.label],
                'arguments': ['arping', '-q', '-U', '-c', '1', '-w', '1', '-I', 'dnspeer0',
                              '-s', '192.168.77.250', '192.168.77.250'],
                'exit': int(measurement[3]), 'elapsed_seconds': float(measurement[4]),
                'completion_allowance_seconds': ARP_C1_COMPLETION_ALLOWANCE_SECONDS,
                'timing_scope': 'one-second applet deadline plus two seconds for emulated execution; no performance qualification',
                'frames': peer_arp, 'appliance_address_announced_by_diagnostic': False}
            save()
            check(measurement[2] == PRODUCT_BUSYBOX_SHA256[args.label]
                  and int(measurement[3]) == 0 and len(peer_arp) == 1
                  and 0 <= float(measurement[4]) <= ARP_C1_COMPLETION_ALLOWANCE_SECONDS,
                  'Reviewed product BusyBox emits exactly one peer ARP and completes within the three-second diagnostic allowance')
            before_rollback_packet = arp.read_arp(pcap_path)['complete_packets']
            restored = rollback()
            check(not any(i['name'] in ['br-probe', 'vlan37'] for i in restored['inventory'])
                  and next(i for i in restored['inventory'] if i['name'] == 'lan0')['addresses'] == [LAN + '/24'],
                  'Explicit rollback deletes candidate logical interfaces and restores physical LAN management')
            restored_mac = next(i for i in restored['inventory'] if i['name'] == 'lan0')['mac']
            rollback_arp = arp.announcements(arp.read_arp(pcap_path), LAN, restored_mac, before_rollback_packet)
            report['observations']['product_rollback_arp'] = {
                'after_packet': before_rollback_packet, 'restored_mac': restored_mac,
                'address': LAN, 'frames': rollback_arp, 'external_https_recovered': True,
                'diagnostic_repair_performed': False}
            save()
            check(restored_mac == actual['lan0']['mac'] and len(rollback_arp) == 1,
                  'Product rollback announces the restored physical MAC once and recovers HTTPS without diagnostic repair')
            rollback_services = api('/api/services')
            check(rollback_services['dhcp'] == [pool] and rollback_services['dhcp_reservations'] == [reservation]
                  and rollback_services['dns']['listen_interfaces'] == ['lan0'],
                  'Rollback restores the exact custom DHCP pool, reservation and manual DNS scope')
            check(automatic.no_web(wan_port, WAN), 'WAN management remains closed through topology apply and rollback')

            phase('Testing DHCP suppression, retained custom settings and service rollback')
            config = copy.deepcopy(api('/api/network')['config'])
            lan = next(i for i in config['interfaces'] if i['id'] == lan_id)
            lan.update(ipv4_mode='dhcp_fallback', addresses=[], fallback_address=LAN + '/24')
            stage_network(config)
            suppressed = api('/api/network')
            suppressed_services = api('/api/services')
            lease = next(i for i in suppressed['runtime']['interfaces'] if i['id'] == lan_id)
            check(lease['source'] == 'dhcp' and suppressed_services['dhcp'] == []
                  and suppressed_services['dhcp_reservations'] == [reservation]
                  and any(r['pool'] == pool and not r['active'] for r in suppressed['retained_dhcp']),
                  'Acquiring an upstream LAN lease suppresses the server while retaining its custom pool')
            config = copy.deepcopy(suppressed['config'])
            next(i for i in config['interfaces'] if i['id'] == lan_id).update(ipv4_mode='static', addresses=[LAN + '/24'], fallback_address=None)
            stage_network(config)
            check(api('/api/services')['dhcp'] == [pool], 'Returning to static LAN restores the retained custom DHCP range and lease options')
            candidate = api('/api/services')
            next(r for r in candidate['dns']['local_records'] if r['name'] == record_name)['address'] = '198.51.100.43'
            stage_services(candidate, confirm=False)
            check(dns_a_tcp(dns_port, record_name)[0]['address'] == '198.51.100.43', 'Unconfirmed DNS candidate changes actual service responses')
            rollback()
            check(dns_a_tcp(dns_port, record_name)[0]['address'] == '198.51.100.42', 'Service rollback restores the prior actual DNS response')
            disabled = api('/api/services')
            disabled['dhcp'] = []
            stage_services(disabled)
            check(api('/api/services')['dhcp'] == [] and api('/api/network')['retained_dhcp'] == [],
                  'Explicit server disable clears retained pools and does not resurrect DHCP during restart')

            phase('Running native packet, DNS cache and DHCP wire checks in a child guest namespace')
            native = '/usr/sbin/ip netns add m04-native; (/usr/sbin/ip netns exec m04-native env AEGIS_SERVICES_FIXTURES=/run/m04-media/fixtures '
            native += 'AEGIS_SERVICES_PROBE=/run/m04-media/services-probe AEGIS_TEST_BUSYBOX=/run/m04-media/busybox '
            native += 'sh /run/m04-media/services-m04-selftest.sh > /run/m04/native.log 2>&1; echo $? >/run/m04/status.tmp; '
            native += 'mv /run/m04/status.tmp /run/m04/status; '
            native += '/usr/sbin/ip netns del m04-native) & '
            native += 'nft insert rule inet aegis input iifname lan0 ip saddr 192.168.77.254 tcp dport 18081 accept; '
            native += '/run/m04-media/busybox httpd -p 18081 -h /run/m04\n'
            native_started = True
            vga.type(native)
            deadline, progress = time.monotonic() + 240, time.monotonic() + 20
            while time.monotonic() < deadline:
                try:
                    code, result = diagnostic_get(diagnostic_port, '/status')
                    if code == 200:
                        (output / 'native-status.txt').write_bytes(result)
                        if re.fullmatch(rb'[0-9]{1,3}\s*', result):
                            report['observations']['native_exit_status'] = int(result.strip())
                            save()
                            break
                except (OSError, http.client.HTTPException):
                    pass
                if time.monotonic() >= progress:
                    print('M04 PROGRESS: isolated native packet suite is still active', flush=True)
                    progress = time.monotonic() + 20
                time.sleep(.5)
            else:
                raise RuntimeError('Native packet suite did not complete within its bound')
            code, log = diagnostic_get(diagnostic_port, '/native.log')
            if code != 200 or len(log) > 1024 * 1024:
                raise RuntimeError('Native packet result log is unavailable or exceeds its bound')
            text = helpers.sanitized(log.decode(errors='replace'), private_values)
            (output / 'native-services.log').write_text(text)
            completed_assertions = re.findall(r'^PASS (\d+):', text, re.MULTILINE)
            report['observations']['native_passed_assertions'] = max(map(int, completed_assertions), default=0)
            report['observations']['native_log'] = 'native-services.log'
            save()
            check(result.strip() == b'0' and 'AEGIS_SERVICES_M04_PASS' in text,
                  'Native DNS/DHCP/cache/protocol/range/redirect packet assertions pass under this exact kernel')
            check('VLAN37_WIRE_PROOF' in text,
                  'Native 802.1Q traffic fails for mismatched tags and passes with matching VLAN37 tags and packet counters')
            report['isolated_namespace_native_fixture_passed'] = True
            matches = re.findall(r'AEGIS_SERVICES_M04_CHECKS=(\d+)', text)
            report['observations']['native_checks'] = int(matches[-1]) if matches else None
            check(api('/api/services')['dnsmasq']['state'] == 'running', 'Product DNS remains healthy after isolated diagnostic namespaces exit')
            check(automatic.no_web(wan_port, WAN), 'Product WAN management remains closed after native tests')
            if args.core:
                phase('Qualifying product static-route ownership and kernel readback')
                baseline = copy.deepcopy(api('/api/network')['config'])
                foreign = origin.framed_probe(vga,
                    '/usr/sbin/ip -4 route add blackhole 203.0.113.252/32 proto 242 metric 77; '
                    "printf 'exit=%s;' \"$?\"")
                check(foreign.get('exit') == '0', 'Independent protocol-242 route is present before AEGIS reconciliation')
                config = copy.deepcopy(baseline)
                config['routes'] = [
                    {'id': 'core-direct', 'enabled': True, 'destination': '10.55.0.0/16',
                     'interface_id': lan_id, 'gateway': None, 'metric': 150, 'kind': 'unicast'},
                    {'id': 'core-discard6', 'enabled': True, 'destination': '2001:db8:5::/48',
                     'interface_id': None, 'gateway': None, 'metric': 150, 'kind': 'blackhole'}]
                _, observed = stage_network(config)
                routes = observed['routing']
                def foreign_preserved(rows):
                    return any(r['family'] == 4 and r['destination'] == '203.0.113.252/32'
                               and r['kind'] == 'blackhole' and r['metric'] == 77
                               and str(r['protocol']) == '242' and r['gateway'] is None
                               and r['owned'] is False for r in rows)
                check(routes['available'] and len(routes['configured']) == 2
                      and all(r['installed'] is True for r in routes['configured']),
                      'API-configured IPv4 and IPv6 routes are installed and exactly observed')
                check(foreign_preserved(routes['routes']),
                      'Unknown route with AEGIS reserved protocol remains externally owned')
                config = copy.deepcopy(observed['config'])
                config['routes'] = []
                _, removed = stage_network(config)
                check(not any(r['owned'] for r in removed['routing']['routes'])
                      and foreign_preserved(removed['routing']['routes']),
                      'Removing configured routes removes only exact owned selectors and preserves the foreign route')
                cleanup = origin.framed_probe(vga,
                    '/usr/sbin/ip -4 route del blackhole 203.0.113.252/32 proto 242 metric 77; '
                    "printf 'exit=%s;' \"$?\"")
                check(cleanup.get('exit') == '0', 'Independent route fixture cleans up its exact selector')

                phase('Qualifying product router-only and LAN-only resolver lifecycles')
                value = api('/api/services')
                value['dns'].update(enabled=False, client_enabled=True)
                stage_services(value)
                actual = api('/api/services')
                check(actual['system_dns']['mode'] == 'dedicated' and actual['system_dns']['state'] == 'running'
                      and not actual['dnsmasq']['enabled'],
                      'S40 starts the dedicated loopback resolver when LAN DNS and DHCP are disabled')
                local = origin.framed_probe(vga,
                    '/run/m04-media/dns-query-probe 127.0.0.1 ' + shlex.quote(record_name)
                    + ' 198.51.100.42 60 >/run/m04/core-local-dns.log 2>&1; '
                    "printf 'exit=%s;resolver=' \"$?\"; cat /etc/resolv.conf | /run/m04-media/busybox base64; printf ';'")
                check(local.get('exit') == '0'
                      and base64.b64decode(local.get('resolver', ''), validate=True) == b'nameserver 127.0.0.1\n',
                      'Dedicated resolver answers a real loopback DNS query and system resolver configuration is explicit')
                # Any byte returned by the guest is evidence of an exposed
                # responder, including an error or malformed DNS reply.
                question = bytearray(b'\xae\x55\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00')
                for label in record_name.split('.'):
                    encoded = label.encode('ascii')
                    question.extend(bytes([len(encoded)]) + encoded)
                question.extend(b'\x00\x00\x01\x00\x01')
                denied = False
                try:
                    with socket.create_connection(('127.0.0.1', dns_port), timeout=2) as dns_socket:
                        dns_socket.settimeout(2)
                        dns_socket.sendall(len(question).to_bytes(2, 'big') + question)
                        denied = dns_socket.recv(1) == b''
                except OSError:
                    denied = True
                check(denied, 'Router-only DNS mode returns no DNS response over the physical LAN')
                value = api('/api/services')
                value['dns'].update(enabled=True, client_enabled=False)
                stage_services(value)
                check(dns_a_tcp(dns_port, record_name)[0]['address'] == '198.51.100.42',
                      'LAN-only DNS mode serves the physical LAN after supervised restart')
                local = origin.framed_probe(vga,
                    '/run/m04-media/dns-query-probe --expect-loopback-unavailable ' + shlex.quote(record_name)
                    + ' >/run/m04/core-local-dns.log 2>&1; '
                    "printf 'exit=%s;marker=' \"$?\"; grep -c '^DNS_LOOPBACK_UNAVAILABLE_PASS' /run/m04/core-local-dns.log; printf ';'")
                check(local.get('exit') == '0' and local.get('marker') == '1'
                      and api('/api/services')['system_dns']['mode'] == 'disabled',
                      'LAN-only DNS mode excludes loopback UDP responses and TCP listeners')
                value = api('/api/services')
                value['dns']['client_enabled'] = True
                stage_services(value)

                phase('Qualifying product bridge VLAN filtering and exact compiled admission rules')
                config = copy.deepcopy(api('/api/network')['config'])
                lan = next(i for i in config['interfaces'] if i['id'] == lan_id)
                bridge = copy.deepcopy(lan)
                bridge.update(id='bridge-core', mac='', kind='bridge', name='br-core', label='Core filtered bridge',
                              members=[lan_id], parent=None, vlan_id=None, stp=True,
                              bridge_vlan={'ports': [{'interface_id': lan_id, 'mode': 'access', 'pvid': 1, 'tagged': []}],
                                           'router': {'pvid': 1, 'tagged': []}})
                lan.update(ipv4_mode='disabled', addresses=[], fallback_address=None, dhcp_server=False)
                config['management']['interfaces'] = ['bridge-core' if i == lan_id else i for i in config['management']['interfaces']]
                config['interfaces'].append(bridge)
                _, observed = stage_network(config, confirm=False)
                filtered = next(b for b in observed['bridge_vlan']['bridges'] if b['id'] == 'bridge-core')
                check(filtered['matches_configuration'] is True and filtered['observed']['vlan_filtering'] is True
                      and filtered['observed']['default_pvid'] == 0,
                      'Actual product bridge verifies explicit VLAN membership, zero ambient PVID and access admission guard')
                saved = origin.framed_probe(vga,
                    'cp /var/lib/aegis/controller/generated/bridge-vlan.nft /run/m05-product-bridge-vlan.nft && '
                    "printf 'rules_sha256='; sha256sum /run/m05-product-bridge-vlan.nft | cut -d ' ' -f 1; printf ';'")
                digest = saved.get('rules_sha256', '')
                check(bool(re.fullmatch('[0-9a-f]{64}', digest)), 'Exact product-generated bridge admission artifact is frozen for isolated packet tests')
                report['observations']['core_product_bridge_rules_sha256'] = digest
                restored = rollback()
                check(not any(i['name'] == 'br-core' for i in restored['inventory'])
                      and not restored['bridge_vlan']['bridges'],
                      'Unconfirmed filtered-bridge change restores original addressing and topology')
                guard = origin.framed_probe(vga,
                    "nft list table bridge aegis_vlan >/dev/null 2>&1; printf 'exit=%s;' \"$?\"")
                check(guard.get('exit') not in (None, '0'), 'Rollback removes the obsolete owned VLAN admission table')

                def core_native(label, script, env_text, marker):
                    phase('Running isolated core packet qualification: ' + label)
                    command = 'rm -f /run/m04/core-' + label + '.status; /usr/sbin/ip netns add m05-' + label + ' && '
                    command += '(/usr/sbin/ip netns exec m05-' + label + ' env AEGIS_TEST_BUSYBOX=/run/m04-media/busybox ' + env_text
                    command += ' sh /run/m04-media/' + script + ' >/run/m04/core-' + label + '.log 2>&1; '
                    command += 'echo $? >/run/m04/core-' + label + '.tmp; mv /run/m04/core-' + label + '.tmp /run/m04/core-' + label + '.status; '
                    command += '/usr/sbin/ip netns del m05-' + label + ') & '
                    command += 'nft insert rule inet aegis input iifname lan0 ip saddr 192.168.77.254 tcp dport 18081 accept\n'
                    if len(command) > 800:
                        raise RuntimeError('Core diagnostic command exceeds bounded console input')
                    vga.type(command)
                    deadline, progress = time.monotonic() + 300, time.monotonic() + 20
                    result = None
                    while time.monotonic() < deadline:
                        try:
                            code, value = diagnostic_get(diagnostic_port, '/core-' + label + '.status')
                            if code == 200 and re.fullmatch(rb'[0-9]{1,3}\s*', value):
                                result = int(value.strip())
                                break
                        except (OSError, http.client.HTTPException):
                            pass
                        if time.monotonic() >= progress:
                            print('CORE PROGRESS: ' + label + ' packet fixture remains active', flush=True)
                            progress = time.monotonic() + 20
                        time.sleep(.5)
                    code, raw = diagnostic_get(diagnostic_port, '/core-' + label + '.log')
                    if code != 200 or len(raw) > 1024 * 1024:
                        raise RuntimeError('Core native result is unavailable or exceeds its bound')
                    decoded = raw.decode(errors='replace')
                    if label == 'network':
                        report['observations']['core_admission_source_hash_matched'] = (
                            re.findall(r'^PRODUCT_VLAN_RULES_SHA256=([0-9a-f]{64})$', decoded, re.MULTILINE) == [digest]
                            and re.findall(r'^PRODUCT_ACCESS_PACKET_PROOF source_sha256=([0-9a-f]{64}) customer_tag_denied=1 provider_tag_denied=1 untagged_control=1 counter=[0-9]+$', decoded, re.MULTILINE) == [digest])
                    text = helpers.sanitized(decoded, private_values)
                    (output / ('core-' + label + '.log')).write_text(text)
                    passed = re.findall(r'^PASS (\d+):', text, re.MULTILINE)
                    report['observations']['core_' + label] = {'exit': result, 'passed_assertions': max(map(int, passed), default=0),
                                                              'log': 'core-' + label + '.log'}
                    check(result == 0 and marker in text, 'Core ' + label + ' packet assertions pass under the exact shipped kernel')
                    return text
                network_log = core_native('network', 'core-m05-network-selftest.sh',
                    'AEGIS_CORE_VLAN_RULES=/run/m05-product-bridge-vlan.nft', 'AEGIS_CORE_M05_NETWORK_PASS')
                check(report['observations'].get('core_admission_source_hash_matched') is True, 'Access-port packet fixture binds to the exact product-generated admission rules')
                core_native('services', 'core-m05-services-selftest.sh',
                    'AEGIS_CORE_SERVICES_PROBE=/run/m04-media/core-services-probe AEGIS_CORE_SERVICES_FIXTURES=/run/m04-media/fixtures',
                    'AEGIS_CORE_M05_SERVICES_PASS')
                inspection4 = core_native('inspection', 'core-m05-inspection-selftest.sh',
                    'AEGIS_INSPECTION_FAMILY=ipv4 AEGIS_INSPECTION_FIXTURES=/run/m04-media/inspection4',
                    'AEGIS_CORE_M05_INSPECTION_PASS')
                check(re.findall(r'^AEGIS_INSPECTION_FAMILY=ipv4$', inspection4, re.MULTILINE) == ['AEGIS_INSPECTION_FAMILY=ipv4'],
                      'IPv4 inspection is explicitly selected and independently recorded')
                inspection6 = core_native('inspection6', 'core-m05-inspection-selftest.sh',
                    'AEGIS_INSPECTION_FAMILY=ipv6 AEGIS_INSPECTION_FIXTURES=/run/m04-media/inspection6',
                    'AEGIS_CORE_M05_INSPECTION_PASS')
                check(re.findall(r'^AEGIS_INSPECTION_FAMILY=ipv6$', inspection6, re.MULTILINE) == ['AEGIS_INSPECTION_FAMILY=ipv6'],
                      'The separate IPv6 inspection receipt identifies its actual selected packet family')
                report['suricata_nfqueue_exercised'] = True
                report['product_sensor_supervision_exercised'] = False
                report['observations']['isolated_suricata_nfqueue_exercised'] = True
                report['observations']['inspection_scope'] = (
                    'Shipped controller compiler, kernel and Suricata in a pristine child namespace, '
                    'using separate harmless fixed IPv4 and IPv6 HTTP packet cases. Does not qualify product sensor UID, supervision, '
                    'broad detection efficacy or performance.')
                check(api('/api/services')['dnsmasq']['state'] == 'running'
                      and api('/api/services')['system_dns']['mode'] == 'shared',
                      'Product shared DNS remains healthy after core packet fixtures')
                check(automatic.no_web(wan_port, WAN), 'WAN management remains closed after core qualification')
                report['core_qualified'] = True
            report['completed'] = True
        except Exception as error:
            report['failure'] = helpers.sanitized(str(error), private_values)
            report['completed'] = False
            if console_authenticated and diagnostic_media_ready:
                for source in ['/var/log/aegis-network-operation.log', '/var/log/aegis-network-operation.previous.log',
                               '/var/log/aegis-network.log', '/run/aegis/network.plan',
                               '/run/aegis/network-status.json', '/run/aegis/startup.json',
                               '/run/m04/product-dns-peer.log']:
                    try:
                        tail = origin.framed_probe(vga,
                            "printf 'tail='; /run/m04-media/busybox tail -c 900 " + source
                            + " 2>/dev/null | /run/m04-media/busybox base64; printf ';'")
                        text = base64.b64decode(tail.get('tail', ''), validate=True).decode(errors='replace')
                        (output / ('failure-' + Path(source).name + '.txt')).write_text(helpers.sanitized(text, private_values))
                    except Exception as capture_error:
                        report.setdefault('diagnostic_capture_errors', []).append({'file': source, 'error': str(capture_error)[:200]})
            if native_started and not (output / 'native-services.log').exists():
                try:
                    code, log = diagnostic_get(diagnostic_port, '/native.log')
                    if code == 200:
                        (output / 'native-services.log').write_text(helpers.sanitized(log.decode(errors='replace'), private_values))
                except Exception:
                    pass
                if vga is not None and not (output / 'native-services.log').exists():
                    try:
                        tail = origin.framed_probe(vga,
                            "printf 'tail='; /run/m04-media/busybox tail -c 900 /run/m04/native.log | /run/m04-media/busybox base64; printf ';'")
                        log = base64.b64decode(tail.get('tail', ''), validate=True).decode(errors='replace')
                        (output / 'native-services-tail.log').write_text(helpers.sanitized(log, private_values))
                    except Exception:
                        pass
            if vga is not None:
                try:
                    (output / 'failure-console.txt').write_text(helpers.sanitized(vga.text(), private_values))
                    (output / 'failure-visible.txt').write_text(helpers.sanitized(vga.visible_ocr(), private_values))
                    qmp.call('screendump', {'filename': str(output / 'failure-screen.ppm')})
                except Exception:
                    pass
        finally:
            if qmp is not None:
                try:
                    qmp.call('quit')
                except Exception:
                    pass
                qmp.close()
            if process is not None:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if pcap_path.stat().st_size:
                try:
                    capture = arp.read_arp(pcap_path)
                    evidence = output / 'arp-headers.json'
                    evidence.write_text(json.dumps(capture, indent=2) + '\n')
                    report['passive_lan_capture'].update(
                        {'headers_file': evidence.name, 'headers_sha256': sha(evidence),
                         'complete_packets': capture['complete_packets'], 'payloads_included': False})
                except Exception as capture_error:
                    report.setdefault('diagnostic_capture_errors', []).append(
                        {'file': 'passive ARP capture', 'error': str(capture_error)[:200]})
    report['inputs_unchanged'] = before == {name: sha(path) for name, path in frozen.items()}
    if not report['inputs_unchanged'] and report['failure'] is None:
        report['failure'] = 'A frozen qualification input changed during this run'
    report['success'] = report.get('completed', False) and report['inputs_unchanged']
    report['passed'] = sum(c['result'] == 'PASS' for c in report['checks'])
    report['scope'] = ('Exact BIOS ISO; real HTTPS service/topology transactions, external DNS/TCP and product DNS/UDP '
                       'through a temporary client on the configured LAN bridge; separate dnsmasq/nftables packet assertions '
                       'in an isolated guest namespace; passive product rollback ARP and shipped one-frame ARP in the temporary peer. '
                       'No diagnostic announcement repairs the appliance address. Suricata/NFQUEUE efficacy, hardware, throughput, logical rename, '
                       'deadline-triggered rollback and cold-boot persistence are separate gates.')
    if args.core:
        report['scope'] += ' Core extension: product route ownership, resolver process and packet bindings, filtered bridge apply/rollback; isolated DNS/DHCP option wire checks and Linux topology with exact product-generated access admission rules.'
    save()
    print(json.dumps({'report': str(output / 'services-topology-results.json'), 'passed': sum(c['result'] == 'PASS' for c in report['checks']),
                      'success': report['success'], 'failure': report['failure']}), flush=True)
    if not report['success']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
