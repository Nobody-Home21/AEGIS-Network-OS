#!/usr/bin/env python3
"""Run the HTTP origin regression through a disposable final-image appliance.

QEMU and Node are children of this one process, so they share the execution
network namespace. The product boots its untouched BIOS ISO entry with two
restricted user-network NICs, VGA, no serial device, and no writable disk.
After proving unattended startup, the administrator console supplies bounded
read-only observations of the served certificate and process boundaries.
Credentials never enter argv or public logs. The Node suite makes only its
documented temporary freeze changes and restores the original setting.
"""
import argparse
import datetime
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import socket
import ssl
import subprocess
import tempfile
import time


HELPER = Path(__file__).with_name('boot-check.py').resolve()
spec = importlib.util.spec_from_file_location('aegis_origin_vga', HELPER)
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)
ROOT = Path(__file__).resolve().parents[2]
PROTOCOL_SUITE = ROOT / 'tests/http-origin-regression.cjs'
LAN_ADDRESS = '192.168.77.10'
TLS_NAME = 'aegis.local'

# These probes inspect only process identity, public TLS material and executable
# hashes. They never read a token, password hash, private key, or controller state.
PROBES = {
    'identities': (
        'for n in web controller; do p=$(cat /run/aegis/$n.pid); '
        'printf "%s_pid=%s;" "$n" "$p"; '
        "awk -v n=\"$n\" '/^(Uid|Gid|CapEff|CapPrm|CapAmb|NoNewPrivs):/ "
        '{printf "%s_%s",n,$1; for(i=2;i<=NF;i++)printf "%s,",$i; printf ";"}'
        "' /proc/$p/status; done"
    ),
    'roles': (
        'w=$(cat /run/aegis/web.pid); c=$(cat /run/aegis/controller.pid); '
        "printf 'web_command='; "
        "tr '\\000' ' ' </proc/$w/cmdline | grep -Eq '(^|/)aegis web ' "
        '&& printf 1 || printf 0; '
        "printf ';controller_command='; "
        "tr '\\000' ' ' </proc/$c/cmdline | grep -Eq '(^|/)aegis actuator ' "
        '&& printf 1 || printf 0; '
        "printf ';control_socket='; "
        '[ -S /run/aegis-control/control.sock ] && printf 1 || printf 0; '
        "printf ';console='; tty; printf ';'"
    ),
    'binary': (
        'for n in web controller; do p=$(cat /run/aegis/$n.pid); '
        'printf "%s_sha256=" "$n"; '
        "sha256sum /proc/$p/exe | cut -d ' ' -f 1; printf ';'; done"
    ),
    'certificate': (
        "printf 'certificate_sha256='; "
        'openssl x509 -in /run/aegis-web/server.crt -outform DER '
        "| sha256sum | cut -d ' ' -f 1; printf ';'"
    ),
}


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def snapshot(paths):
    return {name: {'file': str(path), 'bytes': path.stat().st_size, 'sha256': sha(path)}
            for name, path in paths.items()}


def atomic_json(path, value):
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def framed_probe(vga, command, timeout=25):
    frame = secrets.token_hex(4)
    begin, end = 'AEGIS_ORIGIN_BEGIN_' + frame, 'AEGIS_ORIGIN_END_' + frame
    # Splitting the marker across printf format and argument keeps the echoed
    # command line from masquerading as an executed observation.
    vga.type("printf 'AEGIS_ORIGIN_BEGIN_%s\\n' " + frame + '; ' + command
             + "; printf '\\nAEGIS_ORIGIN_END_%s\\n' " + frame + '\n')
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        screen = vga.text()
        start = screen.find(begin)
        if start >= 0:
            window = (screen + screen)[start + len(begin):start + len(begin) + 4096]
            stop = window.find(end)
            if stop >= 0:
                payload = ''.join(window[:stop].split())
                if len(payload) > 1536:
                    raise RuntimeError('Console observation exceeded its bound')
                result = {}
                for item in payload.split(';'):
                    if not item:
                        continue
                    # awk's field names retain a colon; shell fields use '='.
                    parts = re.split('[:=]', item, maxsplit=1)
                    if len(parts) != 2 or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', parts[0]):
                        raise RuntimeError('Malformed bounded console observation')
                    if parts[0] in result:
                        raise RuntimeError('Duplicated bounded console observation')
                    result[parts[0]] = parts[1].rstrip(',')
                return result
        time.sleep(.2)
    raise RuntimeError('Bounded read-only console observation did not complete')


def run_protocol_suite(command, log_path, clean, timeout=360):
    """Capture only sanitized child output, with bounded progress intervals."""
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    deadline, progress = time.monotonic() + timeout, time.monotonic() + 20
    pending = b''
    with log_path.open('w') as log:
        def emit(raw):
            line = clean(raw.decode(errors='replace'))
            log.write(line + '\n')
            log.flush()
            print(line, flush=True)
        try:
            while selector.get_map():
                if time.monotonic() > deadline:
                    raise RuntimeError('Browser-protocol suite exceeded its overall deadline')
                for key, _ in selector.select(timeout=1):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    pending += chunk
                    if len(pending) > 65536:
                        raise RuntimeError('Browser-protocol output exceeded its line bound')
                    while b'\n' in pending:
                        line, pending = pending.split(b'\n', 1)
                        emit(line)
                if time.monotonic() >= progress:
                    print('ORIGIN PROGRESS: verified TLS protocol checks remain active', flush=True)
                    progress = time.monotonic() + 20
            if pending:
                emit(pending)
            return process.wait(timeout=5)
        finally:
            selector.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--iso', type=Path, required=True)
    parser.add_argument('--controller', type=Path, required=True,
                        help='Exact controller executable embedded in the supplied ISO')
    parser.add_argument('--output-dir', type=Path, required=True,
                        help='Each invocation retains a separate attempt directory here')
    parser.add_argument('--label', default='appliance')
    parser.add_argument('--expected-version', default='0.3.1')
    parser.add_argument('--node', type=Path,
                        default=Path(shutil.which('node') or '/nonexistent/node'))
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', args.label):
        parser.error('--label must contain 1-40 letters, digits, underscores or hyphens')
    tools, iso, controller, node = (p.resolve() for p in
                                   (args.tool_root, args.iso, args.controller, args.node))
    immutable_paths = {
        'iso': iso, 'controller': controller, 'driver': Path(__file__).resolve(),
        'vga_helpers': HELPER, 'protocol_suite': PROTOCOL_SUITE,
        'fixture_ca': ROOT / 'tests/ai_test_ca.pem',
        'fixture_leaf': ROOT / 'tests/ai_test_server.pem',
        'fixture_key': ROOT / 'tests/ai_test_server.key',
    }
    for path in [*immutable_paths.values(), node, tools / 'usr/bin/qemu-system-x86_64']:
        if not path.is_file():
            parser.error('Required input is missing: ' + str(path))
    if not shutil.which('tesseract'):
        parser.error('Visible VGA verification requires tesseract')
    os.environ.setdefault('OMP_THREAD_LIMIT', '1')
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    output = args.output_dir.resolve() / (args.label + '-' + stamp + '-' + secrets.token_hex(3))
    output.mkdir(parents=True, exist_ok=False)
    report_path = output / 'origin-boot-results.json'
    inputs_before = snapshot(immutable_paths)
    report = {
        'schema_version': 1, 'suite': 'Final-image management origin regression',
        'label': args.label, 'expected_version': args.expected_version,
        'started_utc': stamp, 'inputs_before': inputs_before,
        'probe_fixture_sha256': hashlib.sha256(json.dumps(PROBES, sort_keys=True).encode()).hexdigest(),
        'boot': {'firmware': 'bios', 'entry': 'untouched default', 'serial_device': False,
                 'writable_disk': False, 'nic_count': 2, 'default_boot_input': False,
                 'host_network_changes': False, 'qemu_and_node_share_parent_namespace': True},
        'scope': ('Final ISO through its unprivileged HTTPS frontend and typed actuator IPC; '
                  '57 browser-protocol cases, not a rendered-browser or packet-engine qualification.'),
        'checks': [], 'completed': False, 'success': False, 'failure': None,
        'credentials_retained': False, 'screenshots_retained': False,
        'phase': 'initialization',
    }
    atomic_json(report_path, report)
    private_values = ['aegis']

    def clean(value):
        return helpers.sanitized(str(value), private_values)

    def check(condition, name):
        report['checks'].append({'test': name, 'result': 'PASS' if condition else 'FAIL'})
        print('ORIGIN ' + ('PASS: ' if condition else 'FAIL: ') + name, flush=True)
        if not condition:
            raise RuntimeError(name)

    def phase(value):
        report['phase'] = value
        atomic_json(report_path, report)
        print('ORIGIN PROGRESS: ' + value, flush=True)

    qmp = process = vga = web = None
    token = None
    state_before = None
    with tempfile.TemporaryDirectory(prefix='aegis-origin-private-') as private:
        private = Path(private)
        private.chmod(0o700)
        ports = []
        while len(ports) < 3:
            port = helpers.free_port()
            if port not in ports and port != 8443:
                ports.append(port)
        qmp_port, lan_port, wan_port = ports
        report['transport'] = {'endpoint': f'https://{TLS_NAME}:{lan_port}',
                               'connect_host': '127.0.0.1', 'connect_port': lan_port,
                               'guest_lan': LAN_ADDRESS, 'guest_https_port': 8443,
                               'external_and_internal_ports_differ': lan_port != 8443}
        command = [str(tools / 'usr/bin/qemu-system-x86_64'), '-L', str(tools / 'usr/share/qemu'),
                   '-bios', str(tools / 'usr/share/seabios/bios-256k.bin'),
                   '-machine', 'pc', '-cpu', 'max', '-accel', 'tcg', '-m', '768', '-smp', '2',
                   '-vga', 'none', '-device', 'VGA,romfile=' + str(tools / 'usr/share/seabios/vgabios-stdvga.bin'),
                   '-display', 'none', '-serial', 'none', '-monitor', 'none',
                   '-qmp', f'tcp:127.0.0.1:{qmp_port},server=on,wait=off',
                   '-no-reboot', '-no-shutdown', '-boot', 'd', '-cdrom', str(iso),
                   '-netdev', 'user,id=wan,restrict=on,net=10.0.2.0/24,host=10.0.2.2,'
                   f'dhcpstart=10.0.2.15,hostfwd=tcp:127.0.0.1:{wan_port}-10.0.2.15:8443',
                   '-device', 'virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01',
                   '-netdev', 'user,id=lan,restrict=on,net=192.168.77.0/24,host=192.168.77.254,'
                   f'dhcpstart={LAN_ADDRESS},hostfwd=tcp:127.0.0.1:{lan_port}-{LAN_ADDRESS}:8443',
                   '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:02']
        stderr = (private / 'qemu.stderr').open('wb')
        try:
            phase('Booting the untouched BIOS ISO with serial disabled')
            process = subprocess.Popen(command,
                                       env=dict(os.environ, LD_LIBRARY_PATH=str(tools / 'usr/lib/x86_64-linux-gnu')),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr)
            qmp = helpers.Qmp(qmp_port, process)
            vga = helpers.Vga(qmp, private)
            vga.wait(lambda text: bool(re.search(r'login\s*:', text, re.I))
                     and 'Initial password: aegis' in text,
                     'automatic VGA login and requested initial credential banner', timeout=180)
            visible = vga.visible_ocr()
            check(bool(re.search(r'login\s*:', visible, re.I)),
                  'Untouched default ISO visibly reaches the local VGA login prompt')
            check(bool(re.search(r'Console and web user:\s*admin', visible, re.I)),
                  'Visible console identifies the shared administrator account')
            check(f'https://{LAN_ADDRESS}:8443' in vga.text(),
                  'Untouched startup negotiates the LAN address and announces HTTPS')
            check(not re.search(r'\b[0-9a-f]{64}\b', vga.text()),
                  'Unauthenticated console does not reveal an administrator bearer token')
            phase('Pinning the public certificate and checking automatic LAN access')
            web = helpers.GuestHttps(lan_port, LAN_ADDRESS)
            deadline = time.monotonic() + 30
            while True:
                try:
                    code, body = web.get('/healthz')
                    if code == 200:
                        break
                except (OSError, ssl.SSLError, http.client.HTTPException):
                    pass
                if time.monotonic() > deadline:
                    raise RuntimeError('Automatic LAN HTTPS did not become ready')
                time.sleep(.3)
            health = json.loads(body)
            check(health.get('service') == 'aegis' and health.get('version') == args.expected_version,
                  'Automatic HTTPS health endpoint reports the expected release')
            code, body = web.get('/')
            check(code == 200 and b'AEGIS NETWORK OS' in body,
                  'Embedded web UI is available before console authentication')
            check(web.get('/api/status')[0] == 401,
                  'Unauthenticated management API still requires credentials')
            from cryptography import x509
            from cryptography.x509.oid import ExtendedKeyUsageOID
            certificate = x509.load_der_x509_certificate(web.certificate)
            sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            check(TLS_NAME in sans.get_values_for_type(x509.DNSName)
                  and ipaddress.ip_address(LAN_ADDRESS) in sans.get_values_for_type(x509.IPAddress),
                  'Served certificate covers both the DHCP LAN address and test DNS endpoint')
            basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
            usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            check(basic.critical and not basic.value.ca and ExtendedKeyUsageOID.SERVER_AUTH in usage,
                  'Served certificate is a TLS-server end entity')
            public_ca = output / 'guest-public.pem'
            public_ca.write_text(ssl.DER_cert_to_PEM_cert(web.certificate))
            report['tls'] = {'trust_bootstrap': 'Anonymous public certificate retrieval from the isolated guest',
                             'credential_requests_require_verification': True,
                             'hostname_verification': [LAN_ADDRESS, TLS_NAME],
                             'served_der_sha256': hashlib.sha256(web.certificate).hexdigest(),
                             'public_ca_sha256': sha(public_ca)}
            phase('Observing process boundaries through the authenticated local console')
            vga.type('admin\n')
            vga.wait(lambda text: 'Password:' in text, 'administrator console password prompt')
            vga.type('aegis\n')
            time.sleep(.5)
            identities = framed_probe(vga, PROBES['identities'])
            check(identities.get('web_Uid') == '65531,65531,65531,65531'
                  and identities.get('web_Gid') == '65531,65531,65531,65531'
                  and identities.get('web_NoNewPrivs') == '1'
                  and all(identities.get('web_' + field) == '0000000000000000'
                          for field in ['CapEff', 'CapPrm', 'CapAmb']),
                  'Actual HTTPS frontend runs as UID/GID 65531 without capabilities')
            check(identities.get('controller_Uid') == '0,0,0,0',
                  'Separate actuator retains the privileged controller identity')
            roles = framed_probe(vga, PROBES['roles'])
            check(roles == {'web_command': '1', 'controller_command': '1',
                            'control_socket': '1', 'console': '/dev/tty1'},
                  'Default shell observes separate web and actuator processes with the typed IPC socket')
            binaries_before = framed_probe(vga, PROBES['binary'])
            check(set(binaries_before) == {'web_sha256', 'controller_sha256'}
                  and all(value == inputs_before['controller']['sha256'] for value in binaries_before.values()),
                  'Both running guest executables match the supplied release controller hash')
            served = framed_probe(vga, PROBES['certificate'])
            check(served.get('certificate_sha256') == report['tls']['served_der_sha256'],
                  'Console-observed certificate fingerprint matches the pinned network certificate')
            report['process_boundary'] = {'identities': identities, 'roles': roles,
                                          'binary_hashes_before': binaries_before}
            phase('Verifying appliance mode and LAN-only management before protocol tests')
            code, body = web.request('/api/auth/login', 'POST', {'username': 'admin', 'password': 'aegis'})
            check(code == 200, 'Requested initial administrator credentials authenticate over verified HTTPS')
            token = json.loads(body).get('token')
            if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{64}', token):
                raise RuntimeError('Login did not issue the expected private session credential')
            private_values.append(token)

            def api(path):
                code, body = web.get(path, token)
                if code != 200:
                    raise RuntimeError('Authenticated observation failed: ' + path + ' status ' + str(code))
                return json.loads(body)

            state_before = api('/api/status')
            check(state_before.get('version') == args.expected_version
                  and state_before.get('execution_mode') == 'appliance'
                  and state_before.get('live_enforcement') is True,
                  'Protocol target is the actual live appliance controller at the expected release')
            check(state_before.get('autonomy_mode') == 'observe'
                  and state_before.get('active_actions') == 0 and state_before.get('pending_policy') is None,
                  'Isolated guest starts in Observe mode with no containment or pending policy changes')
            network = api('/api/network')
            config = network['config']
            lan = next(item for item in config['interfaces'] if item['role'] == 'lan')
            wan = next(item for item in config['interfaces'] if item['role'] == 'wan')
            check(len(network['inventory']) == 2 and wan['mac'].endswith(':01')
                  and lan['mac'].endswith(':02') and wan['name'] == 'wan0' and lan['name'] == 'lan0',
                  'NIC0 is WAN and NIC1 is LAN in the final-image default setup')
            check(config['management']['interfaces'] == [lan['id']]
                  and not config['management']['allow_wan']
                  and state_before.get('startup', {}).get('management_address') == LAN_ADDRESS,
                  'Management settings restrict the acquired DHCP address to the LAN identity')
            wan_denied = False
            try:
                with socket.create_connection(('127.0.0.1', wan_port), timeout=3) as raw:
                    raw.settimeout(3)
                    with web.context.wrap_socket(raw, server_hostname=TLS_NAME):
                        pass
            except ssl.SSLCertVerificationError:
                raise RuntimeError('WAN unexpectedly exposed TLS with a certificate verification error')
            except (OSError, ssl.SSLError):
                wan_denied = True
            check(wan_denied and web.get('/healthz')[0] == 200,
                  'WAN cannot establish management TLS while LAN HTTPS remains healthy')
            report['appliance_before'] = {key: state_before.get(key) for key in
                                         ['version', 'execution_mode', 'live_enforcement', 'autonomy_mode',
                                          'active_actions', 'pending_policy', 'frozen', 'policy_revision']}
            credentials_file = private / 'credentials.json'
            credentials_file.write_text(json.dumps({'username': 'admin', 'password': 'aegis'}))
            credentials_file.chmod(0o600)
            phase('Running the 57 HTTP/1.1 and HTTP/2 browser-protocol checks')
            protocol_report = output / 'http-origin-results.json'
            code = run_protocol_suite([
                str(node), str(PROTOCOL_SUITE), '--endpoint', f'https://{TLS_NAME}:{lan_port}',
                '--connect-host', '127.0.0.1', '--connect-port', str(lan_port),
                '--ca', str(public_ca), '--credentials-file', str(credentials_file),
                '--report', str(protocol_report),
            ], output / 'http-origin.log', clean)
            if not protocol_report.is_file():
                raise RuntimeError('Browser-protocol suite did not retain a result report')
            protocol = json.loads(protocol_report.read_text())
            report['protocol_result'] = {key: protocol.get(key) for key in
                                         ['success', 'completed', 'passed', 'failed', 'total', 'failure',
                                          'negotiated_protocols', 'http2_browser_request_sends_host_header']}
            check(code == 0 and protocol.get('success') is True and protocol.get('completed') is True
                  and protocol.get('passed') == 57 and protocol.get('total') == 57
                  and protocol.get('failed') == 0 and protocol.get('failure') is None,
                  'All 57 browser-protocol checks pass through the real frontend and actuator IPC')
            check(protocol.get('negotiated_protocols') == {'http1': '1.1', 'http2': 'h2'}
                  and protocol.get('http2_browser_request_sends_host_header') is False,
                  'Actual TLS negotiates HTTP/1.1 and HTTP/2 with browser-style authority and no Host')
            phase('Checking restored Observe state and immutable final-image inputs')
            state_after = api('/api/status')
            check(state_after.get('autonomy_mode') == 'observe' and state_after.get('active_actions') == 0
                  and state_after.get('pending_policy') is None
                  and state_after.get('frozen') == state_before.get('frozen')
                  and state_after.get('policy_revision') == state_before.get('policy_revision'),
                  'Protocol mutations restore the initial freeze setting and preserve Observe/no-actions policy')
            report['appliance_after'] = {key: state_after.get(key) for key in report['appliance_before']}
            binaries_after = framed_probe(vga, PROBES['binary'])
            report['process_boundary']['binary_hashes_after'] = binaries_after
            check(binaries_after == binaries_before, 'Both running guest executable hashes remain unchanged')
            check(sha(public_ca) == report['tls']['public_ca_sha256'],
                  'Pinned public certificate fixture remains unchanged')
            report['completed'] = True
        except Exception as error:
            report['failure'] = clean(type(error).__name__ + ': ' + str(error))
            print('ORIGIN FAILURE: ' + report['failure'], flush=True)
            if vga is not None:
                try:
                    (output / 'failure-console.txt').write_text(clean(vga.visible_ocr()))
                except Exception:
                    pass
        finally:
            if web is not None and token:
                try:
                    if state_before is not None:
                        code, body = web.get('/api/status', token)
                        observed = json.loads(body) if code == 200 else {}
                        if observed.get('frozen') != state_before.get('frozen'):
                            code, _ = web.request('/api/autonomy/freeze', 'POST',
                                                  {'frozen': state_before['frozen']}, token)
                            report['cleanup_freeze_restore'] = code == 200
                    web.request('/api/auth/logout', 'POST', {}, token)
                except Exception as error:
                    report['cleanup_error'] = clean(str(error))
            if qmp is not None:
                try:
                    qmp.call('quit')
                except Exception:
                    pass
                try:
                    qmp.close()
                except Exception:
                    pass
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                report['qemu_exit'] = process.returncode
            stderr.close()
            if report['failure']:
                (output / 'qemu.stderr.log').write_text(clean((private / 'qemu.stderr').read_text(errors='replace')))
            try:
                report['inputs_after'] = snapshot(immutable_paths)
                unchanged = inputs_before == report['inputs_after']
                report['checks'].append({'test': 'ISO, controller, harnesses and protocol fixtures remain byte-identical',
                                         'result': 'PASS' if unchanged else 'FAIL'})
                if not unchanged:
                    report['failure'] = 'An immutable validation input changed during this attempt'
            except Exception as error:
                report['failure'] = clean('Input integrity observation failed: ' + str(error))
            report['passed'] = sum(item['result'] == 'PASS' for item in report['checks'])
            report['failed'] = sum(item['result'] == 'FAIL' for item in report['checks'])
            report['success'] = report['completed'] and not report['failure'] and report['failed'] == 0
            report['phase'] = 'complete' if report['success'] else 'failed or incomplete'
            atomic_json(report_path, report)
    print(json.dumps({'success': report['success'], 'passed': report['passed'], 'failed': report['failed'],
                      'failure': report['failure'], 'report': str(report_path)}), flush=True)
    return 0 if report['success'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
