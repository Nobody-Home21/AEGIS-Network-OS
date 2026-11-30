#!/usr/bin/env python3
"""Exercise the exact S40aegis bootstrap TLS fragment in temporary directories.

Requires the pinned validation tool root, both actual image configurations, and
the GET-only reqwest/rustls probe compiled from the project's dependencies. No
appliance service, host interface, firewall, route, or system file is changed.
The only listener is a temporary HTTPS server on host loopback. Private keys
and the disposable probe credential are removed and never included in reports.
"""
import argparse
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import ssl
import stat
import subprocess
import tempfile
import threading


BEGIN = '# Fresh automatic certificates'
END = 'if [ "$ips_enabled" = 1 ]'
HOSTNAME = 'aegis-bootstrap-test'
ADDRESSES = ('192.168.0.1', '192.168.77.10', '2001:db8:50::1')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_config(path, expected):
    compressed = path.read_bytes()
    if digest(compressed) != expected:
        raise RuntimeError('Source initramfs does not match the supplied verified digest')
    helper = Path(__file__).with_name('repack-profile.py')
    spec = importlib.util.spec_from_file_location('aegis_tls_newc', helper)
    cpio = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cpio)
    selected = []
    for record in cpio.records(gzip.decompress(compressed)):
        if record['name'].removeprefix('./') != 'etc/ssl/openssl.cnf':
            continue
        mode, uid, gid, links = record['fields'][1:5]
        if not stat.S_ISREG(mode) or (uid, gid, links) != (0, 0, 1) or mode & 0o022:
            raise RuntimeError('Source OpenSSL configuration is not one protected regular file')
        if len(record['data']) > 128 * 1024:
            raise RuntimeError('Source OpenSSL configuration exceeds its fixture bound')
        selected.append(record['data'])
    if len(selected) != 1:
        raise RuntimeError('Source archive must contain exactly one OpenSSL configuration')
    return selected[0], {'archive_sha256': expected, 'archive_bytes': len(compressed),
                         'archive_entry': 'etc/ssl/openssl.cnf', 'safe_newc_helper_sha256': digest(helper.read_bytes())}


class Regression:
    def __init__(self, tools, fragment, probe, checks):
        self.tools = tools
        self.fragment = fragment
        self.probe = probe
        self.checks = checks

    def check(self, condition, profile, description):
        self.checks.append({'profile': profile, 'test': description,
                            'result': 'PASS' if condition else 'FAIL'})
        print(('TLS PASS ' if condition else 'TLS FAIL ') + profile + ': ' + description, flush=True)
        if not condition:
            raise RuntimeError(profile + ': ' + description)

    def command(self, env, work, *arguments):
        result = subprocess.run([str(self.tools / 'usr/bin/openssl'), *arguments],
                                env=env, cwd=work, capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError('Pinned OpenSSL command failed: ' + arguments[0])
        return result.stdout

    def execute_fragment(self, directory, env):
        state, run = directory / 'state', directory / 'run'
        state.mkdir(exist_ok=True)
        run.mkdir(exist_ok=True)
        (run / 'network.runtime').write_text(
            'management lan0 8443\n' + ''.join('management_address lan0 ' + address + '\n' for address in ADDRESSES)
            + 'hostname ' + HOSTNAME + '\n')
        wrapper = ('set -eu\numask 077\nstate=' + shlex.quote(str(state))
                   + '\nrun=' + shlex.quote(str(run)) + '\nhost_name=' + shlex.quote(HOSTNAME)
                   + '\nfail() { printf "%s\\n" "$*" >&2; exit 1; }\n')
        script = directory / 'tls-fragment.sh'
        script.write_text(wrapper + self.fragment)
        result = subprocess.run([str(self.tools / 'usr/bin/busybox'), 'sh', str(script)],
                                env=env, cwd=directory, capture_output=True, timeout=45)
        if result.returncode:
            raise RuntimeError('Exact S40 TLS fragment failed; no private command output retained')
        return state / 'tls'

    def certificate(self, env, work, path):
        text = self.command(env, work, 'x509', '-in', str(path), '-noout', '-text').decode()
        def extension(name):
            found = re.findall(r'X509v3 ' + re.escape(name) + r':([^\n]*)\n\s*([^\n]+)', text)
            if len(found) != 1:
                raise RuntimeError('Expected exactly one certificate extension: ' + name)
            return found[0][0].strip() == 'critical', found[0][1].strip()
        basic = extension('Basic Constraints')
        usage = extension('Key Usage')
        eku = extension('Extended Key Usage')
        _, san = extension('Subject Alternative Name')
        names = set()
        for item in san.split(','):
            item = item.strip()
            if item.startswith('DNS:'):
                names.add(item)
            elif item.startswith('IP Address:'):
                names.add('IP:' + str(ipaddress.ip_address(item.removeprefix('IP Address:'))))
            else:
                raise RuntimeError('Unexpected SAN type in certificate')
        return {'basic_constraints_critical': basic[0], 'ca': basic[1],
                'key_usage_critical': usage[0], 'key_usage': sorted(usage[1].split(', ')),
                'extended_key_usage': sorted(eku[1].split(', ')), 'sans': sorted(names),
                'rsa_bits': int(re.search(r'Public-Key: \((\d+) bit\)', text).group(1)),
                'certificate_pem_sha256': digest(path.read_bytes())}

    @staticmethod
    def end_entity(profile):
        return (profile['basic_constraints_critical'] and profile['ca'] == 'CA:FALSE'
                and profile['key_usage_critical']
                and profile['key_usage'] == ['Digital Signature', 'Key Encipherment']
                and profile['extended_key_usage'] == ['TLS Web Server Authentication'])

    def sign(self, env, directory, key, destination, san, explicit_profile):
        arguments = ['req', '-new', '-x509', '-key', str(key), '-sha256', '-days', '90',
                     '-subj', '/CN=' + HOSTNAME, '-addext', 'subjectAltName=' + san,
                     '-out', str(destination)]
        if explicit_profile:
            arguments += ['-config', '/dev/null', '-addext', 'basicConstraints=critical,CA:FALSE',
                          '-addext', 'keyUsage=critical,digitalSignature,keyEncipherment',
                          '-addext', 'extendedKeyUsage=serverAuth']
        self.command(env, directory, *arguments)

    def rust_interoperability(self, certificate, key):
        credential = secrets.token_urlsafe(24)
        observed = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                valid = self.path == '/bootstrap-tls-check' and self.headers.get('Authorization') == 'Bearer ' + credential
                observed.append(valid)
                self.send_response(200 if valid else 403)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *_args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .1}, daemon=True)
        thread.start()
        try:
            result = subprocess.run([str(self.probe), str(certificate),
                                     'https://127.0.0.1:' + str(server.server_port) + '/bootstrap-tls-check'],
                                    env={'AEGIS_QUALIFICATION_LLM_KEY': credential, 'LANG': 'C'},
                                    capture_output=True, timeout=10)
            if credential.encode() in result.stdout + result.stderr:
                raise RuntimeError('Probe emitted its disposable credential; output discarded')
            return result.returncode == 0 and result.stdout.strip() == b'HTTP 200 OK' and observed == [True]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def profile(self, name, configuration, directory):
        directory.mkdir()
        config = directory / 'openssl.cnf'
        config.write_bytes(configuration)
        bin_dir = directory / 'bin'
        bin_dir.mkdir()
        for applet in ('mkdir', 'grep', 'awk', 'sort', 'chmod', 'mv', 'touch'):
            (bin_dir / applet).symlink_to(self.tools / 'usr/bin/busybox')
        (bin_dir / 'openssl').symlink_to(self.tools / 'usr/bin/openssl')
        env = {'PATH': str(bin_dir), 'LD_LIBRARY_PATH': str(self.tools / 'usr/lib/x86_64-linux-gnu'),
               'OPENSSL_CONF': str(config), 'OPENSSL_MODULES': str(self.tools / 'usr/lib/x86_64-linux-gnu/ossl-modules'),
               'LANG': 'C', 'LC_ALL': 'C'}
        self.check(bool(re.search(rb'^\s*x509_extensions\s*=\s*v3_ca\b', configuration, re.M)), name,
                   'Actual image configuration selects inherited v3_ca for self-signed requests')
        fresh = directory / 'fresh'
        fresh.mkdir()
        tls = self.execute_fragment(fresh, env)
        key, cert = tls / 'server.key', tls / 'server.crt'
        public_key = self.command(env, fresh, 'pkey', '-in', str(key), '-pubout')
        cert_key = self.command(env, fresh, 'x509', '-in', str(cert), '-noout', '-pubkey')
        profile = self.certificate(env, fresh, cert)
        self.check((tls / 'bootstrap-owned').is_file() and stat.S_IMODE(key.stat().st_mode) == 0o600
                   and public_key == cert_key and profile['rsa_bits'] == 3072, name,
                   'Fresh bootstrap owns a matching RSA3072 certificate and mode0600 private key')
        self.check(self.end_entity(profile), name,
                   'Fresh certificate has critical CA:false and server key usage plus serverAuth EKU')
        expected_sans = {'DNS:' + HOSTNAME, 'DNS:aegis.local', 'IP:127.0.0.1'} | {'IP:' + a for a in ADDRESSES}
        self.check(set(profile['sans']) == expected_sans, name,
                   'Fresh SAN covers hostname, aegis.local, loopback and every IPv4/IPv6 management address')
        self.command(env, fresh, 'verify', '-CAfile', str(cert), '-purpose', 'sslserver', str(cert))
        self.command(env, fresh, 'x509', '-in', str(cert), '-noout', '-checkend', '86400')
        self.check(True, name, 'Fresh self-signed leaf verifies for server use and is valid beyond one day')
        original_key, original_cert = key.read_bytes(), cert.read_bytes()
        self.execute_fragment(fresh, env)
        self.check(key.read_bytes() == original_key and cert.read_bytes() == original_cert, name,
                   'Repeat execution leaves both private key and certificate bytes unchanged')
        self.check(self.rust_interoperability(cert, key), name,
                   'GET-only reqwest/rustls verifies the generated CA:false self-signed leaf as its trust anchor')

        legacy = directory / 'legacy'
        legacy_tls = legacy / 'state/tls'
        legacy_tls.mkdir(parents=True)
        (legacy_tls / 'server.key').write_bytes(original_key)
        (legacy_tls / 'server.key').chmod(0o600)
        san = ','.join(['DNS:' + HOSTNAME, 'DNS:aegis.local', 'IP:127.0.0.1'] + ['IP:' + a for a in ADDRESSES])
        self.sign(env, legacy, legacy_tls / 'server.key', legacy_tls / 'server.crt', san, False)
        (legacy_tls / 'bootstrap-owned').touch()
        legacy_cert = (legacy_tls / 'server.crt').read_bytes()
        legacy_text = self.command(env, legacy, 'x509', '-in', str(legacy_tls / 'server.crt'),
                                   '-noout', '-ext', 'basicConstraints').decode()
        self.command(env, legacy, 'x509', '-in', str(legacy_tls / 'server.crt'), '-noout', '-checkhost', HOSTNAME)
        for address in ADDRESSES:
            self.command(env, legacy, 'x509', '-in', str(legacy_tls / 'server.crt'), '-noout', '-checkip', address)
        self.check('CA:TRUE' in legacy_text, name,
                   'Legacy owned fixture really inherits CA:true while hostname and management SANs match')
        self.execute_fragment(legacy, env)
        renewed = self.certificate(env, legacy, legacy_tls / 'server.crt')
        self.check((legacy_tls / 'server.key').read_bytes() == original_key
                   and (legacy_tls / 'server.crt').read_bytes() != legacy_cert
                   and (legacy_tls / 'bootstrap-owned').is_file() and self.end_entity(renewed)
                   and set(renewed['sans']) == expected_sans, name,
                   'Legacy owned CA:true certificate renews to the server profile while retaining its existing key')

        custom = directory / 'custom'
        custom_tls = custom / 'state/tls'
        custom_tls.mkdir(parents=True)
        self.command(env, custom, 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
                     '-out', str(custom_tls / 'server.key'))
        (custom_tls / 'server.key').chmod(0o600)
        # A valid DNS-only operator certificate must not acquire bootstrap IP
        # SANs or be replaced merely because DHCP addresses have changed.
        self.sign(env, custom, custom_tls / 'server.key', custom_tls / 'server.crt', 'DNS:' + HOSTNAME, True)
        self.command(env, custom, 'verify', '-CAfile', str(custom_tls / 'server.crt'),
                     '-purpose', 'sslserver', str(custom_tls / 'server.crt'))
        self.command(env, custom, 'x509', '-in', str(custom_tls / 'server.crt'), '-noout', '-checkhost', HOSTNAME)
        custom_profile = self.certificate(env, custom, custom_tls / 'server.crt')
        self.check(self.end_entity(custom_profile) and custom_profile['sans'] == ['DNS:' + HOSTNAME], name,
                   'Custom fixture is a valid server certificate for the chosen hostname without bootstrap IP SANs')
        custom_key, custom_cert = (custom_tls / 'server.key').read_bytes(), (custom_tls / 'server.crt').read_bytes()
        self.execute_fragment(custom, env)
        self.check((custom_tls / 'server.key').read_bytes() == custom_key
                   and (custom_tls / 'server.crt').read_bytes() == custom_cert
                   and not (custom_tls / 'bootstrap-owned').exists(), name,
                   'Valid custom certificate and key remain byte-identical without acquiring an ownership marker')
        return {'name': name, 'configuration_sha256': digest(configuration),
                'fresh_certificate': profile, 'legacy_renewed_certificate': renewed,
                'custom_certificate': custom_profile, 'rust_https_status': 200,
                'rust_https_get_requests': 1, 'temporary_private_material_removed': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--engineering-config', type=Path, required=True)
    parser.add_argument('--expected-engineering-config-sha256', required=True)
    parser.add_argument('--source-initramfs', type=Path, required=True)
    parser.add_argument('--expected-source-initramfs-sha256', required=True)
    parser.add_argument('--rust-probe', type=Path, required=True)
    parser.add_argument('--rust-probe-source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Output must be a new file; preserve earlier regression evidence')
    project = Path(__file__).resolve().parents[2]
    service = project / 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis'
    checks, profiles, origins = [], [], {}
    failure = None
    original_service = service.read_bytes()
    report = {'schema_version': 1, 'scope': 'Exact isolated S40 bootstrap TLS fragment with both image configurations and pinned validation OpenSSL; native image gates separately cover source OpenSSL.',
              'service_sha256': digest(original_service), 'test_script_sha256': digest(Path(__file__).read_bytes()),
              'checks': checks, 'profiles': profiles, 'origins': origins,
              'host_network_configuration_changed': False, 'host_system_files_changed': False,
              'listener_scope': 'temporary loopback HTTPS only', 'model_inference_requests': 0,
              'private_keys_or_tokens_in_report': False}
    try:
        text = original_service.decode()
        if text.count(BEGIN) != 1:
            raise RuntimeError('TLS fragment start marker is missing or ambiguous')
        start = text.index(BEGIN)
        finish = text.index(END, start)
        fragment = text[start:finish]
        report['exact_fragment_sha256'] = digest(fragment.encode())
        engineering = args.engineering_config.read_bytes()
        if digest(engineering) != args.expected_engineering_config_sha256:
            raise RuntimeError('Engineering image configuration differs from the supplied verified digest')
        source, source_origin = source_config(args.source_initramfs, args.expected_source_initramfs_sha256)
        origins['engineering'] = {'image_entry': 'usr/lib/ssl/openssl.cnf', 'configuration_sha256': digest(engineering)}
        origins['source'] = dict(source_origin, configuration_sha256=digest(source))
        tools = args.tool_root.resolve()
        report['openssl_files'] = [{'file': str(p.relative_to(tools)), 'sha256': digest(p.read_bytes())}
                                   for p in (tools / 'usr/bin/openssl', tools / 'usr/lib/x86_64-linux-gnu/libssl.so.3',
                                             tools / 'usr/lib/x86_64-linux-gnu/libcrypto.so.3', tools / 'usr/bin/busybox')]
        report['openssl_version'] = subprocess.check_output(
            [str(tools / 'usr/bin/openssl'), 'version'],
            env={'LD_LIBRARY_PATH': str(tools / 'usr/lib/x86_64-linux-gnu'),
                 'OPENSSL_CONF': '/dev/null', 'LANG': 'C'}, timeout=10, text=True).strip()
        report['rust_probe_sha256'] = digest(args.rust_probe.read_bytes())
        report['rust_probe_source_sha256'] = digest(args.rust_probe_source.read_bytes())
        regression = Regression(tools, fragment, args.rust_probe.resolve(), checks)
        with tempfile.TemporaryDirectory(prefix='aegis-bootstrap-tls-') as temporary:
            base = Path(temporary)
            for name, configuration in [('engineering', engineering), ('source', source)]:
                profiles.append(regression.profile(name, configuration, base / name))
        regression.check(service.read_bytes() == original_service, 'global',
                         'Product service source remains byte-identical after isolated execution')
    except Exception as error:
        failure = str(error) if isinstance(error, RuntimeError) else type(error).__name__
    report.update(passed=sum(c['result'] == 'PASS' for c in checks),
                  failed=sum(c['result'] == 'FAIL' for c in checks), failure=failure,
                  temporary_private_material_removed=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as file:
        json.dump(report, file, indent=2)
        file.write('\n')
    print(json.dumps({'passed': report['passed'], 'failed': report['failed'], 'failure': failure,
                      'profiles_completed': len(profiles)}), flush=True)
    if failure:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
