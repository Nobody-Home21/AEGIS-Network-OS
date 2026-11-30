#!/usr/bin/env python3
"""Additive installed credential observations; no guest ownership or provider calls.

The original installer and its retained family/optical callbacks remain owners of
all boots. TERM is a nonsecret, pre-existing environment positive control. It must
be present as TERM=linux in the exact current root actuator both before removal
and after the original disk-only cold boot; absence is a failure, never a skip.
Synthetic stored values and decrypted archives stay in memory. This supplements
cold persistence and authenticated export, not native restoration of a tombstone.
"""
import copy
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl


STORED_REFERENCE = 'AEGIS_QA_INSTALLED_PROVIDER_TOKEN'
ENVIRONMENT_REFERENCE = 'TERM'
PROVIDERS = [dict(
    id=identifier, kind='openai_compatible', base_url='https://127.0.0.1:11435/v1',
    model='qa-no-inference', api_key_env=reference, allow_insecure_http=False,
    ca_certificate=None, timeout_seconds=5, max_response_bytes=32768,
    max_evidence_items=1, max_output_tokens=128, structured_output=True,
    openai_token_parameter='max_tokens')
    for identifier, reference in [('qa-installed-stored', STORED_REFERENCE),
                                  ('qa-installed-term-removal', ENVIRONMENT_REFERENCE)]]
BACKUP_MAGIC = b'AEGISBAK\0\x01'
BACKUP_ITERATIONS = 600_000
# The installed full country database is hex-encoded in the archive. These are
# the product's actual bounds, not the 16-MiB one-row restore fixture's limit.
MAX_BACKUP_BYTES = 768 * 1024 * 1024
MAX_SOURCE_BYTES = 360 * 1024 * 1024
MAX_ARCHIVE_FILES = 4096
MAX_CHUNK_BYTES = 262144
MAX_REPORT_BYTES = 192 * 1024
PROFILE = {
    'name': 'engineering12-current-dataset-installed-credentials',
    'environment_control': 'TERM is a pre-existing nonsecret terminal setting',
    'environment_value_logged': False,
    'environment_injected': False,
    'stored_value_is_synthetic': True,
    'provider_requests': False,
    'additional_boots': 0,
    'additional_service_restarts': 0,
    'product_files_modified': False,
    'native_tombstone_restore_exercised': False,
    'scope': 'Store and rotate a synthetic reference; remove a proven existing environment reference; authenticate exact stored value and removal marker in exports before and after the original installed cold boot',
    'limits': ['This supplement does not restore an archive or claim native removed-marker restore coverage.',
               'Existing update restore fixture restores a stored value before its restart and cold checks.',
               'TERM must be independently present in the owned actuator at each observation; missing or changed TERM fails.',
               'No injected environment is claimed to survive a boot; no inference or external provider request is made.'],
}
ACTUATOR_ARGUMENTS = ['actuator', '--state-dir', '/var/lib/aegis/controller',
                     '--socket', '/run/aegis-control/control.sock', '--apply',
                     '--eve-file', '/var/log/suricata/eve.json']
ACTUATOR_ARGV_DIGESTS = [hashlib.sha256(b'\0'.join(part.encode() for part in [command, *ACTUATOR_ARGUMENTS])
                                     + b'\0').hexdigest() for command in ('aegis', '/usr/bin/aegis')]

# Fixed read-only command. No credential, token or passphrase is interpolated.
# The current ready PID, root UID, executable, exact argv and actuator-ready RPC
# must agree, and PID/start ticks are rechecked after all observations. Only a
# boolean leaves the guest for TERM; no environment contents are emitted.
NATIVE_COMMAND = r'''set -f;
pid=$(cat /run/aegis/controller.pid) || exit 61;
case "$pid" in ''|*[!0-9]*) exit 62;; esac;
[ "$(cat /run/aegis/controller-ready)" = "$pid" ] || exit 63;
start=$(awk '{sub(/^.*\) /, ""); if ($1 != "Z" && $20 ~ /^[0-9]+$/) print $20}' /proc/"$pid"/stat);
case "$start" in ''|*[!0-9]*) exit 64;; esac;
[ "$(readlink /proc/"$pid"/exe)" = /usr/bin/aegis ] || exit 65;
controller=$(sha256sum /proc/"$pid"/exe | cut -d ' ' -f 1);
uid_zero=$(awk '/^Uid:/{n++; ok=($2==0 && $3==0 && $4==0 && $5==0)} END{printf "%d",n==1 && ok}' /proc/"$pid"/status);
argv_exact=0;
case "$(sha256sum /proc/"$pid"/cmdline | cut -d ' ' -f 1)" in @ARGV_HASH_SHORT@|@ARGV_HASH_ABSOLUTE@) argv_exact=1;; esac;
[ "$(wc -c </proc/"$pid"/environ)" -le 131072 ] || exit 66;
term_linux=$(od -An -v -tx1 /proc/"$pid"/environ | awk '{for(i=1;i<=NF;i++) {
 if ($i=="00") {if (substr(record,1,10)=="5445524d3d") {n++; if(record=="5445524d3d6c696e7578") exact++} record=""}
 else record=record $i }} END{printf "%d",n==1 && exact==1 && record==""}');
rpc_ready=0;
if /usr/bin/aegis actuator-ready --socket /run/aegis-control/control.sock --expected-pid "$pid" >/dev/null 2>&1; then rpc_ready=1; fi;
launcher=$(sha256sum /etc/init.d/S40aegis | cut -d ' ' -f 1);
[ -f /var/lib/aegis/controller/tls/server.crt ] && [ ! -L /var/lib/aegis/controller/tls/server.crt ] || exit 67;
tls_sha256=$(/usr/bin/openssl x509 -in /var/lib/aegis/controller/tls/server.crt -outform DER 2>/dev/null | sha256sum | cut -d ' ' -f 1);
boot_id=$(cat /proc/sys/kernel/random/boot_id);
[ "$(cat /run/aegis/controller.pid)" = "$pid" ] && [ "$(cat /run/aegis/controller-ready)" = "$pid" ] || exit 68;
after=$(awk '{sub(/^.*\) /, ""); if ($1 != "Z" && $20 ~ /^[0-9]+$/) print $20}' /proc/"$pid"/stat);
[ "$after" = "$start" ] || exit 69;
process_sha256=$(printf '%s:%s' "$pid" "$start" | sha256sum | cut -d ' ' -f 1);
printf 'controller=%s;launcher=%s;boot_id=%s;process_sha256=%s;uid_zero=%s;argv_exact=%s;term_linux=%s;rpc_ready=%s;tls_sha256=%s;' "$controller" "$launcher" "$boot_id" "$process_sha256" "$uid_zero" "$argv_exact" "$term_linux" "$rpc_ready" "$tls_sha256";
'''.replace('\n', ' ').replace('@ARGV_HASH_SHORT@', ACTUATOR_ARGV_DIGESTS[0]).replace('@ARGV_HASH_ABSOLUTE@', ACTUATOR_ARGV_DIGESTS[1])


def unique_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate object member')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError('nonfinite number')))


def metadata(value, sources, historical, *, mutation=False):
    """Accept only complete public metadata for the exact selected references."""
    try:
        allowed = {'generation', 'credential_revision', 'credentials', 'historical_references',
                   'limits', 'values_write_only', 'rotation_applies_to_all_shared_references'}
        if mutation:
            allowed.update(('applied', 'audit_recorded'))
        if not isinstance(value, dict) or set(value) != allowed:
            raise ValueError('shape')
        if mutation and (value['applied'] is not True or value['audit_recorded'] is not True):
            raise ValueError('acknowledgement')
        for key in ('generation', 'credential_revision'):
            if type(value[key]) is not int or not 0 <= value[key] < 2**64:
                raise ValueError('revision')
        if (type(value['historical_references']) is not int
                or value['historical_references'] != historical
                or type(historical) is not int or not 0 <= historical <= 2
                or value['values_write_only'] is not True
                or value['rotation_applies_to_all_shared_references'] is not True
                or value['limits'] != {'configured_references': 8, 'historical_references': 128,
                                      'value_bytes': 4096}):
            raise ValueError('bounds')
        provider_ids = {p['api_key_env']: [p['id']] for p in PROVIDERS}
        if set(sources) - set(provider_ids) or any(s not in ('missing', 'stored', 'removed', 'environment')
                                                  for s in sources.values()):
            raise ValueError('selected references')
        rows = value['credentials']
        if not isinstance(rows, list) or len(rows) != len(sources):
            raise ValueError('inventory')
        seen = set()
        for row in rows:
            reference = row.get('reference') if isinstance(row, dict) else None
            if reference not in sources or reference in seen:
                raise ValueError('reference')
            seen.add(reference)
            source = sources[reference]
            expected = {'reference': reference, 'provider_ids': provider_ids[reference],
                        'source': source, 'present': source in ('stored', 'environment')}
            if row != expected or type(row['present']) is not bool:
                raise ValueError('source')
        return {key: value[key] for key in ('generation', 'credential_revision', 'historical_references')}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RuntimeError('Installed provider status differs from exact write-only metadata') from None


def backup_file_bound(name):
    """Match the product's explicit backup file classes without filesystem reads."""
    fixed = {'state.json': 8 * 1024 * 1024, 'network.json': 8 * 1024 * 1024,
             'console-password.hash': 512, 'admin-default-password': 512, 'token': 512,
             'tls/server.crt': 524288, 'tls/server.key': 524288, 'tls/bootstrap-owned': 512,
             'provider-secrets.json': 65536, 'detection/index.json': 512 * 1024,
             'sensor/local.rules': 1024 * 1024,
             'ssh-authority/ssh_host_ed25519_key': 4096,
             'ssh-authority/ssh_host_ed25519_key.pub': 512,
             'utm-authority/ca/inspection-ca.pem': 65536,
             'utm-authority/ca/inspection-ca.key': 65536}
    if name in fixed:
        return fixed[name]
    for pattern, bound in (
            (r'provider-ca/[A-Za-z0-9_-]{1,64}\.pem', 524288),
            (r'geo/databases/[0-9a-f]{64}\.csv', 128 * 1024 * 1024),
            (r'geo/databases/[0-9a-f]{64}\.json', 1024 * 1024),
            (r'advanced-authority/secrets/[A-Za-z0-9_-]{1,48}\.key', 128),
            (r'detection/versions/r-[0-9a-f]{64}\.(?:rules|source)', 1024 * 1024)):
        if re.fullmatch(pattern, name):
            return bound
    return None


def verify_archive(data, passphrase, expected_value, expected_revision, expected_release):
    """Authenticate all file bytes and exact synthetic stored/removed entries."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    try:
        if (not isinstance(data, (bytes, bytearray)) or not 58 <= len(data) <= MAX_BACKUP_BYTES
                or data[:10] != BACKUP_MAGIC or int.from_bytes(data[10:14], 'big') != BACKUP_ITERATIONS
                or not isinstance(passphrase, str) or not 12 <= len(passphrase.encode()) <= 256
                or any(ord(c) < 32 or ord(c) == 127 for c in passphrase)
                or not isinstance(expected_value, str) or not 1 <= len(expected_value.encode()) <= 4096
                or type(expected_revision) is not int or not 0 <= expected_revision < 2**64
                or not isinstance(expected_release, str) or not 1 <= len(expected_release) <= 128):
            raise ValueError('envelope')
        data = bytes(data)
        key = hashlib.pbkdf2_hmac('sha256', passphrase.encode(), data[14:30], BACKUP_ITERATIONS, 32)
        plain = AESGCM(key).decrypt(data[30:42], data[42:], data[:42])
        archive = unique_json(plain)
        if (not isinstance(archive, dict) or set(archive) !=
                {'schema_version', 'product', 'created_at', 'release', 'state_schema', 'files'}
                or type(archive['schema_version']) is not int or archive['schema_version'] != 1
                or archive['product'] != 'aegis-network-os'
                or type(archive['state_schema']) is not int or archive['state_schema'] != 4
                or type(archive['created_at']) is not int or not 0 <= archive['created_at'] < 2**64
                or archive['release'] != expected_release
                or not isinstance(archive['files'], list) or not 1 <= len(archive['files']) <= MAX_ARCHIVE_FILES):
            raise ValueError('archive')
        names, provider_bytes, total = set(), None, 0
        for entry in archive['files']:
            if (not isinstance(entry, dict) or set(entry) != {'name', 'sha256', 'data_hex'}
                    or not isinstance(entry['name'], str) or not 1 <= len(entry['name']) <= 512
                    or entry['name'] in names or not isinstance(entry['sha256'], str)
                    or re.fullmatch(r'[0-9a-f]{64}', entry['sha256']) is None
                    or not isinstance(entry['data_hex'], str) or len(entry['data_hex']) % 2):
                raise ValueError('entry')
            name, encoded = entry['name'], entry['data_hex']
            bound = backup_file_bound(name)
            if bound is None or len(encoded) > 2 * bound or re.fullmatch(r'[0-9a-f]*', encoded) is None:
                raise ValueError('entry bound')
            total += len(encoded) // 2
            if total > MAX_SOURCE_BYTES:
                raise ValueError('aggregate bound')
            decoded = bytes.fromhex(encoded)
            if hashlib.sha256(decoded).hexdigest() != entry['sha256']:
                raise ValueError('file digest')
            names.add(name)
            if name == 'provider-secrets.json':
                provider_bytes = decoded
        if provider_bytes is None:
            raise ValueError('missing registry')
        store = unique_json(provider_bytes)
        if (not isinstance(store, dict) or set(store) != {'schema_version', 'revision', 'entries'}
                or type(store['schema_version']) is not int or store['schema_version'] != 1
                or type(store['revision']) is not int or store['revision'] != expected_revision
                or not isinstance(store['entries'], dict)
                or set(store['entries']) != {STORED_REFERENCE, ENVIRONMENT_REFERENCE}):
            raise ValueError('registry')
        entry = store['entries'][STORED_REFERENCE]
        if (not isinstance(entry, dict) or set(entry) != {'state', 'value'}
                or entry['state'] != 'stored' or not isinstance(entry['value'], str)
                or not hmac.compare_digest(entry['value'].encode(), expected_value.encode())
                or store['entries'][ENVIRONMENT_REFERENCE] != {'state': 'removed'}):
            raise ValueError('exact credential states')
        return {'archive_sha256': hashlib.sha256(data).hexdigest(), 'archive_bytes': len(data),
                'authenticated_decryption': True, 'every_file_digest_verified': True,
                'file_count': len(names), 'decoded_source_bytes': total,
                'credential_revision': expected_revision, 'exact_rotated_value_verified': True,
                'exact_removal_marker_verified': True, 'private_values_in_receipt': False,
                'native_restore_exercised': False}
    except (KeyError, TypeError, ValueError, UnicodeError, InvalidTag):
        raise RuntimeError('Installed credential archive failed authentication or exact-state verification') from None


def native_observation(fields, expected):
    required = {'controller', 'launcher', 'boot_id', 'process_sha256', 'uid_zero',
                'argv_exact', 'term_linux', 'rpc_ready', 'tls_sha256'}
    try:
        if (not isinstance(fields, dict) or set(fields) != required
                or fields['controller'] != expected['controller']
                or fields['launcher'] != expected['launcher']
                or any(fields[key] != '1' for key in ('uid_zero', 'argv_exact', 'term_linux', 'rpc_ready'))
                or re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', fields['boot_id']) is None
                or any(re.fullmatch(r'[0-9a-f]{64}', fields[key]) is None
                       for key in ('controller', 'launcher', 'process_sha256', 'tls_sha256'))):
            raise ValueError('native identity')
        return {'controller_sha256': fields['controller'], 'launcher_sha256': fields['launcher'],
                'boot_id_sha256': hashlib.sha256(fields['boot_id'].encode()).hexdigest(),
                'process_identity_sha256': fields['process_sha256'],
                'tls_certificate_der_sha256': fields['tls_sha256'],
                'current_owned_root_actuator': True, 'ready_rpc_matches_pid': True,
                'exact_actuator_argv': True, 'preexisting_term_linux_present': True,
                'environment_contents_logged': False}
    except (KeyError, TypeError, ValueError):
        raise RuntimeError('Live installed credential control is missing or not the exact ready root actuator') from None


def pinned_backup_client(port, certificate_sha256):
    """A bounded loopback-only client pinned by the existing authenticated SSH view."""
    if (type(port) is not int or not 1 <= port <= 65535
            or not isinstance(certificate_sha256, str)
            or re.fullmatch(r'[0-9a-f]{64}', certificate_sha256) is None):
        raise RuntimeError('Invalid installed backup transport binding')
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
            with ssl._create_unverified_context().wrap_socket(raw, server_hostname='192.168.0.240') as tls:
                der = tls.getpeercert(binary_form=True)
        if hashlib.sha256(der).hexdigest() != certificate_sha256:
            raise RuntimeError('certificate pin')
        context = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(der))
    except Exception:
        raise RuntimeError('Installed backup certificate does not match the pinned native observation') from None

    def request(path, payload, token):
        if path not in ('/api/backup/export', '/api/updates/download', '/api/updates/delete'):
            raise RuntimeError('Installed backup transport path is outside its allowlist')
        if not isinstance(token, str) or re.fullmatch(r'[A-Za-z0-9_-]{16,4096}', token) is None:
            raise RuntimeError('Invalid installed backup authorization')
        try:
            body = json.dumps(payload, separators=(',', ':')).encode()
            if len(body) > 4096:
                raise ValueError('request bound')
            headers = ('POST ' + path + ' HTTP/1.1\r\nHost: 192.168.0.240:8443\r\n'
                       'Connection: close\r\nContent-Type: application/json\r\n'
                       'Authorization: Bearer ' + token + '\r\nContent-Length: ' + str(len(body)) + '\r\n\r\n')
            with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname='192.168.0.240') as tls:
                    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() != certificate_sha256:
                        raise ValueError('connection pin')
                    tls.settimeout(120 if path == '/api/backup/export' else 30)
                    tls.sendall(headers.encode() + body)
                    response = http.client.HTTPResponse(tls)
                    response.begin()
                    data = response.read(1024 * 1024 + 1)
                    if response.status != 200 or len(data) > 1024 * 1024:
                        raise ValueError('response')
                    value = unique_json(data)
                    if not isinstance(value, dict):
                        raise ValueError('response shape')
                    return value
        except Exception:
            # Neither submitted values nor HTTP/error bodies enter exceptions.
            raise RuntimeError('Bounded installed credential backup request failed') from None
    return request


class InstalledCredentials:
    def __init__(self, *, api_client, password, frame, expected, release, output, bindings):
        self.api_client, self.password, self.frame = api_client, password, frame
        self.expected, self.release = copy.deepcopy(expected), release
        self.path = Path(output) / 'installed-provider-credentials.json'
        if self.path.exists() or self.path.is_symlink():
            raise RuntimeError('A fresh installed credential report is required')
        self.first_value, self.rotated_value = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.passphrase = secrets.token_urlsafe(32)
        self.private_values = [password, self.first_value, self.rotated_value, self.passphrase]
        if len(set(self.private_values)) != len(self.private_values):
            raise RuntimeError('Distinct synthetic credential material is required')
        self.saved, self.api, self.token = None, None, None
        self.stage = 'prepared'
        self.report = {'schema_version': 1, 'result': 'PENDING', 'profile': copy.deepcopy(PROFILE),
                       'bindings': copy.deepcopy(bindings), 'checks': [], 'observations': [],
                       'initial_provisioning_passed': False, 'cold_boot_passed': False,
                       'failure': None, 'private_values_in_report': False}
        self.save()

    def save(self):
        data = (json.dumps(self.report, sort_keys=True, indent=2) + '\n').encode()
        if len(data) > MAX_REPORT_BYTES or any(value.encode() in data for value in self.private_values if value):
            raise RuntimeError('Installed credential report failed its size or private-value boundary')
        temporary = self.path.with_suffix('.json.tmp')
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(descriptor, 'wb') as target:
                target.write(data)
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def check(self, ok, label):
        self.report['checks'].append({'stage': self.stage, 'test': label, 'result': 'PASS' if ok else 'FAIL'})
        self.save()
        if not ok:
            raise RuntimeError(label)
        print('PASS installed provider credentials:', label, flush=True)

    def connect(self, port):
        self.api = self.api_client(port)
        code, login = self.api('/api/auth/login', 'POST', {'username': 'admin', 'password': self.password})
        if (code != 200 or not isinstance(login, dict) or login.get('default_password') is not False
                or not isinstance(login.get('token'), str)
                or re.fullmatch(r'[A-Za-z0-9_-]{16,4096}', login['token']) is None):
            raise RuntimeError('Saved installed administrator credential is unavailable')
        self.token = login['token']
        if self.token not in self.private_values:
            self.private_values.append(self.token)

    def request(self, path, method='GET', payload=None):
        code, value = self.api(path, method, payload, self.token)
        if code != 200 or not isinstance(value, dict):
            raise RuntimeError('Installed provider API operation was not acknowledged')
        return value

    def native(self, *, cold):
        value = self.request('/api/system/installation')
        self.check(value.get('state', {}).get('persistent') is True
                   and value.get('state', {}).get('mounted') is True
                   and value.get('state', {}).get('device_identity_matches') is True
                   and value.get('boot', {}).get('source') == ('installed_disk' if cold else 'live_media')
                   and value.get('immutable_root', {}).get('payload_sha256') == self.expected['root'],
                   'Credential observation belongs to the exact persistent image and expected boot source')
        observed = native_observation(self.frame(NATIVE_COMMAND), self.expected)
        self.check(True, 'Exact current root actuator has the required nonsecret pre-existing TERM control')
        return observed

    def change(self, reference, value, sources, historical):
        before = metadata(self.request('/api/providers/credentials'), sources, historical)
        payload = {'reference': reference, 'expected_generation': before['generation'],
                   'expected_credential_revision': before['credential_revision']}
        after_sources = dict(sources, **{reference: 'removed' if value is None else 'stored'})
        after_historical = historical + int(sources[reference] in ('missing', 'environment'))
        if value is None:
            reply = self.request('/api/providers/credentials/remove', 'POST', payload)
        else:
            payload['value'] = value
            reply = self.request('/api/providers/credentials', 'PUT', payload)
        after = metadata(reply, after_sources, after_historical, mutation=True)
        current = metadata(self.request('/api/providers/credentials'), after_sources, after_historical)
        self.check(after == current and after['generation'] == before['generation']
                   and after['credential_revision'] == before['credential_revision'] + 1,
                   'Write-only mutation advances only its acknowledged credential revision')
        return current, after_sources, after_historical

    def observe_export(self, port, native, expected_metadata):
        request = pinned_backup_client(port, native['tls_certificate_der_sha256'])
        opened = request('/api/backup/export', {'passphrase': self.passphrase}, self.token)
        ident = opened.get('id')
        if not isinstance(ident, str) or re.fullmatch(r'[A-Za-z0-9_-]{1,128}', ident) is None:
            raise RuntimeError('Installed credential export has no bounded ticket')
        try:
            total = opened.get('bytes')
            if (type(total) is not int or not 58 <= total <= MAX_BACKUP_BYTES
                    or type(opened.get('chunk_bytes')) is not int or opened['chunk_bytes'] != MAX_CHUNK_BYTES):
                raise RuntimeError('Installed credential export exceeds its supported bounds')
            data, offset = bytearray(), 0
            while offset < total:
                part = request('/api/updates/download', {'id': ident, 'offset': offset}, self.token)
                if set(part) != {'id', 'offset', 'next_offset', 'complete', 'data_hex'}:
                    raise RuntimeError('Installed credential archive chunk shape differs')
                encoded = part['data_hex']
                if (part['id'] != ident or type(part['offset']) is not int or part['offset'] != offset
                        or not isinstance(encoded, str) or not 2 <= len(encoded) <= 2 * MAX_CHUNK_BYTES
                        or len(encoded) % 2 or re.fullmatch(r'[0-9a-f]+', encoded) is None):
                    raise RuntimeError('Installed credential archive chunk is malformed')
                block = bytes.fromhex(encoded)
                if (type(part['next_offset']) is not int or part['next_offset'] != offset + len(block)
                        or offset + len(block) > total
                        or part['complete'] is not (offset + len(block) == total)):
                    raise RuntimeError('Installed credential archive chunk does not advance exactly')
                data.extend(block)
                offset += len(block)
            receipt = verify_archive(data, self.passphrase, self.rotated_value,
                                     expected_metadata['credential_revision'], self.release)
            current = metadata(self.request('/api/providers/credentials'),
                               {STORED_REFERENCE: 'stored', ENVIRONMENT_REFERENCE: 'removed'}, 2)
            self.check(current == expected_metadata, 'Credential revision remains exact throughout authenticated export')
            return receipt
        finally:
            if request('/api/updates/delete', {'id': ident}, self.token) != {'deleted': True}:
                raise RuntimeError('Owned installed credential export ticket was not deleted')

    def failure(self, error):
        self.report['result'] = 'FAIL'
        self.report['failure'] = {'stage': self.stage, 'type': type(error).__name__}
        self.save()
        raise RuntimeError('Installed provider credential supplement failed (' + type(error).__name__ + ')') from None

    def setup(self, port):
        self.stage = 'initial_installed_credential_setup'
        try:
            self.check(self.saved is None and not self.report['initial_provisioning_passed'],
                       'The additive initial credential callback executes once')
            self.connect(port)
            snapshot = self.request('/api/snapshot')
            self.check(snapshot.get('providers') == [], 'Disposable installed fixture starts without configured providers')
            empty = metadata(self.request('/api/providers/credentials'), {}, 0)
            self.check(empty['credential_revision'] == 0 and empty['generation'] == snapshot.get('generation'),
                       'Disposable installed fixture starts without foreign credential history')
            self.request('/api/providers', 'PUT', {'expected_generation': snapshot['generation'],
                                                  'providers': copy.deepcopy(PROVIDERS)})
            configured = self.request('/api/snapshot')
            self.check(configured.get('providers') == PROVIDERS,
                       'Both explicit loopback-only provider references are saved without inference')
            positive = self.native(cold=False)
            sources = {STORED_REFERENCE: 'missing', ENVIRONMENT_REFERENCE: 'environment'}
            initial = metadata(self.request('/api/providers/credentials'), sources, 0)
            self.check(initial['credential_revision'] == 0 and initial['generation'] == configured.get('generation'),
                       'Missing synthetic reference and available environment control are proven before mutation')
            _, sources, historical = self.change(STORED_REFERENCE, self.first_value, sources, 0)
            _, sources, historical = self.change(STORED_REFERENCE, self.rotated_value, sources, historical)
            current, sources, historical = self.change(ENVIRONMENT_REFERENCE, None, sources, historical)
            removed = self.native(cold=False)
            self.check(removed == positive, 'Removing the environment reference leaves the same ready actuator and TERM environment intact')
            exported = self.observe_export(port, removed, current)
            self.saved = {'metadata': current, 'native': removed}
            self.report['observations'].append({'stage': self.stage, 'native': removed,
                'positive_environment_source_proven_before_removal': True,
                'stored_then_rotated': True, 'removed_while_environment_present': True,
                'credential_metadata': current, 'encrypted_export': exported})
            self.report['initial_provisioning_passed'] = True
            self.save()
        except Exception as error:
            self.failure(error)

    def cold(self, port):
        self.stage = 'original_installed_cold_boot'
        try:
            self.check(self.saved is not None and self.report['initial_provisioning_passed'] is True
                       and not self.report['cold_boot_passed'], 'The original installed cold credential callback executes once after setup')
            self.connect(port)
            self.check(self.request('/api/snapshot').get('providers') == PROVIDERS,
                       'Both saved provider references persist across the original installed cold boot')
            native = self.native(cold=True)
            self.check(native['boot_id_sha256'] != self.saved['native']['boot_id_sha256'],
                       'Credential persistence is observed in a distinct real cold-boot epoch')
            current = metadata(self.request('/api/providers/credentials'),
                               {STORED_REFERENCE: 'stored', ENVIRONMENT_REFERENCE: 'removed'}, 2)
            self.check(current == self.saved['metadata'],
                       'Exact stored and removed metadata revision survives while TERM is independently present')
            exported = self.observe_export(port, native, current)
            self.report['observations'].append({'stage': self.stage, 'native': native,
                'distinct_cold_boot_verified': True, 'stored_and_removed_metadata_persisted': True,
                'removed_while_environment_present': True, 'credential_metadata': current,
                'encrypted_export': exported})
            self.report['cold_boot_passed'] = True
            self.save()
        except Exception as error:
            self.failure(error)

    def wrap_initial(self, callback):
        def ready(port, fallback):
            value = callback(port, fallback)
            self.setup(port)
            return value
        return ready

    def wrap_cold(self, callback):
        def ready(port, fallback):
            value = callback(port, fallback)
            self.cold(port)
            return value
        return ready

    def require_complete(self):
        self.check(self.report['initial_provisioning_passed'] is True and self.report['cold_boot_passed'] is True,
                   'Both additive credential checkpoints completed within the unchanged installed boot sequence')

    def finish(self, *, parent_failure, inputs_unchanged):
        self.report['result'] = ('PASS' if self.report['initial_provisioning_passed'] is True
            and self.report['cold_boot_passed'] is True and self.report['failure'] is None
            and parent_failure is None and inputs_unchanged is True else 'FAIL')
        self.report['all_bound_inputs_unchanged'] = inputs_unchanged is True
        self.report['original_installer_aggregate_failed'] = parent_failure is not None
        self.save()
        return {'result': self.report['result'], 'report': str(self.path),
                'report_sha256': hashlib.sha256(self.path.read_bytes()).hexdigest(),
                'additional_checks': len(self.report['checks']), 'additional_boots': 0,
                'native_tombstone_restore_exercised': False, 'private_values_in_report': False}
