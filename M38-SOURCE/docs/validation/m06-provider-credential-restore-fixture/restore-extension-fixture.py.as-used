#!/usr/bin/env python3
"""Synthetic installed-restore controls using public APIs and pinned SSH.

This is an optional external QA helper, not appliance code. It never opens a
controller bank. Synthetic credentials use the supported write-only API; their
exact persistence is observed in authenticated, encrypted API exports. The only
remote commands are read-only observations after a strictly pinned administrator
login. All keys belong to the disposable guest; private values never enter its report.
"""
import base64
import copy
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess


ENVIRONMENT = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}
WG_NAME = 'wgrestore'
GEO_SCOPE = 'qa-restore-out'
GEO_NETWORKS = {'ipv4': '192.0.2.0/24', 'ipv6': '2001:db8::/32'}
PROVIDER = {
    'id': 'qa-restore-reference', 'kind': 'openai_compatible',
    'base_url': 'https://127.0.0.1:11435/v1', 'model': 'qa-no-inference',
    'api_key_env': 'AEGIS_QA_RESTORE_TOKEN', 'allow_insecure_http': False,
    'ca_certificate': None, 'timeout_seconds': 5, 'max_response_bytes': 32768,
    'max_evidence_items': 1, 'max_output_tokens': 128, 'structured_output': True,
    'openai_token_parameter': 'max_tokens',
}
MAX_SYNTHETIC_BACKUP_BYTES = 16 * 1024 * 1024
BACKUP_MAGIC = b'AEGISBAK\0\x01'
BACKUP_ITERATIONS = 600_000


def unique_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate object member')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def credential_metadata(value, expected_source, mutation=False):
    """Require a bounded metadata-only status for the one synthetic reference."""
    try:
        if expected_source not in ('missing', 'stored', 'removed', 'environment'):
            raise ValueError('unsupported source')
        allowed = {'generation', 'credential_revision', 'credentials', 'historical_references',
                   'limits', 'values_write_only', 'rotation_applies_to_all_shared_references'}
        if mutation:
            allowed.update(('applied', 'audit_recorded'))
        if not isinstance(value, dict) or set(value) != allowed:
            raise ValueError('status shape')
        if mutation and (value['applied'] is not True or value['audit_recorded'] is not True):
            raise ValueError('mutation acknowledgement')
        for key in ('generation', 'credential_revision'):
            if type(value[key]) is not int or not 0 <= value[key] < 2**64:
                raise ValueError('revision shape')
        if (type(value['historical_references']) is not int
                or not 0 <= value['historical_references'] <= 128
                or value['values_write_only'] is not True
                or value['rotation_applies_to_all_shared_references'] is not True
                or value['limits'] != {'configured_references': 8, 'historical_references': 128,
                                      'value_bytes': 4096}):
            raise ValueError('status bounds')
        rows = value['credentials']
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError('credential inventory')
        expected = {'reference': PROVIDER['api_key_env'], 'provider_ids': [PROVIDER['id']],
                    'source': expected_source, 'present': expected_source in ('stored', 'environment')}
        if rows[0] != expected or type(rows[0].get('present')) is not bool:
            raise ValueError('credential source')
        return {'generation': value['generation'], 'credential_revision': value['credential_revision'],
                'reference': expected['reference'], 'source': expected_source,
                'present': expected['present']}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RuntimeError('Provider credential response is not the expected bounded metadata') from None


def verify_credential_archive(data, passphrase, expected_value, expected_revision):
    """Authenticate a synthetic export and compare one credential without returning it."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    try:
        if (not isinstance(data, (bytes, bytearray)) or not 58 <= len(data) <= MAX_SYNTHETIC_BACKUP_BYTES
                or data[:10] != BACKUP_MAGIC or int.from_bytes(data[10:14], 'big') != BACKUP_ITERATIONS
                or not isinstance(passphrase, str) or not 12 <= len(passphrase.encode()) <= 256
                or type(expected_revision) is not int or not 0 <= expected_revision < 2**64):
            raise ValueError('backup envelope')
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
                or not isinstance(archive['release'], str) or not 1 <= len(archive['release']) <= 128
                or not isinstance(archive['files'], list) or not 1 <= len(archive['files']) <= 128):
            raise ValueError('backup archive')
        names, provider_bytes = set(), None
        for entry in archive['files']:
            if (not isinstance(entry, dict) or set(entry) != {'name', 'sha256', 'data_hex'}
                    or not isinstance(entry['name'], str) or not 1 <= len(entry['name']) <= 512
                    or entry['name'] in names or not isinstance(entry['sha256'], str)
                    or re.fullmatch(r'[0-9a-f]{64}', entry['sha256']) is None
                    or not isinstance(entry['data_hex'], str)
                    or len(entry['data_hex']) % 2
                    or re.fullmatch(r'[0-9a-f]*', entry['data_hex']) is None):
                raise ValueError('backup entry')
            names.add(entry['name'])
            if entry['name'] == 'provider-secrets.json':
                if not 1 <= len(entry['data_hex']) <= 2 * 65536:
                    raise ValueError('credential entry size')
                provider_bytes = bytes.fromhex(entry['data_hex'])
                if hashlib.sha256(provider_bytes).hexdigest() != entry['sha256']:
                    raise ValueError('credential entry digest')
        if provider_bytes is None:
            raise ValueError('credential entry missing')
        store = unique_json(provider_bytes)
        if (not isinstance(store, dict) or set(store) != {'schema_version', 'revision', 'entries'}
                or type(store['schema_version']) is not int or store['schema_version'] != 1
                or type(store['revision']) is not int or store['revision'] != expected_revision
                or not isinstance(store['entries'], dict) or not 1 <= len(store['entries']) <= 128):
            raise ValueError('credential store')
        entry = store['entries'].get(PROVIDER['api_key_env'])
        if expected_value is None:
            if entry != {'state': 'removed'}:
                raise ValueError('removed state mismatch')
            state = 'removed'
        else:
            if (not isinstance(expected_value, str) or not 1 <= len(expected_value) <= 4096
                    or not isinstance(entry, dict) or set(entry) != {'state', 'value'}
                    or entry['state'] != 'stored' or not isinstance(entry['value'], str)
                    or not hmac.compare_digest(entry['value'].encode(), expected_value.encode())):
                raise ValueError('stored value mismatch')
            state = 'stored'
        return {'archive_sha256': hashlib.sha256(data).hexdigest(), 'archive_bytes': len(data),
                'authenticated_decryption': True, 'entry_digest_verified': True,
                'reference': PROVIDER['api_key_env'], 'state': state,
                'credential_revision': expected_revision, 'exact_expected_state_verified': True,
                'credential_value_in_receipt': False}
    except (KeyError, TypeError, ValueError, UnicodeError, InvalidTag):
        raise RuntimeError('Encrypted credential observation failed authentication or exact synthetic-state verification') from None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_digest(value):
    return digest(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def public_host_identity(status):
    host = status.get('host_key') or {}
    public = host.get('public_key')
    if (host.get('available') is not True or not isinstance(public, str)
            or len(public.encode()) > 512
            or re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?\n?', public) is None):
        raise RuntimeError('SSH status does not contain one bounded Ed25519 host key')
    blob = base64.b64decode(public.split()[1], validate=True)
    if (len(blob) != 51 or blob[:19] != b'\0\0\0\x0bssh-ed25519\0\0\0\x20'):
        raise RuntimeError('SSH public host key has an invalid wire encoding')
    fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    if host.get('fingerprint') != fingerprint:
        raise RuntimeError('SSH host fingerprint differs from the independently decoded key')
    return {'public_key': public.strip(), 'fingerprint': fingerprint}


def geo_csv(network):
    prefix = ipaddress.ip_network(network, strict=True)
    return f'"{int(prefix.network_address)}","{int(prefix.broadcast_address)}","US","United States"\n'.encode()


def interval(value, version):
    """Decode nft's documented address, prefix or inclusive range expression."""
    if isinstance(value, str):
        address = ipaddress.ip_address(value)
        if address.version != version:
            raise RuntimeError('Geo native element has the wrong address family')
        return int(address), int(address)
    if not isinstance(value, dict):
        raise RuntimeError('Unsupported Geo native element shape')
    if set(value) == {'prefix'}:
        prefix = value['prefix']
        if (not isinstance(prefix, dict) or set(prefix) != {'addr', 'len'}
                or type(prefix['len']) is not int):
            raise RuntimeError('Malformed native Geo prefix')
        network = ipaddress.ip_network(f"{prefix['addr']}/{prefix['len']}", strict=True)
        if network.version != version:
            raise RuntimeError('Geo native prefix has the wrong address family')
        return int(network.network_address), int(network.broadcast_address)
    if set(value) == {'range'} and isinstance(value['range'], list) and len(value['range']) == 2:
        first, last = (ipaddress.ip_address(item) for item in value['range'])
        if first.version != version or last.version != version or int(first) > int(last):
            raise RuntimeError('Invalid native Geo range')
        return int(first), int(last)
    raise RuntimeError('Unsupported Geo native interval expression')


def native_geo_receipt(value):
    if not isinstance(value, dict) or not isinstance(value.get('nftables'), list):
        raise RuntimeError('Native Geo observation is not nft JSON')
    rows = value['nftables']
    if len(rows) > 256:
        raise RuntimeError('Synthetic native Geo observation exceeds its bound')
    result = {}
    for family, name, nft_type, version in [('ipv4', 'blocked4', 'ipv4_addr', 4),
                                          ('ipv6', 'blocked6', 'ipv6_addr', 6)]:
        sets = [row['set'] for row in rows if isinstance(row, dict)
                and isinstance(row.get('set'), dict) and row['set'].get('name') == name
                and row['set'].get('family') == 'inet' and row['set'].get('table') == 'aegis_geo']
        if len(sets) != 1 or sets[0].get('type') != nft_type or 'interval' not in sets[0].get('flags', []):
            raise RuntimeError('Exact native Geo family set is missing or ambiguous')
        elements = sets[0].get('elem')
        if not isinstance(elements, list) or len(elements) != 1:
            raise RuntimeError('Synthetic native Geo set must contain exactly one interval')
        expected = ipaddress.ip_network(GEO_NETWORKS[family])
        if interval(elements[0], version) != (int(expected.network_address), int(expected.broadcast_address)):
            raise RuntimeError('Restored native Geo interval differs from the uploaded CSV')
        rules = [row['rule'] for row in rows if isinstance(row, dict)
                 and isinstance(row.get('rule'), dict)
                 and row['rule'].get('family') == 'inet' and row['rule'].get('table') == 'aegis_geo'
                 and row['rule'].get('chain') == 'forward'
                 and row['rule'].get('comment') == f'geo:{GEO_SCOPE}:blocked:{family}']
        if len(rules) != 1 or not isinstance(rules[0].get('expr'), list):
            raise RuntimeError('Restored Geo rule is missing or ambiguous')
        expr = rules[0]['expr']
        matches = [item['match'] for item in expr
                   if isinstance(item, dict) and isinstance(item.get('match'), dict)]
        reference = [match for match in matches if match.get('op') == '=='
                     and match.get('right') == '@' + name
                     and match.get('left') == {'payload': {
                         'protocol': 'ip' if version == 4 else 'ip6', 'field': 'daddr'}}]
        interface = [match for match in matches if match.get('op') == '=='
                     and match.get('left') == {'meta': {'key': 'oifname'}}
                     and match.get('right') in ('wan0', {'set': ['wan0']})]
        if len(reference) != 1 or len(interface) != 1 or {'drop': None} not in expr:
            raise RuntimeError('Native Geo interval is not referenced by its expected drop rule')
        result[family] = {'set': name, 'network': str(expected), 'interval_count': 1,
                          'referenced_by_expected_drop': True}
    return result


class PinnedSsh:
    def __init__(self, client_root, library_root):
        client_root, library_root = client_root.resolve(), library_root.resolve()
        loader = library_root / 'usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'
        self.client = client_root / 'usr/bin/ssh'
        self.keygen = client_root / 'usr/bin/ssh-keygen'
        self.paths = {'ssh_loader': loader, 'ssh_client': self.client, 'ssh_keygen': self.keygen}
        for path in self.paths.values():
            if path.is_symlink() or not path.is_file():
                raise RuntimeError('SSH restore verification needs ordinary pinned tool files')
        self.prefix = [str(loader), '--library-path', ':'.join(str(root / 'usr/lib/x86_64-linux-gnu')
                                                             for root in [client_root, library_root])]
        dependencies = set()
        for program in [self.client, self.keygen]:
            result = subprocess.run(self.prefix + ['--list', str(program)], capture_output=True,
                                    text=True, timeout=15, check=True, env=ENVIRONMENT)
            if 'not found' in result.stdout + result.stderr:
                raise RuntimeError('Pinned SSH restore client library closure is incomplete')
            for name in re.findall(r'=> (/[^\n]+?) \(', result.stdout):
                path = Path(name).resolve()
                if not any(path.is_relative_to(root) for root in [client_root, library_root]):
                    raise RuntimeError('SSH restore client resolved an unpinned host library')
                dependencies.add(path)
        self.paths.update({'ssh_library_' + str(index): path for index, path in enumerate(sorted(dependencies))})
        self.identity = None

    def prepare(self, directory):
        self.directory = directory
        directory.mkdir(mode=0o700)
        subprocess.run(self.prefix + [str(self.keygen), '-q', '-t', 'ed25519', '-N', '',
                                     '-C', 'aegis-disposable-restore', '-f', str(directory / 'client-key')],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       timeout=20, check=True, env=ENVIRONMENT)
        (directory / 'client-key').chmod(0o600)
        self.public_key = (directory / 'client-key.pub').read_text().strip()
        if re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2} aegis-disposable-restore', self.public_key) is None:
            raise RuntimeError('Native SSH key generation returned an unexpected public format')

    def pin(self, status):
        identity = public_host_identity(status)
        if self.identity is None:
            self.identity = identity
            known = self.directory / 'known_hosts'
            known.write_text('aegis-restored-ssh ' + identity['public_key'] + '\n')
            known.chmod(0o600)
        elif self.identity != identity:
            raise RuntimeError('Restored SSH host identity differs from its original strict pin')
        return identity

    def read(self, port, command):
        if self.identity is None:
            raise RuntimeError('No SSH host identity was pinned before the connection')
        args = self.prefix + [str(self.client), '-F', '/dev/null', '-T',
            '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no',
            '-o', 'KbdInteractiveAuthentication=no', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'ClearAllForwardings=yes',
            '-o', 'PermitLocalCommand=no', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'HostKeyAlias=aegis-restored-ssh',
            '-o', 'UserKnownHostsFile=' + str(self.directory / 'known_hosts'),
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectionAttempts=1',
            '-o', 'ConnectTimeout=5', '-o', 'ServerAliveInterval=5',
            '-o', 'ServerAliveCountMax=1', '-o', 'LogLevel=ERROR',
            '-i', str(self.directory / 'client-key'), '-p', str(port), 'admin@127.0.0.1', command]
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=20, env=ENVIRONMENT)
        if result.returncode or len(result.stdout) > 262144 or len(result.stderr) > 16384:
            raise RuntimeError('Strictly pinned SSH restore observation failed (exit ' + str(result.returncode) + ')')
        return result.stdout


class RestoreExtensions:
    def __init__(self, tools, directory, port, request, authenticated, check):
        self.tools, self.port = tools, port
        self.request, self.authenticated, self.check = request, authenticated, check
        tools.prepare(directory)
        self.saved, self.observations = {}, []
        self.credential_observations = []
        self.synthetic_credential = secrets.token_urlsafe(32)
        self.credential_observer_passphrase = secrets.token_urlsafe(24)
        self.ssh_config = {'authorized_keys': [tools.public_key], 'password_authentication': False,
                           'login_grace_seconds': 30, 'max_auth_tries': 3, 'max_sessions': 4,
                           'max_startups': 10, 'client_alive_interval_seconds': 60,
                           'client_alive_count_max': 3}

    def get(self, path):
        return self.authenticated(path, timeout=20)

    def mutate(self, path, payload, method='POST', timeout=60):
        code, value = self.request(path, method, payload, timeout=timeout)
        if code != 200:
            # Never echo the request, server payload, key material, or credential.
            raise RuntimeError('Synthetic restore API operation failed: ' + path + ' HTTP ' + str(code))
        return value

    def config(self, name, config, enabled=None):
        payload = {'expected_revision': self.get('/api/policy')['revision'], 'config': config}
        if enabled is not None:
            payload['enabled'] = enabled
        staged = self.mutate('/api/' + name, payload, 'PUT', timeout=600)
        ident = staged.get('commit_id')
        if not isinstance(ident, str) or not ident:
            raise RuntimeError('Restore fixture policy did not return a confirmation transaction')
        if name in ('ssh', 'advanced'):
            if staged.get('confirmation_workspace') != 'interfaces':
                raise RuntimeError('Service restore fixture bypassed its network confirmation workflow')
            self.authenticated('/api/network', lambda value:
                (value.get('pending') or {}).get('id') == ident
                and (value.get('pending') or {}).get('phase') == 'applied', timeout=310)
            confirmed = self.mutate('/api/network/confirm', {'id': ident})
        else:
            confirmed = self.mutate('/api/policy/confirm', {'id': ident})
        self.check(confirmed.get('confirmed') is True,
                   'Synthetic restore ' + name + ' policy is applied and explicitly confirmed')

    def set_providers(self, providers):
        snapshot = self.get('/api/snapshot')
        self.mutate('/api/providers', {'expected_generation': snapshot['generation'],
                                       'providers': providers}, 'PUT')
        self.check(self.get('/api/snapshot')['providers'] == providers,
                   'Synthetic provider reference configuration is saved through the supported API')

    def change_credential(self, value, previous_source):
        before = credential_metadata(self.get('/api/providers/credentials'), previous_source)
        payload = {'reference': PROVIDER['api_key_env'],
                   'expected_generation': before['generation'],
                   'expected_credential_revision': before['credential_revision']}
        if value is None:
            after = self.mutate('/api/providers/credentials/remove', payload)
            source = 'removed'
        else:
            payload['value'] = value
            after = self.mutate('/api/providers/credentials', payload, 'PUT')
            source = 'stored'
        result = credential_metadata(after, source, mutation=True)
        current = credential_metadata(self.get('/api/providers/credentials'), source)
        self.check(result == current
                   and current['generation'] == before['generation']
                   and current['credential_revision'] == before['credential_revision'] + 1,
                   'Write-only provider credential mutation returns consistent advanced revision metadata')
        return current

    def verify_exported_credential(self, data, passphrase, stage, expected_value=None, removed=False):
        expected_source = 'removed' if removed else 'stored'
        metadata = credential_metadata(self.get('/api/providers/credentials'), expected_source)
        if not removed:
            self.check(metadata['credential_revision'] == self.saved['credential_revision'],
                       'Original rotated credential revision is present ' + stage)
        receipt = verify_credential_archive(data, passphrase,
            None if removed else (self.synthetic_credential if expected_value is None else expected_value),
            metadata['credential_revision'])
        self.check(receipt['exact_expected_state_verified'] is True,
                   'Authenticated encrypted export verifies exact synthetic provider ' + expected_source + ' state ' + stage)
        self.credential_observations.append({'stage': stage, **receipt})
        return receipt

    def observe_credential_export(self, stage, expected_value=None, removed=False):
        opened = self.mutate('/api/backup/export', {'passphrase': self.credential_observer_passphrase}, timeout=120)
        ident = opened.get('id')
        total = opened.get('bytes')
        if (not isinstance(ident, str) or not 1 <= len(ident) <= 128
                or type(total) is not int or not 58 <= total <= MAX_SYNTHETIC_BACKUP_BYTES):
            raise RuntimeError('Synthetic credential export ticket exceeds its bounds')
        try:
            data, offset = bytearray(), 0
            while offset < total:
                part = self.mutate('/api/updates/download', {'id': ident, 'offset': offset})
                encoded = part.get('data_hex')
                if (not isinstance(encoded, str) or not 2 <= len(encoded) <= 2 * 262144
                        or len(encoded) % 2 or re.fullmatch(r'[0-9a-f]+', encoded) is None):
                    raise RuntimeError('Synthetic credential archive chunk is malformed or oversized')
                block = bytes.fromhex(encoded)
                if (type(part.get('next_offset')) is not int or part['next_offset'] != offset + len(block)
                        or offset + len(block) > total
                        or part.get('complete') is not (offset + len(block) == total)):
                    raise RuntimeError('Synthetic credential archive chunk does not advance exactly')
                data.extend(block)
                offset += len(block)
            return self.verify_exported_credential(data, self.credential_observer_passphrase,
                                                   stage, expected_value, removed)
        finally:
            self.mutate('/api/updates/delete', {'id': ident})

    def import_geo(self, family):
        data = geo_csv(GEO_NETWORKS[family])
        opened = self.mutate('/api/updates/upload', {'expected_bytes': len(data)})
        size = opened.get('max_chunk_bytes')
        if type(size) is not int or not 1 <= size <= 262144 or not isinstance(opened.get('id'), str):
            raise RuntimeError('Geo restore upload ticket is not bounded')
        for offset in range(0, len(data), size):
            block = data[offset:offset + size]
            chunk = self.mutate('/api/updates/chunk', {'id': opened['id'], 'offset': offset,
                                                     'data_hex': block.hex()})
            if chunk.get('offset') != offset + len(block) or chunk.get('complete') is not (offset + len(block) == len(data)):
                raise RuntimeError('Geo restore upload did not acknowledge its exact bytes')
        imported = self.mutate('/api/geo/import', {'upload_id': opened['id'], 'family': family})
        summary = imported.get('database') or {}
        self.check(imported.get('activated') is False and summary.get('sha256') == digest(data)
                   and summary.get('family') == family and summary.get('row_count') == 1,
                   'Synthetic ' + family + ' restore CSV is parsed inside the running appliance')
        return {'sha256': digest(data), 'bytes': len(data), 'row_count': 1, 'family': family}

    def ca(self):
        value = self.get('/api/utm/ca')
        cert, status = value.get('certificate_pem'), value.get('status') or {}
        if (not isinstance(cert, str) or not 1 <= len(cert.encode()) <= 262144
                or status.get('available') is not True or status.get('private_key_exported') is not False
                or status.get('sha256') != digest(cert.encode())):
            raise RuntimeError('Inspection CA did not pass the native certificate/private-key match check')
        return {'certificate_sha256': status['sha256'], 'native_key_pair_verified': True,
                'private_key_exported': False}

    def wireguard_key(self, name):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        key = X25519PrivateKey.generate()
        secret = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                   serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        stored = self.mutate('/api/advanced/secret', {'id': name, 'value': base64.b64encode(secret).decode()})
        self.check(stored.get('stored') is True and stored.get('id') == name,
                   'A disposable WireGuard key is imported through the protected secret API')
        return base64.b64encode(public).decode()

    def prepare(self):
        policy = self.get('/api/policy')
        self.check(policy['utm']['enabled'] is False and policy['management']['ssh_enabled'] is False,
                   'Fresh QA restore starts with UTM and SSH disabled')
        snapshot = self.get('/api/snapshot')
        patterns = snapshot.get('adaptive_memory', {}).get('patterns', [])
        self.saved['adaptive_pattern_count_before'] = len(patterns)
        self.check(not patterns and not snapshot.get('active_actions'),
                   'QA restore fixture starts without fabricated adaptive memory or active actions')
        self.config('ssh', self.ssh_config, enabled=True)
        self.tools.pin(self.get('/api/ssh'))
        self.saved['geo_databases'] = [self.import_geo(family) for family in ('ipv4', 'ipv6')]
        self.saved['geo'] = {'enabled': True,
            'database_sha256': self.saved['geo_databases'][0]['sha256'],
            'ipv6_database_sha256': self.saved['geo_databases'][1]['sha256'],
            'blocked_countries': ['US'], 'unknown_action': 'allow',
            'scopes': [{'id': GEO_SCOPE, 'enabled': True, 'chain': 'forward',
                        'direction': 'outbound', 'interfaces': ['wan0']}]}
        self.config('geo', self.saved['geo'])
        self.mutate('/api/utm/ca/generate', {'validity_days': 7}, timeout=60)
        self.saved['ca'] = self.ca()
        self.saved['wg_public'] = self.wireguard_key('qa-restore-original')
        # A public-only, endpoint-free peer cannot initiate external traffic.
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        peer = X25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw,
                                                                     serialization.PublicFormat.Raw)
        self.saved['advanced'] = copy.deepcopy(self.get('/api/policy')['advanced'])
        self.saved['advanced']['wireguard'] = [{'name': WG_NAME, 'zone': 'vpn',
            'private_key_id': 'qa-restore-original', 'listen_port': 51837,
            'addresses': ['10.253.77.1/30'], 'mtu': 1420, 'enabled': True,
            'peers': [{'public_key': base64.b64encode(peer).decode(), 'preshared_key_id': None,
                       'endpoint': None, 'allowed_ips': ['10.253.77.2/32'],
                       'keepalive_seconds': 0, 'install_routes': False}]}]
        self.config('advanced', self.saved['advanced'])
        self.set_providers([PROVIDER])
        original = self.change_credential(self.synthetic_credential, 'missing')
        self.saved['credential_revision'] = original['credential_revision']
        self.observe_credential_export('after initial API credential provision')
        previous = self.synthetic_credential
        self.synthetic_credential = secrets.token_urlsafe(32)
        self.check(self.synthetic_credential != previous,
                   'Credential rotation uses a distinct synthetic value')
        rotated = self.change_credential(self.synthetic_credential, 'stored')
        self.saved['credential_revision'] = rotated['credential_revision']
        self.verify('before encrypted export')

    def verify_summary(self, summary):
        self.check(all(summary.get(name) is True for name in [
            'includes_administrator_credential', 'includes_management_certificate',
            'includes_geo_database', 'includes_inspection_authority',
            'includes_vpn_secrets', 'includes_ssh_host_identity']),
            'Authenticated backup inspection includes both extension authority classes and shared credentials')
        self.check(summary.get('includes_provider_secrets') is True,
                   'Backup inspection includes the API-provisioned provider credential authority')
        self.saved['backup_summary'] = {key: value for key, value in summary.items()
                                       if key.startswith('includes_') or key == 'temporary_actions_cleared'}

    def change_before_restore(self):
        self.mutate('/api/utm/ca/generate', {'validity_days': 7}, timeout=60)
        changed_ca = self.ca()
        self.check(changed_ca['certificate_sha256'] != self.saved['ca']['certificate_sha256'],
                   'Inspection CA is materially replaced before encrypted restoration')
        self.config('geo', {'enabled': False, 'database_sha256': None,
                            'ipv6_database_sha256': None, 'blocked_countries': [],
                            'unknown_action': 'allow', 'scopes': []})
        for row in self.saved['geo_databases']:
            removed = self.mutate('/api/geo/delete', {'sha256': row['sha256'],
                'expected_revision': self.get('/api/policy')['revision']})
            self.check(removed.get('removed') is True,
                       'Unselected synthetic ' + row['family'] + ' database is actually deleted before restore')
        status = self.get('/api/geo')
        present = {row.get('sha256') for row in status.get('stored_databases', [])}
        self.check(status.get('stored_database_error') is None
                   and isinstance(status.get('stored_databases'), list)
                   and not present.intersection(row['sha256'] for row in self.saved['geo_databases']),
                   'Both original Geo database files are absent through public status before restore')
        changed_wg_public = self.wireguard_key('qa-restore-replacement')
        replacement = copy.deepcopy(self.saved['advanced'])
        replacement['wireguard'][0]['private_key_id'] = 'qa-restore-replacement'
        self.config('advanced', replacement)
        actual = self.tools.read(self.port, '/usr/bin/wg show ' + WG_NAME + ' public-key').decode().strip()
        self.check(actual == changed_wg_public and actual != self.saved['wg_public'],
                   'Native WireGuard uses the different replacement private key before restore')
        self.change_credential(None, 'stored')
        self.observe_credential_export('after explicit API credential removal before restore', removed=True)
        self.set_providers([])
        self.config('ssh', self.ssh_config, enabled=False)
        ssh = self.get('/api/ssh')
        self.check(ssh.get('enabled') is False and ssh.get('service', {}).get('state') != 'running',
                   'Managed SSH is explicitly disabled before restoration')
        self.observations.append({'stage': 'before restore mutation', 'geo_databases_removed': True,
            'inspection_ca_replaced': True, 'wireguard_public_key_replaced': True,
            'ssh_disabled': True, 'provider_reference_removed': True, 'provider_tombstone_verified': True})

    def verify(self, stage):
        ssh = self.get('/api/ssh')
        self.check(ssh.get('enabled') is True and ssh.get('live') is True
                   and ssh.get('port') == 22 and ssh.get('username') == 'admin'
                   and ssh.get('config') == self.ssh_config
                   and ssh.get('service', {}).get('state') == 'running',
                   'Original managed SSH configuration is running ' + stage)
        identity = self.tools.pin(ssh)
        nonce = secrets.token_hex(16)
        login = self.tools.read(self.port, "printf '%s\\n' " + nonce + '; id -u')
        self.check(login == (nonce + '\n0\n').encode(),
                   'Actual administrator SSH login verifies the original host pin ' + stage)
        advanced = self.get('/api/advanced')
        self.check(advanced.get('live') is True
                   and advanced.get('configuration') == self.saved['advanced']
                   and any(row.get('name') == WG_NAME and row.get('kind') == 'wireguard'
                           and row.get('present') is True and row.get('owned') is True
                           for row in advanced.get('interfaces', [])),
                   'Original WireGuard secret reference and exact owned interface are active ' + stage)
        public = self.tools.read(self.port, '/usr/bin/wg show ' + WG_NAME + ' public-key').decode().strip()
        self.check(public == self.saved['wg_public'],
                   'Native WireGuard proves the original private key through its derived public key ' + stage)
        geo = self.get('/api/geo')
        rows = {row.get('family'): row for row in geo.get('databases', [])}
        self.check(geo.get('config') == self.saved['geo'] and geo.get('live_apply') is True
                   and geo.get('database_error') is None and geo.get('compile_error') is None
                   and geo.get('recovery') is False
                   and geo.get('coverage', {}).get('ipv4') is True
                   and geo.get('coverage', {}).get('ipv6') is True
                   and geo.get('coverage', {}).get('ipv4_sha256') == self.saved['geo_databases'][0]['sha256']
                   and geo.get('coverage', {}).get('ipv6_sha256') == self.saved['geo_databases'][1]['sha256']
                   and all(rows.get(row['family'], {}).get('sha256') == row['sha256']
                           for row in self.saved['geo_databases']),
                   'Both original Geo databases are loaded and selected ' + stage)
        native = self.tools.read(self.port, '/usr/sbin/nft --json list table inet aegis_geo')
        geo_native = native_geo_receipt(json.loads(native))
        self.check(True, 'Both original Geo ranges are active in their native referenced drop sets ' + stage)
        ca = self.ca()
        self.check(ca == self.saved['ca'],
                   'Original inspection CA and its matching private key validate natively ' + stage)
        snapshot = self.get('/api/snapshot')
        self.check(snapshot.get('providers') == [PROVIDER],
                   'Original provider secret-variable reference is active ' + stage)
        credential = self.observe_credential_export(stage)
        patterns = snapshot.get('adaptive_memory', {}).get('patterns', [])
        self.observations.append({'stage': stage, 'host_fingerprint': identity['fingerprint'],
            'ssh_login': True, 'ssh_remote_uid': 0, 'wireguard_public_key': public,
            'wireguard_endpoint': None, 'wireguard_private_bytes_read_back': False,
            'geo_databases': self.saved['geo_databases'], 'native_geo': geo_native,
            'native_geo_json_sha256': digest(native), 'inspection_ca': ca,
            'provider_reference_sha256': json_digest(snapshot['providers']),
            'provider_credential': credential,
            'adaptive_pattern_count': len(patterns),
            'native_nonempty_adaptive_persistence_tested': False})

    def report(self):
        return {'requested': True, 'provisioning': 'supported authenticated APIs only',
            'remote_observation': 'strictly pinned native SSH; read-only wg/nft queries',
            'observations': self.observations, 'backup_summary': self.saved.get('backup_summary'),
            'private_keys_logged_or_retained': False,
            'provider_secret_value_provisioned_or_verified': bool(self.credential_observations),
            'provider_credential_observations': self.credential_observations,
            'provider_secret_scope': 'write-only API provision/rotation/removal and exact value or tombstone from independently authenticated encrypted API exports; no external endpoint or inference credential-use claim',
            'provider_plaintext_written_or_logged': False,
            'nonempty_adaptive_memory_native_restore': False,
            'adaptive_scope': 'no synthetic evidence or private state seeding; separate native coexistence and source restore evidence',
            'wireguard_scope': 'native key-derived identity and owned interface; no tunnel handshake or peer reachability claim',
            'utm_scope': 'native CA certificate/private-key validation; scanning remains a separate native gate'}
