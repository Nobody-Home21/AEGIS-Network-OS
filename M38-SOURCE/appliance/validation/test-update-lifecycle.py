#!/usr/bin/env python3
"""Diagnostic identity/crypto controls; no guest, network, or product mutation."""
import gzip
import base64
import copy
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    'update_lifecycle', Path(__file__).with_name('update-lifecycle-check.py'))
LIFECYCLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LIFECYCLE)
EXTENSION_SPEC = importlib.util.spec_from_file_location(
    'restore_extension_fixture', Path(__file__).with_name('restore-extension-fixture.py'))
EXTENSIONS = importlib.util.module_from_spec(EXTENSION_SPEC)
EXTENSION_SPEC.loader.exec_module(EXTENSIONS)
BASELINE = {'schema_version': 1, 'product': 'aegis-network-os',
            'architecture': 'x86_64', 'compatibility': 'aegis-x86_64-grub-v1',
            'version': '0.3.0', 'sequence': 300, 'state_schema': 1}


def entry(name, data, mode=0o100644, uid=0, gid=0, links=1):
    name = name.encode() + b'\0'
    fields = [1, mode, uid, gid, links, 0, len(data), 0, 0, 0, 0, len(name), 0]
    header = b'070701' + b''.join(f'{field:08x}'.encode() for field in fields)
    return header + name + b'\0' * ((-110-len(name)) % 4) + data + b'\0' * (-len(data) % 4)


def archive(*entries):
    return gzip.compress(b''.join(entries) + entry('TRAILER!!!', b'', mode=0), mtime=0)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.source = self.directory / 'baseline.gz'

    def write(self, *entries):
        self.source.write_bytes(archive(*entries))

    def test_reads_exact_baseline_and_derives_both_later_identities(self):
        self.write(entry('etc/aegis/release.json', json.dumps(BASELINE).encode()))
        baseline = LIFECYCLE.read_identity(self.source)
        self.assertEqual(baseline, BASELINE)
        first, second = LIFECYCLE.candidate_identities(baseline)
        self.assertEqual((first['sequence'], second['sequence']), (301, 302))
        self.assertEqual(first['version'], '0.3.0-lifecycle.301')
        self.assertEqual(second['version'], '0.3.0-lifecycle.302')
        self.assertEqual(BASELINE['sequence'], 300)

    def test_repack_changes_identity_only_and_round_trips(self):
        payload = entry('usr/bin/example', b'unchanged product bytes\0\xff', mode=0o100755)
        self.write(entry('./etc/aegis/release.json', json.dumps(BASELINE).encode()), payload)
        target = self.directory / 'candidate.gz'
        candidate = LIFECYCLE.candidate_identities(BASELINE)[0]
        LIFECYCLE.repack_identity(self.source, target, candidate)
        self.assertEqual(LIFECYCLE.read_identity(target), candidate)
        self.assertIn(payload, gzip.decompress(target.read_bytes()))
        self.assertEqual(LIFECYCLE.read_identity(self.source), BASELINE)

    def test_generation_four_candidates_preserve_compatibility_without_cross_generation_downgrade(self):
        baseline = dict(BASELINE, version='0.6.0', sequence=600, state_schema=4)
        first, second = LIFECYCLE.candidate_identities(baseline)
        self.assertEqual((first['sequence'],second['sequence']), (601,602))
        self.assertEqual((first['state_schema'],second['state_schema']), (4,4))
        for generation in (1,2,3,5):
            with self.assertRaises(RuntimeError):
                LIFECYCLE.validate_identity(dict(baseline,state_schema=generation))

    def test_duplicate_missing_unsafe_and_truncated_identity_rejected(self):
        identity = entry('etc/aegis/release.json', json.dumps(BASELINE).encode())
        for content in (archive(identity, identity), archive(),
                        archive(entry('etc/aegis/release.json', b'{}', mode=0o120777)),
                        archive(entry('etc/aegis/release.json', json.dumps(BASELINE).encode(), uid=1)),
                        archive(entry('etc/aegis/release.json', json.dumps(BASELINE).encode(), mode=0o100666)),
                        gzip.compress(gzip.decompress(archive(identity))[:-7], mtime=0)):
            with self.subTest(content_size=len(content)):
                self.source.write_bytes(content)
                with self.assertRaises((RuntimeError, ValueError)):
                    LIFECYCLE.read_identity(self.source)

    def test_unsupported_identity_and_sequence_exhaustion_rejected(self):
        for changes in ({'sequence': True}, {'sequence': 0}, {'sequence': 2**64},
                        {'state_schema': 2}, {'version': 'shell;input'},
                        {'unexpected': True}):
            with self.subTest(changes=changes):
                with self.assertRaises(RuntimeError):
                    LIFECYCLE.validate_identity(dict(BASELINE, **changes))
        with self.assertRaises(RuntimeError):
            LIFECYCLE.candidate_identities(dict(BASELINE, sequence=2**64-2))


def geo_readback():
    rows = []
    for family, name, nft_type, address, prefix in [
            ('ipv4', 'blocked4', 'ipv4_addr', '192.0.2.0', 24),
            ('ipv6', 'blocked6', 'ipv6_addr', '2001:db8::', 32)]:
        rows.append({'set': {'family': 'inet', 'table': 'aegis_geo', 'name': name,
                            'type': nft_type, 'flags': ['interval'],
                            'elem': [{'prefix': {'addr': address, 'len': prefix}}]}})
        rows.append({'rule': {'family': 'inet', 'table': 'aegis_geo', 'chain': 'forward',
                             'comment': 'geo:qa-restore-out:blocked:' + family,
                             'expr': [{'match': {'left': {'payload': {'protocol': 'ip' if family == 'ipv4' else 'ip6', 'field': 'daddr'}},
                                                'op': '==', 'right': '@' + name}},
                                      {'match': {'left': {'meta': {'key': 'oifname'}},
                                                 'op': '==', 'right': {'set': ['wan0']}}},
                                      {'counter': {'packets': 0, 'bytes': 0}}, {'drop': None}]}})
    return {'nftables': rows}


class RestoreExtensionGuards(unittest.TestCase):
    def test_dual_family_geo_accepts_equivalent_exact_prefix_and_inclusive_range(self):
        value = geo_readback()
        prefix_result = EXTENSIONS.native_geo_receipt(value)
        for row in value['nftables']:
            if 'set' in row:
                prefix = row['set']['elem'][0]['prefix']
                network = ipaddress.ip_network(f"{prefix['addr']}/{prefix['len']}")
                row['set']['elem'] = [{'range': [str(network.network_address), str(network.broadcast_address)]}]
        self.assertEqual(EXTENSIONS.native_geo_receipt(value), prefix_result)
        self.assertEqual(set(prefix_result), {'ipv4', 'ipv6'})

    def test_geo_missing_ambiguous_wrong_range_or_unreferenced_rule_is_refused(self):
        variants = []
        missing = geo_readback(); missing['nftables'].pop(); variants.append(missing)
        duplicate = geo_readback(); duplicate['nftables'].append(copy.deepcopy(duplicate['nftables'][0])); variants.append(duplicate)
        wrong = geo_readback(); wrong['nftables'][0]['set']['elem'][0]['prefix']['len'] = 25; variants.append(wrong)
        wrong_family = geo_readback(); wrong_family['nftables'][2]['set']['type'] = 'ipv4_addr'; variants.append(wrong_family)
        wrong_table = geo_readback(); wrong_table['nftables'][0]['set']['table'] = 'foreign'; variants.append(wrong_table)
        allow = geo_readback(); allow['nftables'][1]['rule']['expr'][-1] = {'accept': None}; variants.append(allow)
        unused = geo_readback(); unused['nftables'][1]['rule']['expr'][0]['match']['right'] = '@other'; variants.append(unused)
        wrong_field = geo_readback(); wrong_field['nftables'][1]['rule']['expr'][0]['match']['left']['payload']['field'] = 'saddr'; variants.append(wrong_field)
        wrong_interface = geo_readback(); wrong_interface['nftables'][1]['rule']['expr'][1]['match']['right'] = 'lan0'; variants.append(wrong_interface)
        malformed = geo_readback(); malformed['nftables'][2]['set']['elem'] = [{'range': ['2001:db8:ffff::', '2001:db8::']}]; variants.append(malformed)
        for value in [None, {}, {'nftables': 'invalid'}] + variants:
            with self.subTest(value=value):
                with self.assertRaises((RuntimeError, ValueError)):
                    EXTENSIONS.native_geo_receipt(value)

    def test_synthetic_ipv6_csv_preserves_full_decimal_integer_endpoints(self):
        data = EXTENSIONS.geo_csv('2001:db8::/32')
        fields = data.decode().strip().split(',')
        self.assertEqual(int(fields[0].strip('"')), int(ipaddress.ip_address('2001:db8::')))
        self.assertEqual(int(fields[1].strip('"')), int(ipaddress.ip_address('2001:db8:ffff:ffff:ffff:ffff:ffff:ffff')))
        self.assertGreater(int(fields[0].strip('"')), 2**53)
        self.assertEqual(fields[2:], ['"US"', '"United States"'])

    def test_host_fingerprint_is_derived_and_malformed_or_substituted_keys_fail(self):
        blob = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes(range(32))
        public = 'ssh-ed25519 ' + base64.b64encode(blob).decode() + ' qa-public-control'
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
        status = {'host_key': {'available': True, 'public_key': public, 'fingerprint': fingerprint}}
        self.assertEqual(EXTENSIONS.public_host_identity(status)['fingerprint'], fingerprint)
        for changed in [dict(status['host_key'], fingerprint='SHA256:wrong'),
                        dict(status['host_key'], available=False),
                        dict(status['host_key'], public_key=public + '\nmalicious host line'),
                        dict(status['host_key'], public_key='ssh-ed25519 ' + base64.b64encode(blob[:-1]).decode()),
                        dict(status['host_key'], public_key=public + 'x'*512)]:
            with self.subTest(changed=changed):
                with self.assertRaises((RuntimeError, ValueError)):
                    EXTENSIONS.public_host_identity({'host_key': changed})

    def test_backup_summary_cannot_claim_absent_extension_or_provider_secret(self):
        instance = object.__new__(EXTENSIONS.RestoreExtensions)
        instance.saved = {}
        instance.check = lambda value, message: self.assertTrue(value, message)
        good = {name: True for name in ['includes_administrator_credential', 'includes_management_certificate',
                'includes_geo_database', 'includes_inspection_authority', 'includes_vpn_secrets',
                'includes_ssh_host_identity']}
        good['includes_provider_secrets'] = True
        instance.verify_summary(good)
        for field in good:
            bad = dict(good); bad[field] = not bad[field]
            with self.subTest(field=field), self.assertRaises(AssertionError):
                instance.verify_summary(bad)

    def test_failed_secret_api_does_not_echo_private_request_or_server_payload(self):
        instance = object.__new__(EXTENSIONS.RestoreExtensions)
        instance.request = lambda *args, **kwargs: (422, {'error': 'private-server-value'})
        with self.assertRaises(RuntimeError) as result:
            instance.mutate('/api/advanced/secret', {'id': 'fixture', 'value': 'private-request-value'})
        self.assertNotIn('private-', str(result.exception))
        self.assertIn('HTTP 422', str(result.exception))


SYNTHETIC_PASSWORD = 'Known synthetic archive test passphrase'
SYNTHETIC_VALUE = 'known-unit-fixture-value-not-a-provider-key'


def credential_status(source='stored', revision=2):
    return {'generation': 7, 'credential_revision': revision,
            'credentials': [{'reference': EXTENSIONS.PROVIDER['api_key_env'],
                             'provider_ids': [EXTENSIONS.PROVIDER['id']],
                             'source': source, 'present': source in ('stored', 'environment')}],
            'historical_references': 1,
            'limits': {'configured_references': 8, 'historical_references': 128, 'value_bytes': 4096},
            'values_write_only': True, 'rotation_applies_to_all_shared_references': True}


def encrypted_credential_control(entry=None, revision=2, change_archive=None, raw_store=None):
    """Known synthetic, deterministic observer inputs; never used as an appliance backup."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    store = {'schema_version': 1, 'revision': revision,
             'entries': {EXTENSIONS.PROVIDER['api_key_env']:
                         entry if entry is not None else {'state': 'stored', 'value': SYNTHETIC_VALUE}}}
    raw = json.dumps(store, separators=(',', ':')).encode() if raw_store is None else raw_store
    archive = {'schema_version': 1, 'product': 'aegis-network-os', 'created_at': 123,
               'release': '0.6.0', 'state_schema': 4,
               'files': [{'name': 'provider-secrets.json', 'sha256': hashlib.sha256(raw).hexdigest(),
                          'data_hex': raw.hex()}]}
    if change_archive:
        change_archive(archive)
    salt, nonce = bytes(range(16)), bytes(range(12))
    header = EXTENSIONS.BACKUP_MAGIC + (600000).to_bytes(4, 'big') + salt + nonce
    key = hashlib.pbkdf2_hmac('sha256', SYNTHETIC_PASSWORD.encode(), salt, 600000, 32)
    return header + AESGCM(key).encrypt(nonce, json.dumps(archive).encode(), header)


class CredentialRestoreObserverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stored = encrypted_credential_control()
        cls.removed = encrypted_credential_control({'state': 'removed'}, revision=3)

    def test_authenticated_exact_stored_and_removed_observations_never_return_values(self):
        stored = EXTENSIONS.verify_credential_archive(self.stored, SYNTHETIC_PASSWORD, SYNTHETIC_VALUE, 2)
        removed = EXTENSIONS.verify_credential_archive(self.removed, SYNTHETIC_PASSWORD, None, 3)
        self.assertTrue(stored['exact_expected_state_verified'] and removed['exact_expected_state_verified'])
        self.assertEqual((stored['state'], removed['state']), ('stored', 'removed'))
        self.assertEqual(stored['archive_sha256'], hashlib.sha256(self.stored).hexdigest())
        self.assertNotIn(SYNTHETIC_VALUE, json.dumps([stored, removed]))
        self.assertNotIn(SYNTHETIC_PASSWORD, json.dumps([stored, removed]))

    def test_wrong_value_revision_tombstone_password_and_ciphertext_are_refused_privately(self):
        changed = bytearray(self.stored); changed[-1] ^= 1
        cases = [(self.stored, SYNTHETIC_PASSWORD, 'different-known-fixture-value', 2),
                 (self.stored, SYNTHETIC_PASSWORD, SYNTHETIC_VALUE, 3),
                 (self.stored, SYNTHETIC_PASSWORD, None, 2),
                 (self.removed, SYNTHETIC_PASSWORD, SYNTHETIC_VALUE, 3),
                 (self.stored, 'wrong synthetic passphrase', SYNTHETIC_VALUE, 2),
                 (changed, SYNTHETIC_PASSWORD, SYNTHETIC_VALUE, 2)]
        for index, args in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(RuntimeError) as caught:
                EXTENSIONS.verify_credential_archive(*args)
            self.assertNotIn(SYNTHETIC_VALUE, str(caught.exception))
            self.assertNotIn(SYNTHETIC_PASSWORD, str(caught.exception))

    def test_unbounded_or_unsupported_envelope_is_rejected_before_key_derivation(self):
        weak = bytearray(self.stored); weak[10:14] = (1).to_bytes(4, 'big')
        expensive = bytearray(self.stored); expensive[10:14] = (2**32 - 1).to_bytes(4, 'big')
        invalid_magic = bytearray(self.stored); invalid_magic[0] ^= 1
        cases = [b'', self.stored[:57], weak, expensive, invalid_magic,
                 b'x' * (EXTENSIONS.MAX_SYNTHETIC_BACKUP_BYTES + 1)]
        with patch.object(EXTENSIONS.hashlib, 'pbkdf2_hmac', side_effect=AssertionError('unexpected KDF')):
            for index, data in enumerate(cases):
                with self.subTest(case=index), self.assertRaises(RuntimeError):
                    EXTENSIONS.verify_credential_archive(data, SYNTHETIC_PASSWORD, SYNTHETIC_VALUE, 2)

    def test_authenticated_wrong_archive_digest_duplicates_and_store_schema_are_refused(self):
        mutations = [lambda a: a.update(product='another-product'),
                     lambda a: a.update(state_schema=3),
                     lambda a: a['files'][0].update(sha256='0' * 64),
                     lambda a: a['files'].append(copy.deepcopy(a['files'][0])),
                     lambda a: a['files'][0].update(name='state.json')]
        for index, mutate in enumerate(mutations):
            data = encrypted_credential_control(change_archive=mutate)
            with self.subTest(case=index), self.assertRaises(RuntimeError):
                EXTENSIONS.verify_credential_archive(data, SYNTHETIC_PASSWORD, SYNTHETIC_VALUE, 2)
        for raw in [b'{"schema_version":1,"revision":2,"revision":2,"entries":{}}',
                    b'{"schema_version":1,"revision":true,"entries":{}}',
                    json.dumps({EXTENSIONS.PROVIDER['api_key_env']: SYNTHETIC_VALUE}).encode()]:
            data = encrypted_credential_control(raw_store=raw)
            with self.assertRaises(RuntimeError):
                EXTENSIONS.verify_credential_archive(data, SYNTHETIC_PASSWORD, SYNTHETIC_VALUE, 2)

    def test_metadata_refuses_values_wrong_reference_ambiguous_rows_and_boolean_revision(self):
        self.assertEqual(EXTENSIONS.credential_metadata(credential_status(), 'stored')['credential_revision'], 2)
        variants = []
        value = credential_status(); value['value'] = SYNTHETIC_VALUE; variants.append(value)
        value = credential_status(); value['credentials'][0]['value'] = SYNTHETIC_VALUE; variants.append(value)
        value = credential_status(); value['credential_revision'] = True; variants.append(value)
        value = credential_status(); value['credentials'][0]['reference'] = 'OTHER'; variants.append(value)
        value = credential_status(); value['credentials'].append(copy.deepcopy(value['credentials'][0])); variants.append(value)
        value = credential_status(); value['credentials'][0]['present'] = 1; variants.append(value)
        variants.append(credential_status('removed'))
        for index, value in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(RuntimeError) as caught:
                EXTENSIONS.credential_metadata(value, 'stored')
            self.assertNotIn(SYNTHETIC_VALUE, str(caught.exception))
        for extra in [{'applied': False, 'audit_recorded': True},
                      {'applied': True, 'audit_recorded': False},
                      {'applied': True, 'audit_recorded': True, 'warning': 'unexpected warning'}]:
            with self.assertRaises(RuntimeError):
                EXTENSIONS.credential_metadata(dict(credential_status(), **extra), 'stored', mutation=True)

    def test_mutation_uses_both_live_revisions_and_checks_write_only_response(self):
        instance = object.__new__(EXTENSIONS.RestoreExtensions)
        instance.check = lambda value, message: self.assertTrue(value, message)
        observations = iter([credential_status('missing', 0), credential_status('stored', 1)])
        instance.get = lambda path: next(observations)
        calls = []
        def mutate(path, body, method='POST'):
            calls.append((path, dict(body), method))
            return dict(credential_status('stored', 1), applied=True, audit_recorded=True)
        instance.mutate = mutate
        result = instance.change_credential(SYNTHETIC_VALUE, 'missing')
        self.assertEqual(result['credential_revision'], 1)
        self.assertEqual(calls[0][0::2], ('/api/providers/credentials', 'PUT'))
        self.assertEqual(calls[0][1]['expected_generation'], 7)
        self.assertEqual(calls[0][1]['expected_credential_revision'], 0)
        self.assertTrue(calls[0][1]['value'] == SYNTHETIC_VALUE)
        self.assertNotIn(SYNTHETIC_VALUE, json.dumps(result))

    def test_bad_archive_chunk_still_deletes_only_its_own_export_ticket(self):
        instance = object.__new__(EXTENSIONS.RestoreExtensions)
        instance.credential_observer_passphrase = SYNTHETIC_PASSWORD
        calls = []
        def mutate(path, body, method='POST', timeout=60):
            calls.append((path, body))
            if path == '/api/backup/export':
                return {'id': 'fixture-ticket', 'bytes': 100}
            if path == '/api/updates/download':
                return {'data_hex': 'aa', 'next_offset': 0, 'complete': False}
            if path == '/api/updates/delete':
                return {'deleted': True}
            raise AssertionError('unexpected path')
        instance.mutate = mutate
        with self.assertRaises(RuntimeError):
            instance.observe_credential_export('unit malformed chunk')
        self.assertEqual(calls[-1], ('/api/updates/delete', {'id': 'fixture-ticket'}))


if __name__ == '__main__':
    unittest.main(verbosity=2)
