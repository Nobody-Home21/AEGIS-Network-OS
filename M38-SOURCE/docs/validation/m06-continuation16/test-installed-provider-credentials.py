#!/usr/bin/env python3
"""Inert credential supplement controls; no VM, image, service or network runs."""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = load('inert_installed_credentials', HERE / 'installed-provider-credentials.py')
runner = load('inert_installed_credential_runner', HERE / 'run-installer-current-dataset-credentials.py')
base = runner.reviewed_base()
optical = runner.reviewed_optical()
EXPECTED = {'controller': '1' * 64, 'launcher': '2' * 64, 'root': '3' * 64}
RELEASE = '0.6.0-engineering12'
PASSPHRASE = 'inert-test-only-backup-passphrase'
ROTATED = 'inert-test-only-rotated-provider-value'


def status(sources, *, revision=3, historical=2, generation=11, mutation=False):
    value = {'generation': generation, 'credential_revision': revision,
        'credentials': [{'reference': p['api_key_env'], 'provider_ids': [p['id']],
                         'source': sources[p['api_key_env']],
                         'present': sources[p['api_key_env']] in ('stored', 'environment')}
                        for p in helper.PROVIDERS if p['api_key_env'] in sources],
        'historical_references': historical, 'values_write_only': True,
        'rotation_applies_to_all_shared_references': True,
        'limits': {'configured_references': 8, 'historical_references': 128, 'value_bytes': 4096}}
    if mutation:
        value.update(applied=True, audit_recorded=True)
    return value


def native_fields(cold=False):
    return {'controller': EXPECTED['controller'], 'launcher': EXPECTED['launcher'],
            'boot_id': '11111111-1111-1111-1111-11111111111' + ('2' if cold else '1'),
            'process_sha256': '4' * 64, 'uid_zero': '1', 'argv_exact': '1',
            'term_linux': '1', 'rpc_ready': '1', 'tls_sha256': '5' * 64}


def store(value=ROTATED, revision=3):
    return {'schema_version': 1, 'revision': revision, 'entries': {
        helper.STORED_REFERENCE: {'state': 'stored', 'value': value},
        helper.ENVIRONMENT_REFERENCE: {'state': 'removed'}}}


def file_entry(name, data):
    return {'name': name, 'sha256': hashlib.sha256(data).hexdigest(), 'data_hex': data.hex()}


def archive(registry=None, extras=()):
    registry = store() if registry is None else registry
    raw = registry if isinstance(registry, bytes) else json.dumps(registry).encode()
    return {'schema_version': 1, 'product': 'aegis-network-os', 'created_at': 123,
            'release': RELEASE, 'state_schema': 4,
            'files': [file_entry('provider-secrets.json', raw), *copy.deepcopy(extras)]}


def seal(value, passphrase=PASSPHRASE):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = b'fixture-salt-123', b'fixture-iv12'
    header = helper.BACKUP_MAGIC + helper.BACKUP_ITERATIONS.to_bytes(4, 'big') + salt + nonce
    key = hashlib.pbkdf2_hmac('sha256', passphrase.encode(), salt, helper.BACKUP_ITERATIONS, 32)
    plain = value if isinstance(value, bytes) else json.dumps(value, separators=(',', ':')).encode()
    return header + AESGCM(key).encrypt(nonce, plain, header)


def verify(data, passphrase=PASSPHRASE, value=ROTATED, revision=3):
    return helper.verify_archive(data, passphrase, value, revision, RELEASE)


class InertAppliance:
    """Exact public route fixture; secrets and encrypted downloads stay in memory."""
    def __init__(self):
        self.providers, self.entries = [], {}
        self.generation, self.revision = 10, 0
        self.cold = False
        self.fields_override, self.source_override = {}, {}
        self.calls, self.downloads, self.deleted = [], {}, []
        self.bad_chunk = None
        self.backup_registry = None
        self.injected_error = None

    def sources(self):
        result = {}
        for p in self.providers:
            reference = p['api_key_env']
            entry = self.entries.get(reference)
            result[reference] = entry['state'] if entry else ('environment' if reference == 'TERM' else 'missing')
        result.update(self.source_override)
        return result

    def metadata(self, mutation=False):
        return status(self.sources(), generation=self.generation, revision=self.revision,
                      historical=len(self.entries), mutation=mutation)

    def api_client(self, port):
        assert port == 8443
        return self.api

    def api(self, path, method='GET', payload=None, token=None):
        self.calls.append((path, method))
        if self.injected_error:
            raise RuntimeError(self.injected_error)
        if path == '/api/auth/login':
            return 200, {'default_password': False, 'token': 'a' * 64}
        assert token == 'a' * 64
        if path == '/api/snapshot':
            return 200, {'generation': self.generation, 'providers': copy.deepcopy(self.providers)}
        if path == '/api/system/installation':
            return 200, {'state': {'persistent': True, 'mounted': True, 'device_identity_matches': True},
                         'boot': {'source': 'installed_disk' if self.cold else 'live_media'},
                         'immutable_root': {'payload_sha256': EXPECTED['root']}}
        if path == '/api/providers':
            assert method == 'PUT' and payload['expected_generation'] == self.generation
            self.providers = copy.deepcopy(payload['providers'])
            self.generation += 1
            return 200, {'applied': True}
        if path == '/api/providers/credentials' and method == 'GET':
            return 200, self.metadata()
        if path in ('/api/providers/credentials', '/api/providers/credentials/remove'):
            assert payload['expected_generation'] == self.generation
            assert payload['expected_credential_revision'] == self.revision
            if path.endswith('/remove'):
                assert method == 'POST'
                self.entries[payload['reference']] = {'state': 'removed'}
            else:
                assert method == 'PUT'
                self.entries[payload['reference']] = {'state': 'stored', 'value': payload['value']}
            self.revision += 1
            return 200, self.metadata(mutation=True)
        raise AssertionError('Unexpected route in inert fixture')

    def frame(self, command):
        assert command == helper.NATIVE_COMMAND
        return dict(native_fields(self.cold), **self.fields_override)

    def backup_client(self, port, digest):
        assert port == 8443 and digest == '5' * 64
        return self.backup

    def backup(self, path, payload, token):
        assert token == 'a' * 64
        if path == '/api/backup/export':
            registry = {'schema_version': 1, 'revision': self.revision, 'entries': copy.deepcopy(self.entries)}
            if self.backup_registry:
                registry = self.backup_registry(registry)
            data = seal(archive(registry), payload['passphrase'])
            ident = 'inert-export-' + str(len(self.downloads) + 1)
            self.downloads[ident] = data
            return {'id': ident, 'bytes': len(data), 'chunk_bytes': helper.MAX_CHUNK_BYTES}
        if path == '/api/updates/download':
            data, offset = self.downloads[payload['id']], payload['offset']
            block = data[offset:offset + helper.MAX_CHUNK_BYTES]
            result = {'id': payload['id'], 'offset': offset, 'next_offset': offset + len(block),
                      'complete': offset + len(block) == len(data), 'data_hex': block.hex()}
            if self.bad_chunk:
                result.update(self.bad_chunk)
            return result
        if path == '/api/updates/delete':
            self.deleted.append(payload['id'])
            return {'deleted': True}
        raise AssertionError('Unexpected backup route in inert fixture')


class InstalledCredentialTests(unittest.TestCase):
    def test_frozen_wrappers_helpers_and_guard_calls_are_retained(self):
        self.assertEqual(optical.ordinary(runner.BASE_WRAPPER)['sha256'], runner.BASE_WRAPPER_SHA256)
        self.assertEqual(runner.BASE_WRAPPER_SHA256,
                         '4fb7f1bce9481f6a5e7f73776dd9367de92f4ee6c7d762fd6aa1e1f4cc24c5ef')
        self.assertEqual(optical.ordinary(runner.CREDENTIAL_HELPER)['sha256'], runner.CREDENTIAL_HELPER_SHA256)
        for path, digest in ((base.FAMILY_HELPER, base.FAMILY_HELPER_SHA256),
                             (base.FAMILY_VALIDATOR, base.FAMILY_VALIDATOR_SHA256),
                             (base.OPTICAL_WRAPPER, base.OPTICAL_WRAPPER_SHA256),
                             (base.HISTORICAL_WRAPPER, base.HISTORICAL_WRAPPER_SHA256),
                             (base.ORIGINAL_INPUT_PROFILE, base.ORIGINAL_INPUT_PROFILE_SHA256)):
            self.assertEqual(optical.ordinary(path)['sha256'], digest)
        def functions(module):
            return {n.name: ast.dump(n, include_attributes=False)
                    for n in ast.parse(Path(module.__file__).read_text()).body if isinstance(n, ast.FunctionDef)}
        old, new = functions(base), functions(runner)
        for name in ('load', 'sha', 'reviewed_optical', 'expected_native'):
            self.assertEqual(old[name], new[name])
        def protected_calls(module):
            main = next(n for n in ast.parse(Path(module.__file__).read_text()).body
                        if isinstance(n, ast.FunctionDef) and n.name == 'main')
            return [ast.dump(n, include_attributes=False) for n in ast.walk(main)
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == 'optical'
                    and n.func.attr in ('verify', 'installer_arguments', 'continuation_arguments')]
        self.assertEqual(protected_calls(base), protected_calls(runner))

    def test_all_85_assertions_and_original_nested_helpers_remain_identical(self):
        source = (optical.REPO / optical.HARNESS).read_text()
        result = runner.transformed_harness(source, optical)
        self.assertEqual(len(optical.assertion_asts(source)), 85)
        self.assertEqual(optical.assertion_asts(source), optical.assertion_asts(result))
        self.assertEqual(optical.helper_asts(source), optical.helper_asts(result))
        self.assertEqual(result.count('credential_session.wrap_initial(family_session.wrap_initial(provision_password))'), 1)
        self.assertEqual(result.count('credential_session.wrap_cold(family_session.wrap_cold(verify_password))'), 1)
        self.assertEqual(result.count('family_session.require_complete()'), 1)
        self.assertEqual(result.count('credential_session.require_complete()'), 1)
        self.assertEqual(result.count('optical_session.forward()'), 1)
        self.assertEqual(result.count('optical_session.reverse()'), 1)
        compile(result, '<inert-credential-composition>', 'exec')

    def test_ambiguous_or_missing_hook_fails_without_execution(self):
        source = (optical.REPO / optical.HARNESS).read_text()
        for changed in (source.replace("            disk = temp / 'install.raw'\n", ''),
                        source.replace("            disk = temp / 'install.raw'\n",
                                       "            disk = temp / 'install.raw'\n" * 2)):
            with self.assertRaises(RuntimeError):
                runner.transformed_harness(changed, optical)

    def test_metadata_has_exact_public_inventory_and_strict_mutation_acknowledgement(self):
        sources = {helper.STORED_REFERENCE: 'stored', 'TERM': 'removed'}
        good = status(sources)
        self.assertEqual(helper.metadata(good, sources, 2)['credential_revision'], 3)
        changed = []
        for key, value in [('credential_revision', True), ('historical_references', 1),
                           ('values_write_only', False), ('extra_private_value', ROTATED)]:
            changed.append(dict(good, **{key: value}))
        for rows in (good['credentials'][:1], good['credentials'] * 2,
                     [dict(good['credentials'][0], value=ROTATED), good['credentials'][1]],
                     [good['credentials'][0], dict(good['credentials'][1], source='environment', present=True)]):
            changed.append(dict(good, credentials=rows))
        for bad in changed:
            with self.assertRaisesRegex(RuntimeError, 'write-only metadata'):
                helper.metadata(bad, sources, 2)
        bad = status(sources, mutation=True)
        bad['audit_recorded'] = False
        with self.assertRaises(RuntimeError):
            helper.metadata(bad, sources, 2, mutation=True)

    def test_native_proof_refuses_absent_environment_foreign_pid_and_partial_identity(self):
        good = native_fields()
        observed = helper.native_observation(good, EXPECTED)
        self.assertTrue(observed['current_owned_root_actuator'])
        self.assertNotIn(good['boot_id'], json.dumps(observed))
        for key in ('term_linux', 'uid_zero', 'argv_exact', 'rpc_ready'):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                helper.native_observation(dict(good, **{key: '0'}), EXPECTED)
        for changed in (dict(good, controller='0' * 64), dict(good, launcher='0' * 64),
                        dict(good, boot_id='bad'), dict(good, tls_sha256='bad'),
                        dict(good, unexpected_environment_contents='do-not-echo')):
            with self.assertRaises(RuntimeError):
                helper.native_observation(changed, EXPECTED)

    def test_term_native_parser_is_nul_exact_and_never_echoes_environment(self):
        # Execute just the fixed pure awk parser on synthetic hex bytes. This
        # reads no /proc file and cannot run a guest, image or network command.
        program = helper.NATIVE_COMMAND.split('term_linux=$(', 1)[1].split("| awk '", 1)[1].split("')", 1)[0]
        fixtures = [(b'PATH=/bin\0TERM=linux\0', '1'), (b'TERM=linux\0', '1'),
                    (b'PATH=/bin\0', '0'), (b'TERM=vt100\0', '0'),
                    (b'TERM=linux\0TERM=linux\0', '0'), (b'TERM=linux\nFAKE=1\0', '0'),
                    (b'OTHER=x\nTERM=linux\0', '0'), (b'TERM=linux', '0')]
        for data, expected in fixtures:
            observed = subprocess.run(['awk', program], input=' '.join(f'{b:02x}' for b in data),
                                      text=True, capture_output=True, check=True, timeout=5)
            self.assertEqual(observed.stdout, expected)
            self.assertEqual(observed.stderr, '')
        canonical = b'\0'.join(x.encode() for x in ['aegis', *helper.ACTUATOR_ARGUMENTS]) + b'\0'
        self.assertIn(hashlib.sha256(canonical).hexdigest(), helper.ACTUATOR_ARGV_DIGESTS)
        self.assertNotIn(hashlib.sha256(canonical.replace(b'\0actuator\0', b'\nactuator\0')).hexdigest(),
                         helper.ACTUATOR_ARGV_DIGESTS)
        self.assertGreaterEqual(helper.NATIVE_COMMAND.count('/run/aegis/controller-ready'), 2)
        self.assertIn('[ "$after" = "$start" ]', helper.NATIVE_COMMAND)

    def test_actual_native_probe_fits_original_pinned_ssh_context_and_shell_grammar(self):
        family = load('inert_original_pinned_family_client', base.FAMILY_HELPER)
        with tempfile.TemporaryDirectory(prefix='aegis-inert-pinned-probe-') as directory:
            key_dir = Path(directory)
            key_dir.chmod(0o700)
            (key_dir / 'client-key').write_bytes(b'inert-non-key-fixture')
            (key_dir / 'client-key').chmod(0o600)
            public = 'ssh-ed25519 AAAA synthetic-public-pin-only'
            (key_dir / 'known_hosts').write_text('aegis-installed-ssh ' + public + '\n')
            (key_dir / 'known_hosts').chmod(0o600)
            context = {'port': 2222, 'environment': {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'},
                       'prefix': ['/synthetic/inert-loader'], 'client': Path('/synthetic/inert-ssh'),
                       'key_dir': key_dir, 'host_identity': {'public_key': public}}
            nonce = '6' * 32
            remote = "printf 'probe_nonce=" + nonce + ";probe_uid='; id -u; printf ';'; " + helper.NATIVE_COMMAND
            command = family.client_command(context, remote)
            self.assertEqual(command[-1], remote)
            self.assertIn('StrictHostKeyChecking=yes', command)
            self.assertLessEqual(len(remote), 4096)
            self.assertNotIn('\n', remote)
            self.assertNotIn('\x00', remote)
            # Syntax checking never executes the /proc reads or SSH command.
            subprocess.run(['sh', '-n'], input=remote, text=True, check=True,
                           capture_output=True, timeout=5)
            fields = native_fields()
            frame = 'probe_nonce=' + nonce + ';probe_uid=0;' + ''.join(k + '=' + v + ';' for k, v in fields.items())
            result = Mock(returncode=0, stdout=frame, stderr='')
            session = family.InstalledFamilies.__new__(family.InstalledFamilies)
            session.native_context = lambda: context
            with patch.object(family.secrets, 'token_hex', return_value=nonce), \
                    patch.object(family.subprocess, 'run', return_value=result) as invoked:
                self.assertEqual(session.frame(helper.NATIVE_COMMAND), fields)
            self.assertEqual(invoked.call_args.args[0][-1], remote)

    def test_authenticated_archive_proves_exact_rotation_and_tombstone_without_disclosure(self):
        receipt = verify(seal(archive()))
        self.assertTrue(receipt['exact_rotated_value_verified'])
        self.assertTrue(receipt['exact_removal_marker_verified'])
        self.assertTrue(receipt['every_file_digest_verified'])
        self.assertFalse(receipt['native_restore_exercised'])
        self.assertNotIn(ROTATED, json.dumps(receipt))
        self.assertNotIn(PASSPHRASE, json.dumps(receipt))

    def test_full_installed_export_exceeds_old_synthetic_limit_without_guard_weakening(self):
        large = b'synthetic-inert-geo-entry\n' * (9 * 1024 * 1024 // 25 + 1)
        digest = hashlib.sha256(large).hexdigest()
        data = seal(archive(extras=[file_entry('geo/databases/' + digest + '.csv', large)]))
        self.assertGreater(len(data), 16 * 1024 * 1024)
        receipt = verify(data)
        self.assertEqual(receipt['file_count'], 2)
        self.assertTrue(receipt['every_file_digest_verified'])
        self.assertEqual(helper.MAX_BACKUP_BYTES, 768 * 1024 * 1024)
        self.assertEqual(helper.MAX_SOURCE_BYTES, 360 * 1024 * 1024)
        self.assertEqual(helper.backup_file_bound('geo/databases/' + digest + '.csv'), 128 * 1024 * 1024)

    def test_authentication_header_wrong_passphrase_and_modified_ciphertext_fail(self):
        good = seal(archive())
        for data in (b'wrongmagic' + good[10:], good[:10] + (1).to_bytes(4, 'big') + good[14:],
                     good[:-1] + bytes([good[-1] ^ 1]), good[:42], good[:20] + bytes([good[20] ^ 1]) + good[21:]):
            with self.assertRaises(RuntimeError):
                verify(data)
        with self.assertRaises(RuntimeError):
            verify(good, passphrase='inert-wrong-passphrase')

    def test_authenticated_but_wrong_registry_revision_rotated_value_or_tombstone_fail(self):
        cases = [store('previous-value'), store(revision=2)]
        value = store(); value['entries']['TERM'] = {'state': 'stored', 'value': 'linux'}; cases.append(value)
        value = store(); value['entries']['EXTRA'] = {'state': 'removed'}; cases.append(value)
        value = store(); del value['entries']['TERM']; cases.append(value)
        value = json.dumps(store()).replace('"revision": 3', '"revision": 3,"revision":3').encode(); cases.append(value)
        for registry in cases:
            with self.subTest(registry_type=type(registry).__name__), self.assertRaises(RuntimeError):
                verify(seal(archive(registry)))

    def test_every_file_hash_duplicate_name_unapproved_path_and_source_bounds_are_enforced(self):
        good = archive(extras=[file_entry('network.json', b'{}')])
        changed = copy.deepcopy(good); changed['files'][1]['sha256'] = '0' * 64
        duplicate = copy.deepcopy(good); duplicate['files'].append(copy.deepcopy(duplicate['files'][0]))
        forbidden = copy.deepcopy(good); forbidden['files'][1]['name'] = '../../outside'
        for value in (changed, duplicate, forbidden):
            with self.assertRaises(RuntimeError):
                verify(seal(value))
        with patch.object(helper, 'MAX_SOURCE_BYTES', 1), self.assertRaises(RuntimeError):
            verify(seal(good))
        self.assertIsNone(helper.backup_file_bound('provider-ca/' + 'a' * 65 + '.pem'))
        self.assertEqual(helper.backup_file_bound('provider-ca/' + 'a' * 64 + '.pem'), 524288)

    def fixture(self, path):
        fake = InertAppliance()
        session = helper.InstalledCredentials(api_client=fake.api_client,
            password='inert-admin-fixture-password', frame=fake.frame, expected=EXPECTED,
            release=RELEASE, output=path, bindings={'controller_sha256': EXPECTED['controller']})
        return fake, session

    def test_initial_and_cold_callbacks_complete_in_order_without_more_boots_or_secret_logs(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-installed-credentials-') as directory:
            fake, session = self.fixture(Path(directory))
            calls, output = [], io.StringIO()
            def original(port, fallback):
                calls.append(('original', fake.cold))
                return 'preserved-result'
            def family(callback):
                def ready(port, fallback):
                    result = callback(port, fallback)
                    calls.append(('family', fake.cold))
                    return result
                return ready
            with patch.object(helper, 'pinned_backup_client', side_effect=fake.backup_client), contextlib.redirect_stdout(output):
                self.assertEqual(session.wrap_initial(family(original))(8443, 8080), 'preserved-result')
                fake.cold = True
                self.assertEqual(session.wrap_cold(family(original))(8443, 8080), 'preserved-result')
                session.require_complete()
                summary = session.finish(parent_failure=None, inputs_unchanged=True)
            self.assertEqual(calls, [('original', False), ('family', False), ('original', True), ('family', True)])
            self.assertEqual(summary['result'], 'PASS')
            self.assertEqual(len(fake.deleted), 2)
            self.assertEqual(fake.entries['TERM'], {'state': 'removed'})
            self.assertEqual(fake.entries[helper.STORED_REFERENCE]['value'], session.rotated_value)
            self.assertFalse(summary['native_tombstone_restore_exercised'])
            raw = session.path.read_text() + output.getvalue()
            for private in session.private_values:
                self.assertNotIn(private, raw)
            self.assertEqual(session.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(session.finish(parent_failure='original failure', inputs_unchanged=True)['result'], 'FAIL')
            self.assertEqual(session.finish(parent_failure=None, inputs_unchanged=False)['result'], 'FAIL')

    def test_original_callback_failure_prevents_additive_mutations(self):
        session = helper.InstalledCredentials.__new__(helper.InstalledCredentials)
        session.setup, session.cold = Mock(), Mock()
        def failed(port, fallback):
            raise RuntimeError('original callback failure')
        for callback in (session.wrap_initial(failed), session.wrap_cold(failed)):
            with self.assertRaisesRegex(RuntimeError, 'original callback failure'):
                callback(8443, 8080)
        session.setup.assert_not_called(); session.cold.assert_not_called()

    def test_missing_environment_cannot_skip_or_pass_positive_control(self):
        for change_native in (True, False):
            with tempfile.TemporaryDirectory(prefix='aegis-inert-env-refusal-') as directory:
                fake, session = self.fixture(Path(directory))
                if change_native:
                    fake.fields_override['term_linux'] = '0'
                else:
                    fake.source_override['TERM'] = 'missing'
                    # Only apply the source override after providers are configured.
                    original = fake.sources
                    fake.sources = lambda: original() if fake.providers else {}
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                    session.setup(8443)
                self.assertFalse(session.report['initial_provisioning_passed'])
                self.assertEqual(fake.revision, 0)
                self.assertEqual(session.report['result'], 'FAIL')

    def test_same_boot_missing_term_changed_revision_and_wrong_restored_value_each_refuse(self):
        for kind in ('same_boot', 'missing_term', 'changed_revision', 'previous_value'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix='aegis-inert-cold-refusal-') as directory:
                fake, session = self.fixture(Path(directory))
                with patch.object(helper, 'pinned_backup_client', side_effect=fake.backup_client), contextlib.redirect_stdout(io.StringIO()):
                    session.setup(8443)
                    fake.cold = True
                    if kind == 'same_boot':
                        fake.fields_override['boot_id'] = native_fields(False)['boot_id']
                    elif kind == 'missing_term':
                        fake.fields_override['term_linux'] = '0'
                    elif kind == 'changed_revision':
                        fake.revision += 1
                    else:
                        fake.entries[helper.STORED_REFERENCE]['value'] = session.first_value
                    with self.assertRaises(RuntimeError):
                        session.cold(8443)
                self.assertEqual(session.report['result'], 'FAIL')
                self.assertFalse(session.report['cold_boot_passed'])

    def test_malformed_download_is_refused_and_owned_encrypted_ticket_is_deleted(self):
        for bad in ({'id': 'foreign-ticket'}, {'offset': 1}, {'next_offset': True},
                    {'complete': False}, {'data_hex': ''}):
            with tempfile.TemporaryDirectory(prefix='aegis-inert-chunk-refusal-') as directory:
                fake, session = self.fixture(Path(directory))
                fake.bad_chunk = bad
                with patch.object(helper, 'pinned_backup_client', side_effect=fake.backup_client), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                    session.setup(8443)
                self.assertEqual(fake.deleted, ['inert-export-1'])
                self.assertFalse(session.report['initial_provisioning_passed'])

    def test_failure_exception_and_report_never_echo_submitted_private_values(self):
        with tempfile.TemporaryDirectory(prefix='aegis-inert-private-refusal-') as directory:
            fake, session = self.fixture(Path(directory))
            fake.injected_error = 'hostile exception: ' + session.rotated_value + ' ' + session.password
            with contextlib.redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(RuntimeError) as error:
                    session.setup(8443)
            observed = str(error.exception) + session.path.read_text() + output.getvalue()
            self.assertNotIn(session.rotated_value, observed)
            self.assertNotIn(session.password, observed)
            session.report['bad_private_field'] = session.rotated_value
            with self.assertRaisesRegex(RuntimeError, 'private-value boundary'):
                session.save()

    def test_backup_transport_rejects_foreign_certificate_before_sending_authorization(self):
        tls = Mock()
        tls.__enter__ = Mock(return_value=tls)
        tls.__exit__ = Mock(return_value=False)
        tls.getpeercert.return_value = b'foreign certificate'
        raw = Mock()
        raw.__enter__ = Mock(return_value=raw)
        raw.__exit__ = Mock(return_value=False)
        context = Mock(); context.wrap_socket.return_value = tls
        with patch.object(helper.socket, 'create_connection', return_value=raw), \
                patch.object(helper.ssl, '_create_unverified_context', return_value=context), \
                self.assertRaisesRegex(RuntimeError, 'certificate'):
            helper.pinned_backup_client(8443, '0' * 64)
        tls.sendall.assert_not_called()

    def test_backup_transport_uses_exact_pin_allowlist_bounds_and_longer_export_timeout(self):
        der = b'inert-public-certificate'
        tls = Mock()
        tls.__enter__ = Mock(return_value=tls); tls.__exit__ = Mock(return_value=False)
        tls.getpeercert.return_value = der
        raw = Mock()
        raw.__enter__ = Mock(return_value=raw); raw.__exit__ = Mock(return_value=False)
        context = Mock(); context.wrap_socket.return_value = tls
        response = Mock(); response.status = 200; response.read.return_value = b'{"ok":true}'
        with patch.object(helper.socket, 'create_connection', return_value=raw) as connection, \
                patch.object(helper.ssl, '_create_unverified_context', return_value=context), \
                patch.object(helper.ssl, 'create_default_context', return_value=context), \
                patch.object(helper.http.client, 'HTTPResponse', return_value=response):
            request = helper.pinned_backup_client(8443, hashlib.sha256(der).hexdigest())
            self.assertEqual(request('/api/backup/export', {'passphrase': PASSPHRASE}, 'a' * 64), {'ok': True})
            tls.settimeout.assert_called_with(120)
            request('/api/updates/download', {'id': 'inert', 'offset': 0}, 'a' * 64)
            tls.settimeout.assert_called_with(30)
            self.assertTrue(all(call.args[0] == ('127.0.0.1', 8443) for call in connection.call_args_list))
            with self.assertRaises(RuntimeError):
                request('/api/assessment/run', {}, 'a' * 64)
            with self.assertRaises(RuntimeError):
                request('/api/backup/export', {}, 'injected\r\nheader')
            response.read.return_value = b'x' * (1024 * 1024 + 1)
            with self.assertRaises(RuntimeError):
                request('/api/updates/download', {'id': 'inert', 'offset': 0}, 'a' * 64)
            response.read.return_value = b'{"id":"a","id":"b"}'
            with self.assertRaises(RuntimeError):
                request('/api/updates/download', {'id': 'inert', 'offset': 0}, 'a' * 64)


if __name__ == '__main__':
    unittest.main(verbosity=2)
