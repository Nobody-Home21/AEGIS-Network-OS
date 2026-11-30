#!/usr/bin/env python3
"""Offline regression checks for secret-free installer credential observations."""
import base64
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    'installer_observations', Path(__file__).with_name('installer-boot-check.py'))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class CredentialRecordingTests(unittest.TestCase):
    def record(self, response, private=(), **kwargs):
        return installer.credential_record('/api/auth/login', 'POST', 'initial boot',
            'changed', 503, response, 5.012345, private, **kwargs)

    def test_status_error_and_timing_preserved(self):
        record = self.record({'error': 'Administrator authentication is temporarily unavailable',
                              'default_password': False})
        self.assertEqual(record['http_status'], 503)
        self.assertEqual(record['elapsed_seconds'], 5.012)
        self.assertEqual(record['error'], 'Administrator authentication is temporarily unavailable')
        self.assertIs(record['default_password'], False)

    def test_secrets_and_unselected_response_fields_not_retained(self):
        password, token, cookie = 'private-password-fixture', 'returned-session-fixture', 'cookie-fixture'
        stored_hash = '$6$rounds=100000$fixture$' + 'x' * 86
        record = self.record({'token': token, 'cookie': cookie, 'password': password,
            'hash': stored_hash, 'username': 'admin',
            'error': password + ' ' + token + ' ' + stored_hash + ' cookie=' + cookie}, [password])
        encoded = json.dumps(record)
        for secret in [password, token, cookie, stored_hash]:
            self.assertNotIn(secret, encoded)
        self.assertTrue(record['administrator_username'])
        self.assertNotIn('token', record)
        self.assertNotIn('hash', record)

    def test_malformed_flag_is_reported_by_type_only(self):
        record = self.record({'default_password': 'never-copy-this-value',
                              'shared_console_password': {'private': 'never-copy-this-either'},
                              'error': {'secret': 'never-copy-error-object'}})
        encoded = json.dumps(record)
        self.assertNotIn('never-copy', encoded)
        self.assertIsNone(record['default_password'])
        self.assertEqual(record['default_password_type'], 'str')
        self.assertEqual(record['shared_console_password_type'], 'dict')

    def test_transport_errors_are_redacted_and_bounded(self):
        record = self.record(None, ['password-fixture'], transport_error=
            'password-fixture Bearer opaque-token-fixture ' + 'a' * 64 + ' ' + 'x' * 1000)
        self.assertNotIn('password-fixture', record['transport_error'])
        self.assertNotIn('opaque-token-fixture', record['transport_error'])
        self.assertNotIn('a' * 64, record['transport_error'])
        self.assertLessEqual(len(record['transport_error']), 500)


class FixedAuthDiagnosticTests(unittest.TestCase):
    def encoded(self, text):
        return base64.b64encode(text.encode()).decode()

    def test_only_stage_reason_enums_are_returned(self):
        records = installer.fixed_auth_diagnostic_records(self.encoded(
            'AEGIS_AUTH_UNAVAILABLE stage=login_hash reason=helper_deadline\n'
            'AEGIS_AUTH_UNAVAILABLE stage=change_console reason=helper_exit\n'))
        self.assertEqual(records, [{'stage': 'login_hash', 'reason': 'helper_deadline'},
                                   {'stage': 'change_console', 'reason': 'helper_exit'}])
        self.assertEqual(installer.fixed_auth_diagnostic_records(''), [])

    def test_extra_text_and_unknown_enums_are_never_reported(self):
        for text in [
            'secret-fixture AEGIS_AUTH_UNAVAILABLE stage=login_hash reason=helper_deadline\n',
            'AEGIS_AUTH_UNAVAILABLE stage=login_hash reason=helper_deadline token=secret-fixture\n',
            'AEGIS_AUTH_UNAVAILABLE stage=secret-fixture reason=helper_deadline\n',
            'AEGIS_AUTH_UNAVAILABLE stage=login_hash reason=secret-fixture\n',
            'AEGIS_AUTH_UNAVAILABLE stage=login_hash reason=helper_deadline\r\n',
        ]:
            with self.subTest(text=text), self.assertRaisesRegex(ValueError,
                    '^Malformed fixed authentication diagnostic observation$'):
                installer.fixed_auth_diagnostic_records(self.encoded(text))

    def test_both_record_count_and_encoded_payload_are_bounded(self):
        text = 'AEGIS_AUTH_UNAVAILABLE stage=login_hash reason=helper_deadline\n'
        self.assertEqual(len(installer.fixed_auth_diagnostic_records(self.encoded(text * 8))), 8)
        with self.assertRaises(ValueError):
            installer.fixed_auth_diagnostic_records(self.encoded(text * 9))
        with self.assertRaises(ValueError):
            installer.fixed_auth_diagnostic_records('A' * 1369)
        with self.assertRaises(ValueError):
            installer.fixed_auth_diagnostic_records('not-base64!')


if __name__ == '__main__':
    unittest.main()
