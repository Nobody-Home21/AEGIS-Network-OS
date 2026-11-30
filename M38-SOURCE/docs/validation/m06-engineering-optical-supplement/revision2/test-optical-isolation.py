#!/usr/bin/env python3
"""Inert refusal/contract controls. No VM, network, disk device or engine."""
import copy
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = load('optical_helper_tests', HERE / 'optical-isolation.py')
wrapper = load('optical_wrapper_tests', HERE / 'run-installer-optical-isolation.py')


def argv(firmware='bios'):
    values = ['--tool-root', str(wrapper.BASE / 'aegis-tools/debian-root'),
              '--image-dir', '/tmp/optical-new-image', '--rootfs', '/tmp/optical-new-image/rootfs.squashfs',
              '--memory-mib', '4096', '--output', '/tmp/optical-native-output', '--firmware', firmware,
              '--verify-state', '--verify-topology', '--verify-core', '--verify-extensions', '--verify-ssh',
              '--geo-csv', str(wrapper.BASE / 'aegis-inputs/IP2LOCATION-LITE-DB.CSV'),
              '--ssh-client-root', str(wrapper.BASE / 'aegis-tools/ssh-native/engines-root'),
              '--ssh-library-root', str(wrapper.BASE / 'aegis-tools/engines-root'),
              '--legacy-iso', str(wrapper.BASE / 'aegis-inputs/aegis-0.4.0-validation-x86_64.iso')]
    return values


def installation(*, running, installed, root, isolated=True, source='live_media'):
    return {'mode': 'appliance', 'boot': {'source': source, 'firmware': 'bios',
            'running_slot': 'a' if source == 'installed_disk' else None},
            'state': {'persistent': not isolated, 'mounted': not isolated,
                      'device_identity_matches': True, 'filesystem': 'ext4', 'read_only': False},
            'boot_storage': {'mounted': not isolated},
            'installer': {'status': 'live_incompatible_installation' if isolated else 'complete'},
            'immutable_root': {'filesystem': 'squashfs', 'read_only': True,
                               'verified_at_boot': True, 'payload_sha256': root},
            'compatibility': {'schema_version': 1, 'running_release': running,
                              'installed_release': installed, 'last_good_slot': 'a',
                              'identity_check_only': True, 'state_reuse_allowed': not isolated,
                              'status': 'different_release' if isolated else
                                        ('installed_boot' if source == 'installed_disk' else 'matching_release')},
            'installation': {'complete': True, 'initramfs_sha256': 'c' * 64}}


class FakeApi:
    def __init__(self, observation, password='aegis'):
        self.observation = copy.deepcopy(observation)
        self.password = password
        self.intent = {'dns': {'local_domain': 'home.arpa', 'local_records': []},
                       'dhcp': [], 'dhcp_reservations': [], 'dhcpv4_enabled': False}
        self.revision, self.pending = 1, None
        self.confirmed = True
        self.pending_override = None
        self.calls = []

    def __call__(self, path, method='GET', payload=None, token=None):
        self.calls.append((path, method))
        if path == '/api/auth/login':
            return (200, {'token': 'private-token-' + 'x' * 24, 'default_password': self.password == 'aegis'}) \
                if payload['password'] == self.password else (401, {})
        if path == '/api/auth/password':
            if payload['current_password'] != self.password:
                return 401, {}
            self.password = payload['new_password']
            return 200, {'changed': True}
        if path == '/api/system/installation':
            return 200, copy.deepcopy(self.observation)
        if path == '/api/services' and method == 'GET':
            return 200, {'policy_revision': self.revision, **copy.deepcopy(self.intent)}
        if path == '/api/services' and method == 'PUT':
            self.intent = {k: copy.deepcopy(v) for k, v in payload.items() if k != 'expected_revision'}
            self.revision += 1
            self.pending = {'id': 'owned-test-commit', 'phase': 'applied'}
            return 200, {'commit_id': 'owned-test-commit'}
        if path == '/api/network':
            return 200, {'pending': self.pending_override or self.pending}
        if path == '/api/network/confirm':
            if self.confirmed:
                self.pending = None
            return 200, {'confirmed': self.confirmed}
        raise AssertionError('Unexpected inert request')


class Fixture:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.disk = self.directory / 'install.raw'
        self.disk.write_bytes(b'new-installed-fixture' + bytes(4096 - 21))
        self.active = None
        self.old_installed = None
        self.boots = []
        self.subject = helper.OpticalIsolation(
            boot=self.boot, api_client=lambda port: self.active, sparse=self.sparse, sha=wrapper.sha,
            temp=self.directory, disk=self.disk, disk_size=4096,
            old_iso=self.directory / 'old.iso', firmware='bios',
            old_release=wrapper.OLD_RELEASE, new_release=wrapper.NEW_RELEASE,
            old_root='a' * 64, new_root='b' * 64, old_initramfs='c' * 64, new_initramfs='d' * 64,
            old_password='old-private', new_password='new-private', live_password='ram-private',
            output=self.directory, bindings={'synthetic_inert_control': True}, original_check_count=17,
            observation_counts={name: 1 for name in ('persistence', 'topology', 'extensions', 'ssh')})

    def sparse(self, path, size):
        with path.open('xb') as stream:
            stream.truncate(size)

    def boot(self, disks, marker, temp, cd=True, on_ready=None, media=None):
        self.boots.append({'disk': str(disks[0]), 'marker': marker, 'cd': cd,
                           'media': str(media) if media else None})
        if not cd:
            self.active = self.old_installed
            self.active.observation['boot'].update(source='installed_disk', running_slot='a')
            self.active.observation['compatibility']['status'] = 'installed_boot'
        elif marker == 'Installation complete.':
            self.old_installed = FakeApi(installation(running=wrapper.OLD_RELEASE,
                installed=wrapper.OLD_RELEASE, root='a' * 64, isolated=False))
            self.active = self.old_installed
        elif media is not None:
            self.active = FakeApi(installation(running=wrapper.OLD_RELEASE,
                installed=wrapper.NEW_RELEASE, root='a' * 64))
        else:
            self.active = FakeApi(installation(running=wrapper.NEW_RELEASE,
                installed=wrapper.OLD_RELEASE, root='b' * 64))
        on_ready(1234, 1235)

    def returned(self):
        persistence = [{}, {'boot': {'source': 'installed_disk', 'firmware': 'bios'},
                            'state': {'persistent': True},
                            'installation': {'initramfs_sha256': 'd' * 64}}]
        return dict(persistence=persistence, topology=[{}, {'boot_source': 'installed_disk'}],
                    extensions=[{}, {'boot_source': 'installed_disk'}],
                    ssh=[{}, {'boot_source': 'installed_disk', 'host_fingerprint': 'public-fixture'}],
                    original_check_count=40)


class BindingTests(unittest.TestCase):
    def test_both_exact_release_directions_require_all_fields_and_types(self):
        self.assertTrue(helper.exact_release(wrapper.OLD_RELEASE, wrapper.OLD_RELEASE))
        self.assertFalse(helper.exact_release(wrapper.NEW_RELEASE, wrapper.OLD_RELEASE))
        for change in ({'schema_version': True}, {'sequence': '600'}, {'extra': 1}, {'version': '0.6.0-other'}):
            self.assertFalse(helper.exact_release({**wrapper.OLD_RELEASE, **change}, wrapper.OLD_RELEASE))

    def test_every_original_assertion_and_nested_helper_ast_is_preserved(self):
        source = (wrapper.REPO / wrapper.HARNESS).read_text()
        changed = wrapper.transformed_harness(source)
        self.assertEqual(len(wrapper.assertion_asts(source)), 85)
        self.assertEqual(wrapper.assertion_asts(source), wrapper.assertion_asts(changed))
        self.assertEqual(wrapper.helper_asts(source), wrapper.helper_asts(changed))
        self.assertEqual(changed.count('on_ready=verify_legacy_return)'), 1)
        self.assertEqual(changed.count('optical_session.reverse()'), 1)
        self.assertEqual(changed.count('optical_session.forward()'), 1)

    def test_changed_or_duplicate_hook_refuses(self):
        source = (wrapper.REPO / wrapper.HARNESS).read_text()
        for bad in (source.replace('on_ready=verify_legacy_return)', 'on_ready=other)'),
                    source + "\n    failure = None\n    failure_type = None\n    try:\n"):
            with self.assertRaises(RuntimeError): wrapper.transformed_harness(bad)

    def test_both_firmware_profiles_keep_all_original_verification_flags(self):
        for firmware in ('bios', 'uefi'):
            self.assertEqual(wrapper.installer_arguments(argv(firmware))['--firmware'], firmware)

    def test_missing_duplicate_abbreviated_and_early_return_flags_refuse(self):
        cases = [argv() + ['--initial-credentials-only'], argv() + ['--verify-state'],
                 [x for x in argv() if x != '--verify-core'], argv() + ['--mem', '4096']]
        for case in cases:
            with self.subTest(argv=case), self.assertRaises(RuntimeError): wrapper.installer_arguments(case)

    def test_unpinned_tool_legacy_csv_and_other_memory_profile_refuse(self):
        for name, value in (('--memory-mib', '6144'), ('--legacy-iso', '/tmp/other.iso'),
                            ('--geo-csv', '/tmp/other.csv'), ('--tool-root', '/usr')):
            values = argv(); values[values.index(name) + 1] = value
            with self.subTest(name=name), self.assertRaises(RuntimeError): wrapper.installer_arguments(values)

    def test_disk_identity_rejects_symlink_hardlink_wrong_size_and_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); disk = root / 'disk'; disk.write_bytes(b'1234')
            helper.disk_identity(disk, root, 4)
            link = root / 'link'; link.symlink_to(disk)
            with self.assertRaises(RuntimeError): helper.disk_identity(link, root, 4)
            with self.assertRaises(RuntimeError): helper.disk_identity(disk, root, 5)
            with self.assertRaises(RuntimeError): helper.disk_identity(disk, root.parent, 4)
            os.link(disk, root / 'hard')
            with self.assertRaises(RuntimeError): helper.disk_identity(disk, root, 4)


class ObservedTruthTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.output = redirect_stdout(io.StringIO()); self.output.__enter__()
        self.fixture = Fixture(self.directory.name)
        self.subject = self.fixture.subject

    def tearDown(self):
        self.output.__exit__(None, None, None)
        self.directory.cleanup()

    def test_complete_inert_sequence_uses_four_additional_boots_and_separate_results(self):
        self.subject.reverse()
        self.subject.new_disk_returned(**self.fixture.returned())
        self.subject.forward()
        result = self.subject.finish(parent_failure=None, inputs_unchanged=True)
        self.assertEqual(result['result'], 'PASS')
        self.assertEqual(len(self.fixture.boots), 4)
        self.assertFalse((Path(self.directory.name) / 'engineering10-isolation.raw').exists())
        self.assertTrue(result['original_check_calls_not_recounted'])
        data = self.subject.path.read_text()
        for secret in ('old-private', 'new-private', 'ram-private', 'private-token-'):
            self.assertNotIn(secret, data)

    def test_full_disk_byte_change_during_optical_use_fails(self):
        original = self.subject.boot
        def changed(*args, **kwargs):
            original(*args, **kwargs)
            with self.fixture.disk.open('r+b') as stream: stream.write(b'!')
        self.subject.boot = changed
        with self.assertRaises(RuntimeError): self.subject.reverse()
        self.assertEqual(self.subject.report['result'], 'FAIL')

    def test_release_or_running_root_substitution_is_not_an_isolation_pass(self):
        for mutation in ('release', 'root'):
            value = installation(running=wrapper.OLD_RELEASE, installed=wrapper.NEW_RELEASE, root='a' * 64)
            if mutation == 'release': value['compatibility']['installed_release'] = wrapper.OLD_RELEASE
            else: value['immutable_root']['payload_sha256'] = 'f' * 64
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                self.subject.installation(FakeApi(value), 'private', running=wrapper.OLD_RELEASE,
                    installed=wrapper.NEW_RELEASE, root='a' * 64, isolated=True, source='live_media')

    def test_any_persistent_or_mounted_storage_is_refused(self):
        for owner, field, bad in (('state', 'persistent', True), ('state', 'mounted', True),
                                  ('boot_storage', 'mounted', True),
                                  ('compatibility', 'state_reuse_allowed', True),
                                  ('state', 'mounted', 0)):
            value = installation(running=wrapper.OLD_RELEASE, installed=wrapper.NEW_RELEASE, root='a' * 64)
            value[owner][field] = bad
            with self.subTest(owner=owner, field=field), self.assertRaises(RuntimeError):
                self.subject.installation(FakeApi(value), 'private', running=wrapper.OLD_RELEASE,
                    installed=wrapper.NEW_RELEASE, root='a' * 64, isolated=True, source='live_media')

    def test_owned_service_restart_and_confirmation_are_required(self):
        for invalid in ('foreign', 'unconfirmed'):
            api = FakeApi(installation(running=wrapper.OLD_RELEASE, installed=wrapper.NEW_RELEASE, root='a' * 64))
            if invalid == 'foreign': api.pending_override = {'id': 'foreign', 'phase': 'applied'}
            else: api.confirmed = False
            self.fixture.active = api
            callback = self.subject.isolated_callback(direction='old_media_on_new_disk',
                rejected_password='new-private', running=wrapper.OLD_RELEASE,
                installed=wrapper.NEW_RELEASE, root='a' * 64)
            with self.subTest(invalid=invalid), self.assertRaises(RuntimeError): callback(1234, 1235)

    def test_no_original_new_disk_return_means_no_forward_or_final_pass(self):
        with self.assertRaises(RuntimeError): self.subject.forward()
        self.assertEqual(self.subject.finish(parent_failure=None, inputs_unchanged=True)['result'], 'FAIL')

    def test_return_requires_every_original_observation_group(self):
        self.subject.reverse()
        for name in ('persistence', 'topology', 'extensions', 'ssh'):
            values = self.fixture.returned(); values[name] = values[name][:1]
            with self.subTest(name=name), self.assertRaises(RuntimeError): self.subject.new_disk_returned(**values)

    def test_final_source_mutation_or_parent_failure_cannot_pass(self):
        for row in self.subject.report['directions'].values(): row['result'] = 'PASS'
        self.assertEqual(self.subject.finish(parent_failure=None, inputs_unchanged=False)['result'], 'FAIL')
        self.assertEqual(self.subject.finish(parent_failure='parent failed', inputs_unchanged=True)['result'], 'FAIL')

    def test_transport_error_private_text_is_suppressed(self):
        def failed(*args, **kwargs): raise OSError('secret old-private private-token-should-never-appear')
        self.subject.boot = failed
        with self.assertRaises(RuntimeError) as caught: self.subject.reverse()
        self.assertNotIn('secret', str(caught.exception))
        self.assertNotIn('old-private', self.subject.path.read_text())
        self.assertNotIn('private-token-', self.subject.path.read_text())

    def test_elapsed_deadline_and_existing_report_refuse(self):
        self.subject.deadline = self.subject.clock() - 1
        with self.assertRaises(RuntimeError): self.subject.check(True, 'late observation')
        with self.assertRaises(RuntimeError): Fixture(self.directory.name)

    def test_original_intervening_installer_time_does_not_consume_additional_budget(self):
        ticks = [self.subject.started]
        self.subject.clock = lambda: ticks[0]
        self.subject.reverse()
        ticks[0] += 10000
        self.subject.new_disk_returned(**self.fixture.returned())
        self.subject.forward()
        result = self.subject.finish(parent_failure=None, inputs_unchanged=True)
        self.assertEqual(result['result'], 'PASS')
        self.assertEqual(self.subject.report['active_supplement_seconds'], 0)
        self.assertEqual(self.subject.report['elapsed_seconds'], 10000)


if __name__ == '__main__':
    unittest.main(verbosity=2)
