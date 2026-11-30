#!/usr/bin/env python3
"""Inert contract/refusal tests; no guest, network or native engine is used."""
import base64
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


family = load('family_under_test', HERE / 'managed-family-lifecycle.py')
wrapper = load('wrapper_under_test', HERE / 'run-managed-family-core.py')
SHA = 'a' * 64


def identity(name='dhcpv6', pid=173):
    argv = [b'dnsmasq', f'--conf-file=/run/aegis/{name}.conf'.encode(),
            f'--pid-file=/run/aegis/{name}.pid'.encode(), b'--user=nobody', b'--group=nogroup',
            b'--dhcp-leasefile=/var/lib/aegis/dhcp/' + (b'leases' if name == 'dnsmasq' else b'leases6')]
    first = {'pidfile': str(pid), 'exe': '/usr/sbin/dnsmasq', 'uid': '65534,65534,65534,65534',
             'birth': f'{pid},S,9079', 'argv': base64.b64encode(b'\0'.join(argv) + b'\0').decode()}
    second = {'pidfile': str(pid), 'birth': f'{pid},R,9079', 'net': 'net:[4026531992]',
              'selfnet': 'net:[4026531992]', 'binary': SHA, 'config': 'b' * 64}
    return first, second


def argv_fixture():
    return ['--tool-root', str(wrapper.REPO.parents[1] / 'aegis-tools/debian-root'),
            '--iso', '/tmp/image11/aegis-validation-x86_64-bios.iso',
            '--controller', '/tmp/source3/bin/aegis', '--services-probe', '/tmp/services-probe',
            '--dns-query-probe', '/tmp/dns-query-probe', '--output-dir', '/tmp/fresh-core',
            '--label', 'engineering', '--expected-version', '0.6.0', '--core',
            '--core-services-probe', '/tmp/core-services-probe', '--memory-mib', '4096']


class ManagedIdentityTests(unittest.TestCase):
    def test_exact_distinct_family_argv_and_uid_are_accepted(self):
        for name in ('dnsmasq', 'dhcpv6'):
            first, second = identity(name)
            observed = family.validate_process(name, 173, first, second, SHA)
            self.assertEqual(observed['effective_uid'], 65534)
            self.assertEqual(observed['start_ticks'], 9079)
            self.assertEqual(observed['argv'][-1].endswith('leases6'), name == 'dhcpv6')

    def test_root_or_malformed_uid_refused(self):
        for uid in ('0,0,0,0', '65534,0,65534,65534', '65534,65534,65534', 'x,65534,0,0'):
            first, second = identity(); first['uid'] = uid
            with self.subTest(uid=uid), self.assertRaises(RuntimeError):
                family.validate_process('dhcpv6', 173, first, second, SHA)

    def test_extra_overriding_dnsmasq_argument_refused(self):
        first, second = identity()
        raw = base64.b64decode(first['argv']) + b'--dhcp-leasefile=/tmp/foreign\0'
        first['argv'] = base64.b64encode(raw).decode()
        with self.assertRaises(RuntimeError):
            family.validate_process('dhcpv6', 173, first, second, SHA)

    def test_cross_family_pidfile_leasefile_and_argv_order_refused(self):
        first, second = identity('dnsmasq')
        with self.assertRaises(RuntimeError):
            family.validate_process('dhcpv6', 173, first, second, SHA)
        first, second = identity(); raw = base64.b64decode(first['argv'])
        first['argv'] = base64.b64encode(raw.replace(b'--user=nobody\0--group=nogroup',
                                                    b'--group=nogroup\0--user=nobody')).decode()
        with self.assertRaises(RuntimeError):
            family.validate_process('dhcpv6', 173, first, second, SHA)

    def test_pid_reuse_terminal_and_unknown_state_refused(self):
        for birth in ('173,S,9080', '174,S,9079', '173,Z,9079', '173,T,9079', '173,?,9079', '173,S,0'):
            first, second = identity(); second['birth'] = birth
            with self.subTest(birth=birth), self.assertRaises(RuntimeError):
                family.validate_process('dhcpv6', 173, first, second, SHA)

    def test_different_namespace_executable_or_digest_refused(self):
        for side, key, value in (('first', 'exe', '/tmp/dnsmasq'),
                                 ('second', 'net', 'net:[4026532111]'),
                                 ('second', 'binary', 'c' * 64),
                                 ('second', 'config', ''),
                                 ('second', 'pidfile', '174')):
            first, second = identity(); (first if side == 'first' else second)[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                family.validate_process('dhcpv6', 173, first, second, SHA)

    def test_incomplete_oversized_or_bad_base64_argv_refused(self):
        first, second = identity()
        for value in ('%%%%', base64.b64encode(b'x' * 1025 + b'\0').decode(),
                      base64.b64encode(base64.b64decode(first['argv'])[:-1]).decode()):
            bad = dict(first, argv=value)
            with self.subTest(value_length=len(value)), self.assertRaises(RuntimeError):
                family.validate_process('dhcpv6', 173, bad, second, SHA)

    def test_console_commands_reject_injection_and_bound_maximum_pid(self):
        for name, pid in (('dnsmasq;id', 173), ('dhcpv6', True), ('dhcpv6', 1), ('dhcpv6', 2**31)):
            with self.subTest(name=name, pid=pid), self.assertRaises(ValueError):
                family.process_commands(name, pid)
        for name in ('dnsmasq', 'dhcpv6'):
            commands = family.process_commands(name, 2**31 - 1)
            self.assertTrue(all(len(value) <= 760 and value.isascii() for value in commands))
            self.assertTrue(all('/proc/2147483647/' in value for value in commands))


class RoleAndRollbackTests(unittest.TestCase):
    def test_status_requires_boolean_fields_and_coherent_distinct_role_pids(self):
        expected = family.row_expectations('lan0', ['lan0'], v4=True, v6=True, ra=True, row_enabled=True)
        view = copy.deepcopy(expected)
        for name, row in view.items():
            row.update(detail='Bounded public observation', process_state='running',
                       pid=173 if name in ('dns_service', 'system_dns', 'dhcpv4', 'dhcpv4_relay') else 174,
                       process_listener_present=None if name == 'router_advertisements' else True)
        view['system_dns']['mode'] = 'shared'
        view['dhcpv6'].update(prefix_delegation_server=False, dynamic_dns_lease_name_sharing=False)
        family.validate_rows(view, expected, ipv6_engine=True)
        for name, key, value in (('dhcpv4', 'enabled', 1), ('dhcpv4_relay', 'pid', 999),
                                 ('router_advertisements', 'pid', 173), ('dhcpv6', 'pid', True),
                                 ('dns_service', 'detail', '')):
            changed = copy.deepcopy(view); changed[name][key] = value
            with self.subTest(name=name, key=key), self.assertRaises(RuntimeError):
                family.validate_rows(changed, expected, ipv6_engine=True)

    def test_retained_disabled_rows_are_configured_not_eligible(self):
        value = family.row_expectations('lan0', ['lan0'], v4=True, v6=True, ra=True, row_enabled=False)
        self.assertEqual(value['dhcpv6']['state'], 'no_enabled_interfaces')
        self.assertTrue(value['dhcpv6']['configured'])
        self.assertFalse(value['dhcpv6']['eligible'])
        self.assertEqual(value['dhcpv6_relay']['state'], 'disabled')
        self.assertTrue(value['dhcpv6_relay']['configured'])
        self.assertFalse(value['dhcpv6_relay']['enabled'])

    def test_ra_only_requires_no_server_running_or_udp_listening(self):
        value = family.row_expectations('lan0', ['lan0'], v4=True, v6=False, ra=True, row_enabled=True)
        self.assertTrue(value['router_advertisements']['running'])
        self.assertIsNone(value['router_advertisements']['listening'])
        self.assertFalse(value['dhcpv6']['running'])
        self.assertFalse(value['dhcpv6']['listening'])
        self.assertTrue(value['dhcpv6']['configured'])
        self.assertTrue(value['dhcpv6']['eligible'])

    def test_explicit_rollback_rejects_expired_absent_or_foreign_transaction(self):
        for pending, owned in ((None, 'ours'), ({'id': 'foreign', 'phase': 'applied'}, 'ours'),
                                ({'id': 'ours', 'phase': 'rollback'}, 'ours'),
                                ({'id': 'ours', 'phase': 'applied'}, None), ({}, 'ours')):
            with self.subTest(pending=pending), self.assertRaises(RuntimeError):
                family.rollback_observation(pending, owned, True)
        self.assertTrue(family.rollback_observation({'id': 'ours', 'phase': 'applied'}, 'ours', True))

    def test_cleanup_absence_is_idempotent_but_foreign_pending_is_never_adopted(self):
        self.assertFalse(family.rollback_observation(None, 'ours', False))
        self.assertTrue(family.rollback_observation({'id': 'ours', 'phase': 'rollback'}, 'ours', False))
        with self.assertRaises(RuntimeError):
            family.rollback_observation({'id': 'foreign', 'phase': 'applied'}, 'ours', False)

    def test_ambiguous_accepted_mutation_refuses_unknown_pending_cleanup(self):
        network = {'revision': 3, 'management': {'interfaces': ['lan']}, 'interfaces': [
            {'id': 'lan', 'name': 'lan0', 'role': 'lan', 'enabled': True, 'ipv4_mode': 'static',
             'addresses': ['192.168.77.10/24']}]}
        services = {'dns': {'enabled': True, 'client_enabled': True, 'listen_interfaces': ['lan0']},
                    'dhcp': [], 'dhcp_reservations': [], 'dhcpv4_enabled': True}
        advanced = {'dhcpv6_enabled': False, 'router_advertisements_enabled': False,
                    **{key: [] for key in ('ipv6', 'dhcp_relay', 'prefix_delegation', 'wireguard', 'tunnels', 'vrfs')},
                    **{key: {'enabled': False} for key in ('time', 'routing', 'ha', 'logging')}}
        pending = None
        calls = []

        def api(path, method='GET', body=None):
            nonlocal pending
            calls.append((path, method))
            if path == '/api/system/installation':
                return {'state': {'persistent': False}}
            if path == '/api/network' and method == 'GET':
                return {'config': copy.deepcopy(network), 'pending': copy.deepcopy(pending)}
            if path == '/api/services' and method == 'GET':
                return copy.deepcopy(services)
            if path == '/api/advanced' and method == 'GET':
                return {'configuration': copy.deepcopy(advanced)}
            if path == '/api/network' and method == 'PUT':
                pending = {'id': 'accepted-but-unknown', 'phase': 'applied'}
                raise OSError('synthetic response loss after acceptance')
            raise AssertionError('Unexpected mutation or cleanup: ' + path)

        with tempfile.TemporaryDirectory() as temporary, redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError):
                family.run(api=api, frame=lambda _: {'controller': SHA, 'launcher': SHA},
                           wait_for=lambda callback, label, timeout: callback(),
                           startup_budget=lambda _: 310, bind_applied_transaction=lambda *args: None,
                           output=temporary, controller_sha256=SHA, launcher_sha256=SHA,
                           native_sha256=SHA, source_bindings={})
            report = json.loads((Path(temporary) / 'managed-family-results.json').read_text())
        self.assertEqual(report['result'], 'FAIL')
        self.assertEqual(report['restore'], 'FAIL')
        self.assertIn('unowned', report['restore_failure'])
        self.assertNotIn(('/api/network/rollback', 'POST'), calls)
        self.assertEqual(sum(method == 'PUT' for _, method in calls), 1)


class WrapperTests(unittest.TestCase):
    def test_all_original_core_check_asts_and_non_main_helpers_preserved(self):
        original = (wrapper.REPO / wrapper.HARNESS).read_text()
        transformed = wrapper.transformed_harness(original)
        self.assertEqual(wrapper.check_call_ast(original), wrapper.check_call_ast(transformed))
        self.assertEqual(len(wrapper.check_call_ast(original)), 54)
        self.assertEqual(transformed.count('MANAGED_FAMILY_MODULE.run('), 1)
        self.assertEqual(transformed.count("report['core_qualified'] = True"), 1)

    def test_missing_or_duplicate_hook_is_refused(self):
        original = (wrapper.REPO / wrapper.HARNESS).read_text()
        anchor = "                report['core_qualified'] = True\n"
        for source in (original.replace(anchor, ''), original.replace(anchor, anchor + anchor)):
            with self.assertRaises(RuntimeError):
                wrapper.transformed_harness(source)

    def test_only_explicit_unchanged_engineering_core_profile_is_accepted(self):
        argv = argv_fixture()
        self.assertEqual(wrapper.core_arguments(argv)['--memory-mib'], '4096')
        for flag, value in (('--label', 'source'), ('--memory-mib', '6144'), ('--expected-version', '0.5.0'),
                            ('--tool-root', '/tmp/other-native-tools'), ('--vcpus', '7')):
            bad = list(argv)
            if flag in bad:
                bad[bad.index(flag) + 1] = value
            else:
                bad.extend([flag, value])
            with self.subTest(flag=flag), self.assertRaises(RuntimeError):
                wrapper.core_arguments(bad)

    def test_abbreviated_equals_duplicate_or_missing_flag_is_refused(self):
        argv = argv_fixture()
        variants = [argv + ['--iso', '/tmp/foreign'], argv + ['--i', '/tmp/foreign'],
                    argv + ['--iso=/tmp/foreign'], argv + ['--core'],
                    [value for value in argv if value != '--core'], argv[:-1]]
        for variant in variants:
            with self.subTest(tail=variant[-2:]), self.assertRaises(RuntimeError):
                wrapper.core_arguments(variant)


if __name__ == '__main__':
    unittest.main(verbosity=2)
