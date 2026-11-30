#!/usr/bin/env python3
"""Inert contract/refusal controls; no guest, network, engine or private key read."""
import base64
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
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = load('installed_family_controls', HERE / 'installed-family-persistence.py')
wrapper = load('installed_family_wrapper_controls', HERE / 'run-installer-lifecycle-supplements.py')
optical = wrapper.reviewed_optical()
validator = load('installed_family_existing_validator', wrapper.FAMILY_VALIDATOR)


def network():
    return {'schema_version': 1, 'revision': 7,
        'interfaces': [
            {'id': 'lan-fixture', 'name': 'lan0', 'kind': 'ethernet', 'enabled': True,
             'addresses': [], 'ipv4_mode': 'disabled', 'dhcp_server': False},
            {'id': 'bridge-persist', 'name': 'br-persist', 'kind': 'bridge', 'enabled': True,
             'addresses': ['192.168.0.240/24'], 'members': ['lan-fixture'], 'stp': True,
             'bridge_vlan': {'ports': [{'interface_id': 'lan-fixture', 'mode': 'hybrid', 'pvid': 1, 'tagged': [37]}],
                             'router': {'pvid': 1, 'tagged': [37]}}},
            {'id': 'vlan-persist', 'name': 'vlan37', 'kind': 'vlan', 'enabled': True,
             'parent': 'bridge-persist', 'vlan_id': 37, 'addresses': ['192.168.37.1/24'],
             'ipv4_mode': 'static', 'fallback_address': None, 'dhcp_server': False}],
        'management': {'interfaces': ['bridge-persist'], 'allow_wan': False, 'allowed_networks': [], 'https_port': 443},
        'routes': [{'id': 'persist4', 'destination': '10.77.0.0/16'},
                   {'id': 'persist6', 'destination': '2001:db8:77::/48'}]}


def services():
    return {'dhcpv4_enabled': True, 'dhcp': [], 'dhcp_reservations': [],
            'dns': {'enabled': True, 'client_enabled': True, 'listen_mode': 'automatic',
                    'listen_interfaces': ['br-persist', 'vlan37', 'vlan38'],
                    'txt_records': [{'name': 'persistent.home.arpa', 'text': 'core05-persisted'}]}}


def advanced():
    return {'dhcpv6_enabled': False, 'router_advertisements_enabled': False,
            'ipv6': [], 'dhcp_relay': [], 'prefix_delegation': [], 'wireguard': [], 'tunnels': [], 'vrfs': [],
            'time': {'enabled': False}, 'routing': {'enabled': False},
            'ha': {'enabled': False}, 'logging': {'enabled': False}}


def interface_data():
    row = {'ifindex': 38, 'ifname': 'vlan38', 'flags': ['BROADCAST', 'MULTICAST', 'UP', 'LOWER_UP'],
           'addr_info': [{'family': 'inet', 'local': '192.168.38.1', 'prefixlen': 24, 'scope': 'global'},
                         {'family': 'inet6', 'local': 'fd7a:ae61:38::1', 'prefixlen': 64, 'scope': 'global'},
                         {'family': 'inet6', 'local': 'fe80::1', 'prefixlen': 64, 'scope': 'link'}]}
    return [row]


def inventory():
    return {'inventory': [{'name': 'vlan38', 'kind': 'vlan', 'parent': 'br-persist', 'vlan_id': 38,
                           'addresses': [helper.IPV4, helper.IPV6]}]}


def encoded(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


class Observation:
    def __init__(self, directory):
        self.expected = {'root': 'a' * 64, 'controller': 'b' * 64, 'launcher': 'c' * 64, 'dnsmasq': 'd' * 64}
        self.subject = helper.InstalledFamilies(api_client=lambda _: None, password='private-control-sentinel',
            native_context=lambda: {}, validator=validator, expected=self.expected,
            output=directory, bindings={'inert_control': True})
        config, service, adv = helper.prepare_network(network()), helper.prepare_services(services()), helper.prepare_advanced(advanced())
        self.subject.prepared = {'network': helper.network_intent(config), 'services': service, 'advanced': adv}
        self.service = copy.deepcopy(service)
        roles = validator.row_expectations('vlan38', service['dns']['listen_interfaces'],
            v4=False, v6=True, ra=True, row_enabled=True, relay_configured=False)
        for name, row in roles.items():
            row.update(detail='inert native observation', process_state='running',
                       pid=41 if name in ('dns_service', 'system_dns', 'dhcpv4', 'dhcpv4_relay') else 42)
            row['process_listener_present'] = (None if name == 'router_advertisements' else
                name not in ('dhcpv4', 'dhcpv4_relay'))
        roles['system_dns']['mode'] = 'shared'
        roles['dhcpv6'].update(prefix_delegation_server=False, dynamic_dns_lease_name_sharing=False)
        mode = {'interface': 'vlan38', 'configured_mode': 'stateful', 'configured_enabled': True,
                'dhcpv6_mode': 'stateful_ia_na', 'ra_mode': 'stateful', 'ra_slaac_fallback': False}
        for role in ('dhcpv6', 'router_advertisements'):
            roles[role]['effective_modes'] = [copy.deepcopy(mode)]
        self.service.update(roles)
        self.config = config
        self.adv = adv
        self.cold = False
        self.boot_id = '11111111-1111-4111-8111-111111111111'
        self.config_hashes = {'dnsmasq': 'e' * 64, 'dhcpv6': 'f' * 64}
        self.subject.get, self.subject.frame = self.get, self.frame

    def get(self, port, path):
        if path == '/api/system/installation':
            return {'state': {'persistent': True, 'mounted': True, 'device_identity_matches': True},
                    'boot': {'source': 'installed_disk' if self.cold else 'live_media'},
                    'immutable_root': {'payload_sha256': self.expected['root']}}
        if path == '/api/network':
            return {'pending': None, 'config': copy.deepcopy(self.config), **inventory()}
        if path == '/api/services': return copy.deepcopy(self.service)
        if path == '/api/advanced': return {'configuration': copy.deepcopy(self.adv)}
        raise AssertionError(path)

    def frame(self, command):
        if "printf 'addresses='" in command: return {'addresses': encoded(interface_data())}
        if "printf 'controller='" in command:
            return {'controller': self.expected['controller'], 'launcher': self.expected['launcher'],
                    'boot_id': self.boot_id, 'v4': '0', 'v6': '1'}
        if "printf 'leases='" in command:
            return {'leases': 'absent', 'leases6': '81a4,65534,65534,644,1,112,1'}
        name = 'dhcpv6' if '/run/aegis/dhcpv6.' in command else 'dnsmasq'
        pid = 42 if name == 'dhcpv6' else 41
        if "printf ';argv='" in command:
            args = ['/usr/sbin/dnsmasq', '--conf-file=/run/aegis/' + name + '.conf',
                    '--pid-file=/run/aegis/' + name + '.pid', '--user=nobody', '--group=nogroup',
                    '--dhcp-leasefile=/var/lib/aegis/dhcp/' + ('leases6' if name == 'dhcpv6' else 'leases')]
            return {'pidfile': str(pid), 'exe': '/usr/sbin/dnsmasq', 'uid': '65534,65534,65534,65534',
                    'birth': str(pid) + ',S,100', 'argv': base64.b64encode(('\0'.join(args) + '\0').encode()).decode()}
        return {'pidfile': str(pid), 'birth': str(pid) + ',S,100', 'net': 'net:[4026531840]',
                'selfnet': 'net:[4026531840]', 'binary': self.expected['dnsmasq'], 'config': self.config_hashes[name]}


class FamilyControls(unittest.TestCase):
    def test_adds_only_separate_vlan_and_two_tag_memberships(self):
        before = network(); original = copy.deepcopy(before)
        result = helper.prepare_network(before)
        self.assertEqual(before, original)
        self.assertEqual(result['management'], before['management'])
        self.assertEqual(result['routes'], before['routes'])
        self.assertEqual(result['interfaces'][0], before['interfaces'][0])
        self.assertEqual(result['interfaces'][2], before['interfaces'][2])
        bridge = copy.deepcopy(result['interfaces'][1]); bridge['bridge_vlan']['ports'][0]['tagged'].remove(38)
        bridge['bridge_vlan']['router']['tagged'].remove(38)
        self.assertEqual(bridge, before['interfaces'][1])
        self.assertEqual(result['interfaces'][-1]['addresses'], [helper.IPV4, helper.IPV6])
        self.assertIs(result['interfaces'][-1]['dhcp_server'], False)

    def test_refuses_preexisting_vlan_and_changed_original_topology(self):
        changes = [lambda v: v['interfaces'].append({'id': helper.INTERFACE_ID, 'name': 'different'}),
                   lambda v: v['interfaces'].append({'id': 'other', 'name': helper.INTERFACE}),
                   lambda v: v['interfaces'][1]['addresses'].append('fd00::1/64'),
                   lambda v: v['interfaces'][1]['bridge_vlan']['ports'][0].update(pvid=2),
                   lambda v: v['interfaces'][2].update(parent='other'),
                   lambda v: v['routes'].pop()]
        for change in changes:
            value = network(); change(value)
            with self.assertRaises(RuntimeError): helper.prepare_network(value)

    def test_retains_pool_with_explicit_disabled_v4_and_unchanged_dns(self):
        value = services(); result = helper.prepare_services(value)
        self.assertIs(result['dhcpv4_enabled'], False)
        self.assertEqual(result['dhcp'], [helper.POOL])
        self.assertEqual(result['dns'], value['dns'])
        self.assertEqual(value['dhcp'], [])
        for change in (lambda v: v.update(dhcp=[helper.POOL]),
                       lambda v: v.update(dhcpv4_enabled=None),
                       lambda v: v['dns']['listen_interfaces'].remove('vlan38')):
            bad = services(); change(bad)
            with self.assertRaises(RuntimeError): helper.prepare_services(bad)

    def test_explicit_ipv6_and_ra_opt_in_requires_unconfigured_optional_services(self):
        value = advanced(); result = helper.prepare_advanced(value)
        self.assertEqual(result['ipv6'], [helper.ROW])
        self.assertIs(result['dhcpv6_enabled'], True)
        self.assertIs(result['router_advertisements_enabled'], True)
        self.assertEqual(value, advanced())
        for name in ('ipv6', 'dhcp_relay', 'prefix_delegation', 'wireguard', 'tunnels', 'vrfs'):
            bad = advanced(); bad[name] = [{'enabled': False}]
            with self.assertRaises(RuntimeError): helper.prepare_advanced(bad)
        for name in ('time', 'routing', 'ha', 'logging'):
            bad = advanced(); bad[name]['enabled'] = True
            with self.assertRaises(RuntimeError): helper.prepare_advanced(bad)

    def test_native_frame_requires_exact_nonce_uid_unique_fields_and_bounds(self):
        self.assertEqual(helper.frame_fields('probe_nonce=n;probe_uid=0\n;value=one;', 'n'), {'value': 'one'})
        for bad in ('probe_nonce=wrong;probe_uid=0;', 'probe_nonce=n;probe_uid=1;',
                    'probe_nonce=n;probe_uid=0;value=one;value=two;',
                    'probe_nonce=n;probe_uid=0;broken;', 'x' * 4097,
                    'probe_nonce=n;probe_uid=0;value=a\x00b;'):
            with self.assertRaises(RuntimeError): helper.frame_fields(bad, 'n')

    def test_native_vlan_requires_actual_exact_addresses_and_up_state(self):
        self.assertEqual(helper.interface_observation(inventory(), encoded(interface_data()))['addresses'],
                         sorted([helper.IPV4, helper.IPV6]))
        for change in (lambda v: v[0].update(ifname='vlan39'), lambda v: v[0].update(flags=['BROADCAST']),
                       lambda v: v[0]['addr_info'][1].update(tentative=True),
                       lambda v: v[0]['addr_info'][1].update(flags=['dadfailed']),
                       lambda v: v[0]['addr_info'][1].update(local='fd7a:ae61:39::1'),
                       lambda v: v[0]['addr_info'].append(copy.deepcopy(v[0]['addr_info'][0]))):
            bad = interface_data(); change(bad)
            with self.assertRaises(RuntimeError): helper.interface_observation(inventory(), encoded(bad))
        bad = inventory(); bad['inventory'][0]['parent'] = 'other'
        with self.assertRaises(RuntimeError): helper.interface_observation(bad, encoded(interface_data()))

    def test_native_address_decode_rejects_oversize_and_malformed_input(self):
        for value in ('not-base64', base64.b64encode(b'x' * 2305).decode(), encoded({}), encoded([])):
            with self.assertRaises(RuntimeError): helper.interface_observation(inventory(), value)

    def test_lease_observation_distinguishes_absence_from_unsafe_file(self):
        self.assertEqual(helper.lease_metadata('absent'), {'present': False})
        self.assertEqual(helper.lease_metadata('81a4,65534,65534,644,1,112,1')['mode'], '0644')
        for bad in ('symlink', 'a1ff,0,0,777,1,112,1', '81b6,0,0,666,1,112,1',
                    '81a4,1,0,644,1,112,1', '81a4,0,0,644,1,112,2', '81a4,0,0,600,1,112,1'):
            with self.assertRaises(RuntimeError): helper.lease_metadata(bad)

    def test_ssh_uses_original_exact_pin_private_metadata_and_minimal_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            (root / 'client-key').write_text('INERT SYNTHETIC FILE'); (root / 'client-key').chmod(0o600)
            public = 'ssh-ed25519 AAAA inert-public-control'
            (root / 'known_hosts').write_text('aegis-installed-ssh ' + public + '\n'); (root / 'known_hosts').chmod(0o600)
            context = {'port': 2222, 'environment': {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'},
                       'prefix': ['/pinned-loader', '--library-path', '/pinned-libraries'],
                       'client': '/pinned-ssh', 'key_dir': root, 'host_identity': {'public_key': public}}
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('No private bytes may be read')):
                argv = helper.client_command(context, 'id -u')
            self.assertIn('StrictHostKeyChecking=yes', argv)
            self.assertIn('IdentityAgent=none', argv)
            self.assertIn('ClearAllForwardings=yes', argv)
            self.assertEqual(argv[-3:], ['2222', 'admin@127.0.0.1', 'id -u'])
            bad = copy.deepcopy(context); bad['environment']['LD_PRELOAD'] = 'unsafe'
            with self.assertRaises(RuntimeError): helper.client_command(bad, 'id -u')
            (root / 'client-key').chmod(0o644)
            with self.assertRaises(RuntimeError): helper.client_command(context, 'id -u')
            (root / 'client-key').chmod(0o600)
            (root / 'known_hosts').write_text('changed pin\n')
            with self.assertRaises(RuntimeError): helper.client_command(context, 'id -u')

    def test_existing_identity_probe_changes_only_fixed_packaged_base64_utility(self):
        for engine in ('dnsmasq', 'dhcpv6'):
            original = validator.process_commands(engine, 42)
            changed = tuple(v.replace('/run/m04-media/busybox base64', '/usr/bin/openssl base64 -A') for v in original)
            self.assertEqual(changed[1], original[1])
            self.assertEqual(changed[0].replace('/usr/bin/openssl base64 -A', '/run/m04-media/busybox base64'), original[0])
            self.assertNotIn('/run/m04-media/', ''.join(changed))

    def test_original_callbacks_run_exactly_once_first_and_preserve_return(self):
        with tempfile.TemporaryDirectory() as directory:
            subject = Observation(directory).subject
            events = []
            def original(port, fallback):
                events.append(('original', port, fallback)); return 'original return'
            subject.setup = lambda port: events.append(('setup', port))
            subject.cold = lambda port: events.append(('cold', port))
            self.assertEqual(subject.wrap_initial(original)(1, 2), 'original return')
            self.assertEqual(subject.wrap_cold(original)(3, 4), 'original return')
            self.assertEqual(events, [('original', 1, 2), ('setup', 1), ('original', 3, 4), ('cold', 3)])
            def fail(*args): raise RuntimeError('original failure')
            with self.assertRaisesRegex(RuntimeError, 'original failure'): subject.wrap_initial(fail)(1, 2)
            self.assertEqual(len(events), 4)

    def test_distinct_boot_with_reused_pid_and_ticks_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            observation = Observation(directory)
            observation.subject.observe(1, cold=False)
            observation.cold = True; observation.boot_id = '22222222-2222-4222-8222-222222222222'
            observation.subject.observe(1, cold=True)
            rows = observation.subject.report['observations']
            self.assertEqual([r['pid'] for r in rows[0]['processes']], [r['pid'] for r in rows[1]['processes']])
            self.assertEqual([r['start_ticks'] for r in rows[0]['processes']], [r['start_ticks'] for r in rows[1]['processes']])
            self.assertNotEqual(rows[0]['boot_id'], rows[1]['boot_id'])

    def test_same_boot_or_changed_generated_configuration_is_rejected(self):
        for change in ('same_epoch', 'different_config'):
            with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
                observation = Observation(directory); observation.subject.observe(1, cold=False)
                observation.cold = True
                if change == 'different_config':
                    observation.boot_id = '22222222-2222-4222-8222-222222222222'
                    observation.config_hashes['dhcpv6'] = '1' * 64
                with self.assertRaises(RuntimeError): observation.subject.observe(1, cold=True)

    def test_only_exact_network_busy_reads_are_retried(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(helper.time, 'sleep'):
            subject = Observation(directory).subject
            responses = [(422, {'error': 'network settings are busy; retry'}), (200, {'pending': None})]
            subject.connect = lambda _: (lambda *a, **k: responses.pop(0), 'inert-token')
            self.assertEqual(helper.InstalledFamilies.get(subject, 1, '/api/network'), {'pending': None})
            self.assertEqual(responses, [])
            for path, status, message in (('/api/advanced', 422, 'network settings are busy; retry'),
                                          ('/api/network', 422, 'validation failed'),
                                          ('/api/network', 503, 'unknown')):
                subject.connect = lambda _, s=status, m=message: (lambda *a, **k: (s, {'error': m}), 'inert-token')
                with self.assertRaises(RuntimeError): helper.InstalledFamilies.get(subject, 1, path)

    def test_owned_transaction_confirms_once_and_never_replays_mutation(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            subject = Observation(directory).subject; calls = []
            pending = iter([None, {'id': 'owned-1', 'phase': 'applied'}])
            subject.get = lambda *a: {'pending': next(pending)}
            def api(path, method='GET', payload=None, token=None):
                calls.append((path, method, copy.deepcopy(payload)))
                if path == '/api/network/confirm': return 200, {'confirmed': True, 'audit_recorded': True}
                return 200, {'commit_id': 'owned-1', 'audit_recorded': True}
            subject.connect = lambda _: (api, 'inert-token')
            subject.transaction(1, '/api/services', {'dhcpv4_enabled': False}, 'inert action')
            self.assertEqual([v[:2] for v in calls], [('/api/services', 'PUT'), ('/api/network/confirm', 'POST')])
            self.assertEqual(calls[1][2], {'id': 'owned-1'})
            self.assertIsNone(subject.owned_pending)

    def test_cleanup_refuses_unknown_foreign_pending_or_unclean_acknowledgement(self):
        for owned in (None, 'owned-1'):
            with tempfile.TemporaryDirectory() as directory:
                subject = Observation(directory).subject; subject.modified = True; subject.owned_pending = owned
                subject.get = lambda *a: {'pending': {'id': 'foreign-1', 'phase': 'applied'}}
                subject.connect = lambda _: self.fail('A foreign rollback must not be sent')
                with self.assertRaises(RuntimeError): subject.cleanup_pending(1)
        with tempfile.TemporaryDirectory() as directory:
            subject = Observation(directory).subject; subject.modified = True; subject.owned_pending = 'owned-1'
            subject.get = lambda *a: {'pending': {'id': 'owned-1', 'phase': 'applied'}}
            subject.connect = lambda _: (lambda *a: (200, {'rollback_requested': True, 'audit_recorded': False}), 'inert-token')
            with self.assertRaises(RuntimeError): subject.cleanup_pending(1)

    def test_own_cleanup_clears_only_acknowledged_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            subject = Observation(directory).subject; subject.modified = True; subject.owned_pending = 'owned-1'
            pending = iter([{'id': 'owned-1', 'phase': 'applied'}, None])
            subject.get = lambda *a: {'pending': next(pending)}
            calls = []
            def api(*args):
                calls.append(args[:3]); return 200, {'rollback_requested': True, 'audit_recorded': True}
            subject.connect = lambda _: (api, 'inert-token')
            subject.cleanup_pending(1)
            self.assertEqual(calls, [('/api/network/rollback', 'POST', {})])
            self.assertIsNone(subject.owned_pending)

    def test_final_receipt_cannot_pass_with_missing_checkpoint_or_input_drift(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            subject = Observation(directory).subject
            with self.assertRaises(RuntimeError): subject.require_complete()
            subject.report.update(initial_provisioning_passed=True, cold_boot_passed=True)
            self.assertEqual(subject.finish(parent_failure=None, inputs_unchanged=False)['result'], 'FAIL')
            self.assertEqual(subject.finish(parent_failure='original failure', inputs_unchanged=True)['result'], 'FAIL')
            self.assertNotIn('private-control-sentinel', subject.path.read_text())


class WrapperControls(unittest.TestCase):
    def test_all_original_assertions_helpers_and_boot_calls_are_preserved(self):
        original = (optical.REPO / optical.HARNESS).read_text()
        changed = wrapper.transformed_harness(original, optical)
        self.assertEqual(len(optical.assertion_asts(original)), 85)
        self.assertEqual(optical.assertion_asts(original), optical.assertion_asts(changed))
        self.assertEqual(optical.helper_asts(original), optical.helper_asts(changed))
        self.assertEqual(changed.count('on_ready=family_session.wrap_initial(provision_password)'), 1)
        self.assertEqual(changed.count('on_ready=family_session.wrap_cold(verify_password)'), 1)
        self.assertEqual(changed.count('on_ready=lambda port, fallback: verify_password('),
                         original.count('on_ready=lambda port, fallback: verify_password('))
        self.assertEqual(changed.count('optical_session.reverse()'), 1)
        self.assertEqual(changed.count('optical_session.forward()'), 1)
        self.assertEqual(changed.count('family_session.require_complete()'), 1)
        boot_calls = lambda source: sum(isinstance(node, wrapper.ast.Call) and isinstance(node.func, wrapper.ast.Name)
                                       and node.func.id == 'boot' for node in wrapper.ast.walk(wrapper.ast.parse(source)))
        self.assertEqual(boot_calls(original), boot_calls(changed))

    def test_missing_or_ambiguous_family_hook_is_refused(self):
        source = (optical.REPO / optical.HARNESS).read_text()
        for bad in (source.replace('on_ready=provision_password if', 'on_ready=other if'),
                    source.replace("            disk = temp / 'install.raw'\n",
                                   "            disk = temp / 'install.raw'\n" * 2)):
            with self.assertRaises(RuntimeError): wrapper.transformed_harness(bad, optical)

    def test_expected_native_requires_exact_protected_executables(self):
        paths = ('usr/bin/aegis', 'etc/init.d/S40aegis', 'usr/sbin/dnsmasq',
                 'usr/bin/openssl', 'usr/sbin/ip', 'bin/busybox')
        records = {p: {'mode': '-rwxr-xr-x', 'owner': '0/0', 'sha256': 'a' * 64} for p in paths}
        self.assertEqual(wrapper.expected_native(records, 'a' * 64, 'b' * 64)['root'], 'b' * 64)
        for path in paths:
            bad = copy.deepcopy(records); bad[path]['owner'] = '1/1'
            with self.assertRaises(RuntimeError): wrapper.expected_native(bad, 'a' * 64, 'b' * 64)
        with self.assertRaises(RuntimeError): wrapper.expected_native(records, 'c' * 64, 'b' * 64)

    def test_original_full_verification_and_both_firmware_profiles_remain_required(self):
        old_tests = load('installed_family_original_optical_tests', OPTICAL_TEST_PATH)
        for firmware in ('bios', 'uefi'):
            argv = old_tests.argv(firmware)
            self.assertEqual(optical.installer_arguments(argv)['--firmware'], firmware)
            for flag in ('--verify-state', '--verify-topology', '--verify-core', '--verify-extensions', '--verify-ssh'):
                bad = argv.copy(); bad.remove(flag)
                with self.assertRaises(RuntimeError): optical.installer_arguments(bad)


OPTICAL_TEST_PATH = optical.Path(optical.__file__).with_name('test-optical-isolation.py')

if __name__ == '__main__':
    unittest.main(verbosity=2)
