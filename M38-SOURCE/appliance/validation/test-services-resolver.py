#!/usr/bin/env python3
"""Offline regression for bounded, read-only source resolver observations."""
import copy
import importlib.util
from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'services_topology', Path(__file__).with_name('services-topology-check.py'))
services = importlib.util.module_from_spec(spec)
spec.loader.exec_module(services)


class RecordingVga:
    """Exercise the real frame emitter without starting an emulator."""
    def __init__(self):
        self.lines = []
        self.frame = None

    def type(self, value):
        self.lines.append(value)
        self.frame = re.match(
            r"printf 'AEGIS_ORIGIN_BEGIN_%s\\n' ([0-9a-f]{8}); ", value)[1]

    def text(self):
        return ('AEGIS_ORIGIN_BEGIN_' + self.frame + '\nok=1;\n'
                + 'AEGIS_ORIGIN_END_' + self.frame)


def policy(name='aegis.home.arpa', interface='lan0'):
    hostname, domain = name.split('.', 1)
    return {
        'hostname': hostname,
        'dns': {'enabled': True, 'local_domain': domain,
                'local_records': [{'name': name, 'address': services.LAN}]},
        'management': {'interface': interface},
        'interfaces': [{'name': interface, 'zone': 'lan',
                        'addresses': [services.LAN + '/24']}]}


def target(name='aegis.home.arpa', interface='lan0'):
    return services.appliance_resolver_target(policy(name, interface))


class SourceResolverTests(unittest.TestCase):
    def test_actual_framed_lines_fit_for_every_allowed_name_and_interface_length(self):
        maximum = 0
        for name_length in range(3, 254):
            for interface_length in range(1, 16):
                selected = target('a.' + 'b' * (name_length - 2), 'i' * interface_length)
                self.assertIsNotNone(selected)
                vga = RecordingVga()
                for command in services.source_resolver_commands(selected):
                    services.origin.framed_probe(vga, command)
                for line in vga.lines:
                    self.assertTrue(line.isascii())
                    self.assertTrue(line.endswith('\n'))
                    # Includes the frame emitter and newline, not just payload.
                    self.assertLessEqual(len(line), 900)
                    maximum = max(maximum, len(line))
        self.assertLess(maximum, 1022)

    def test_actual_framed_shell_syntax_at_lengths_and_allowed_punctuation(self):
        names = ['a.b', 'aegis.home.arpa', 'a.B-c.0',
                 'a.' + 'b' * 250, 'a.' + 'b' * 251]
        interfaces = ['i', 'a_B-1.2', 'i' * 15]
        for name in names:
            for interface in interfaces:
                selected = target(name, interface)
                self.assertIsNotNone(selected)
                vga = RecordingVga()
                for command in services.source_resolver_commands(selected):
                    services.origin.framed_probe(vga, command)
                for line in vga.lines:
                    parsed = subprocess.run(['/bin/sh', '-n'], input=line,
                                            text=True, capture_output=True, check=False)
                    self.assertEqual(parsed.returncode, 0, parsed.stderr)

    def test_policy_target_failures_never_emit_console_or_query_commands(self):
        cases = []
        value = policy(); value['dns']['enabled'] = False; cases.append(value)
        value = policy(); value['dns']['local_records'] = []; cases.append(value)
        value = policy(); value['dns']['local_records'][0]['address'] = '203.0.113.1'; cases.append(value)
        value = policy(); value['dns']['local_records'].append(
            {'name': 'AEGIS.HOME.ARPA.', 'address': '203.0.113.1'}); cases.append(value)
        value = policy(); value['interfaces'][0]['zone'] = 'wan'; cases.append(value)
        value = policy(); value['interfaces'][0]['addresses'] = ['192.168.77.11/24']; cases.append(value)
        value = policy(); value['interfaces'].append(copy.deepcopy(value['interfaces'][0])); cases.append(value)
        value = policy(); value['management']['interface'] = 'other'; cases.append(value)
        value = policy(); value['hostname'] = 'a;id'; cases.append(value)
        cases.append(policy('a.' + 'b' * 252))
        cases.append(policy(interface='i' * 16))
        cases.append(policy(interface='i;id'))
        for value in cases:
            selected = services.appliance_resolver_target(value)
            self.assertIsNone(selected)
            with patch.object(services.origin, 'framed_probe') as probe:
                self.assertEqual(services.observe_source_resolver(None, selected), ({}, 0.0))
                probe.assert_not_called()

    def test_failed_observed_prerequisites_never_emit_ping(self):
        good = {'binary': services.PRODUCT_BUSYBOX_SHA256['source'],
                'hosts_absent': '1', 'address_owned': '1', 'resolv_readable': '0'}
        for field, wrong in [('binary', 'wrong'), ('binary', ''), ('binary', None),
                             ('hosts_absent', '0'), ('hosts_absent', '11'), ('hosts_absent', None),
                             ('address_owned', '0'), ('address_owned', '11'), ('address_owned', None)]:
            observed = dict(good)
            if wrong is None:
                observed.pop(field)
            else:
                observed[field] = wrong
            identity = {key: value for key, value in observed.items() if key != 'address_owned'}
            ownership = {key: value for key, value in observed.items() if key == 'address_owned'}
            with patch.object(services.origin, 'framed_probe',
                              side_effect=[identity, ownership]) as probe:
                result, elapsed = services.observe_source_resolver(None, target())
                self.assertEqual(probe.call_count, 2)
                self.assertFalse(services.source_resolver_guards_pass(result))
                self.assertNotIn('probe_executed', result)
                self.assertGreaterEqual(elapsed, 0)
                self.assertTrue(all(' ping ' not in call.args[1] for call in probe.call_args_list))

    def test_verified_prerequisites_emit_one_bounded_shipped_applet_query(self):
        replies = [
            {'binary': services.PRODUCT_BUSYBOX_SHA256['source'], 'hosts_absent': '1',
             'resolv_readable': '0'},
            {'address_owned': '1'},
            {'probe_executed': '1', 'exit': '0', 'output': ''}]
        with patch.object(services.origin, 'framed_probe', side_effect=replies) as probe:
            result, elapsed = services.observe_source_resolver(None, target())
            self.assertEqual(probe.call_count, 3)
            self.assertTrue(services.source_resolver_guards_pass(result))
            self.assertEqual(result['probe_executed'], '1')
            self.assertEqual(result['resolv_readable'], '0')
            self.assertGreaterEqual(elapsed, 0)
            self.assertTrue(all(call.kwargs == {'timeout': 25} for call in probe.call_args_list))
            query = probe.call_args_list[-1].args[1]
            self.assertIn('timeout -s KILL 8 /bin/busybox ping -n -c 1 -W 1 aegis.home.arpa', query)
            self.assertEqual(query.count(' ping '), 1)

    def test_guest_rechecks_negative_guards_without_invoking_any_applet(self):
        query = services.source_resolver_commands(target())[2]
        good = {'resolver_hash': services.PRODUCT_BUSYBOX_SHA256['source'],
                'resolver_hosts': '1', 'resolver_owner': '1'}
        for field, wrong in [('resolver_hash', 'wrong'), ('resolver_hosts', '0'),
                             ('resolver_owner', '0'), ('resolver_hosts', ''),
                             ('resolver_owner', '11')]:
            env = dict(good); env[field] = wrong
            result = subprocess.run(['/bin/sh', '-c', query], env=env,
                                    text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, 'probe_executed=0;')
            self.assertEqual(result.stderr, '')

    def test_oversized_or_non_ascii_command_is_rejected_before_console_io(self):
        for name in ['a.' + 'b' * 1000, 'a.\u00e9']:
            with patch.object(services.origin, 'framed_probe') as probe:
                with self.assertRaisesRegex(RuntimeError, 'interactive input bound'):
                    services.observe_source_resolver(None,
                        {'name': name, 'interface': 'lan0', 'address': services.LAN})
                probe.assert_not_called()


if __name__ == '__main__':
    unittest.main()
