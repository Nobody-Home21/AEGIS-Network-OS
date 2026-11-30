#!/usr/bin/env python3
"""Offline command/exit regression for the isolated IPv6 forwarding probe."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).with_name('services-m04-selftest.sh').read_text()
HELPERS = 'fail() {' + SOURCE.partition('fail() {')[2].partition('\nnamespace_baseline() {')[0]
PROBE = next(line for line in SOURCE.splitlines() if line.startswith('check positive_ping_ready ipv6-forward '))
EXPECTED = ['ping', '-6', '-c', '1', '-W', '2', '2001:db8:2::2']


def test_shell():
    binary = os.environ.get('AEGIS_TEST_SHELL', '/bin/sh')
    return [binary, 'sh'] if Path(binary).name == 'busybox' else [binary]


class Ipv6ProbeTests(unittest.TestCase):
    def run_probe(self, exit_code):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            # A space verifies that the configured helper remains one argument.
            helper = directory / 'diagnostic busybox'
            helper.write_text('#!/bin/sh\nprintf "BEGIN\\n" >>"$CALLS"\nprintf "%s\\n" "$@" >>"$CALLS"\nexit "$PROBE_EXIT"\n')
            helper.chmod(0o755)
            product_ping = directory / 'ping'
            product_ping.write_text('#!/bin/sh\necho unexpected-product-ping >&2\nexit 99\n')
            product_ping.chmod(0o755)
            env = dict(os.environ, CALLS=str(directory / 'calls'), PROBE_EXIT=str(exit_code),
                       AEGIS_TEST_BUSYBOX=str(helper), PATH=str(directory) + ':' + os.environ['PATH'])
            stub = '''
set -eu
client=isolated-fixture-client
bb=$AEGIS_TEST_BUSYBOX
ip() {
    [ "$1" = netns ] && [ "$2" = exec ] && [ "$3" = "$client" ] || return 88
    shift 3
    "$@"
}
'''
            result = subprocess.run(test_shell(), input=stub + HELPERS + '\n' + PROBE + '\n',
                                    text=True, capture_output=True, env=env, timeout=5)
            calls = (directory / 'calls').read_text().splitlines()
            return result, calls

    def test_success_uses_the_configured_diagnostic_helper_and_ipv6_options_once(self):
        result, calls = self.run_probe(0)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(calls, ['BEGIN', *EXPECTED])
        self.assertIn('NATIVE_PROBE_ATTEMPT label=ipv6-forward attempt=1', result.stdout)
        self.assertIn('exit=0', result.stdout)
        self.assertIn('PASS 1:', result.stdout)
        self.assertNotIn('unexpected-product-ping', result.stderr)

    def test_nonzero_child_exit_never_satisfies_the_existing_success_predicate(self):
        for code in [1, 2, 137]:
            result, calls = self.run_probe(code)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(calls, ['BEGIN', *EXPECTED] * 3)
            self.assertEqual(result.stdout.count('NATIVE_PROBE_ATTEMPT label=ipv6-forward'), 3)
            self.assertEqual(result.stdout.count('exit=' + str(code)), 3)
            self.assertNotIn('PASS 1:', result.stdout)
            self.assertIn('AEGIS_SERVICES_M04_FAIL:', result.stdout)
            self.assertNotIn('unexpected-product-ping', result.stderr)


class InspectionEveSelectorTests(unittest.TestCase):
    """Execute the actual diagnostic selector without network or guest changes."""

    def marker(self, rows, family='ipv6', signature=1000001, action='allowed'):
        source = Path(__file__).with_name('core-m05-inspection-selftest.sh').read_text()
        selector = 'eve_marker() {' + source.split('eve_marker() {', 1)[1].split(
            '\ncheck eve_marker ', 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'log').mkdir()
            (directory / 'log/eve.json').write_text(''.join(json.dumps(row) + '\n' for row in rows))
            env = dict(os.environ, work=str(directory), inspection_family=family)
            script = '''set -eu
if [ -n "${AEGIS_TEST_AWK:-}" ]; then
    awk() { "$AEGIS_TEST_AWK" awk "$@"; }
fi
''' + selector + '\neve_marker ' + str(signature) + ' ' + action + '\n'
            return subprocess.run(test_shell(), input=script, text=True,
                                  capture_output=True, env=env, timeout=5)

    @staticmethod
    def event(src='fd42:50::100', dst='fd42::2'):
        return {'event_type': 'alert', 'src_ip': src, 'dest_ip': dst, 'proto': 'TCP',
                'alert': {'signature_id': 1000001, 'action': 'allowed'}}

    def assert_marker(self, rows, allowed, **options):
        result = self.marker(rows, **options)
        self.assertEqual(result.returncode == 0, allowed, result.stdout + result.stderr)

    def test_equivalent_compressed_expanded_padded_and_uppercase_addresses(self):
        variants = [
            ('fd42:50::100', 'fd42::2'),
            ('fd42:0050:0000:0000:0000:0000:0000:0100',
             'fd42:0000:0000:0000:0000:0000:0000:0002'),
            ('FD42:0050:0:0::0100', 'Fd42:0:0:0::0002'),
            ('fd42:50:0::0:100', 'fd42::0:0:2'),
            ('fd42:50:0:0:0:0::100', 'fd42:0:0:0:0:0::2'),
        ]
        for source, destination in variants:
            with self.subTest(source=source, destination=destination):
                self.assert_marker([self.event(source, destination)], True)

    def test_wrong_or_missing_endpoint_protocol_signature_and_verdict_are_refused(self):
        for key, value in [('src_ip', 'fd42:50::101'), ('dest_ip', 'fd42::3'),
                           ('src_ip', 'fd43:50::100'), ('dest_ip', 'fd43::2'),
                           ('proto', 'UDP'), ('src_ip', None), ('dest_ip', None)]:
            row = self.event()
            row[key] = value
            with self.subTest(key=key, value=value):
                self.assert_marker([row], False)
        for key in ['src_ip', 'dest_ip', 'proto']:
            row = self.event()
            del row[key]
            self.assert_marker([row], False)
        for signature, action in [(10000010, 'allowed'), (1000002, 'allowed'),
                                  (1000001, 'blocked'), (1000001, 'allowed-extra')]:
            row = self.event()
            row['alert'] = {'signature_id': signature, 'action': action}
            self.assert_marker([row], False)

    def test_invalid_ipv6_strings_never_become_the_expected_address(self):
        malformed = ['', ':fd42:50::100', 'fd42:50::100:', 'fd42:::50:100',
                     'fd42::50::100', 'fd42:00050::100', 'fd42:50::00100',
                     'fd42:50:0:0:0:0:0:0:100', 'fd42:50:0:0:0:100',
                     'fd42:50:0:0:0:0::0:100', 'fd42:50::100%lan0',
                     'fd42:50::100/128', '[fd42:50::100]', ' fd42:50::100',
                     'fd42:50::100 ', 'fd42:5g::100', '192.0.2.1']
        for source in malformed:
            with self.subTest(source=source):
                self.assert_marker([self.event(src=source)], False)

    def test_fields_from_distinct_records_cannot_satisfy_one_match(self):
        wrong_destination = self.event(dst='fd42::3')
        wrong_signature = self.event()
        wrong_signature['alert']['signature_id'] = 1000002
        self.assert_marker([wrong_destination, wrong_signature], False)
        self.assert_marker([wrong_destination, self.event()], True)

    def test_first_endpoint_cannot_be_replaced_by_a_nested_flow_endpoint(self):
        row = self.event(src='fd42:50::101')
        row['flow'] = {'src_ip': 'fd42:50::100', 'dest_ip': 'fd42::2'}
        self.assert_marker([row], False)

    def test_ipv4_and_blocked_signature_branches_keep_their_existing_contract(self):
        row = self.event(src='192.168.50.100', dst='192.0.2.2')
        self.assert_marker([row], True, family='ipv4')
        self.assert_marker([row], False, family='ipv4', signature=1000002)
        blocked = self.event('fd42:0050:0000:0000:0000:0000:0000:0100',
                             'fd42:0000:0000:0000:0000:0000:0000:0002')
        blocked['alert'] = {'signature_id': 1000002, 'action': 'blocked'}
        self.assert_marker([blocked], True, signature=1000002, action='blocked')
        self.assert_marker([blocked], False, signature=1000002, action='allowed')


if __name__ == '__main__':
    unittest.main()
