#!/usr/bin/env python3
"""Offline command/exit regression for the isolated IPv6 forwarding probe."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).with_name('services-m04-selftest.sh').read_text()
HELPERS = 'fail() {' + SOURCE.partition('fail() {')[2].partition('\nnamespace_baseline() {')[0]
PROBE = next(line for line in SOURCE.splitlines() if line.startswith('check positive_ping_ready ipv6-forward '))
EXPECTED = ['ping', '-6', '-c', '1', '-W', '2', '2001:db8:2::2']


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
            result = subprocess.run(['/bin/sh'], input=stub + HELPERS + '\n' + PROBE + '\n',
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


if __name__ == '__main__':
    unittest.main()
