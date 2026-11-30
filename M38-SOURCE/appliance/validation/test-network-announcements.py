#!/usr/bin/env python3
"""Exercise shipped announcement/retry shell functions without host networking."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
S40 = ROOT / 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis'
MONITOR = ROOT / 'appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-monitor'
SOURCE = S40.read_text()
MONITOR_SOURCE = MONITOR.read_text()
FUNCTIONS = SOURCE[SOURCE.index('announce_ipv4() (\n'):SOURCE.index('# LANs are addressed first;')]
RETRY = MONITOR_SOURCE[MONITOR_SOURCE.index('announcement_retry_needed() {\n'):
                       MONITOR_SOURCE.index('recover_interrupted_start() {\n')]
VALID_NAME = next(line for line in SOURCE.splitlines() if line.startswith('valid_name() '))

MOCK = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
root = Path(os.environ['ANNOUNCEMENT_FIXTURE'])
control = json.loads((root / 'control.json').read_text())
state = json.loads((root / 'addresses.json').read_text())
tool, args = Path(sys.argv[0]).name, sys.argv[1:]
with (root / 'calls.jsonl').open('a') as stream:
    stream.write(json.dumps({'tool': tool, 'args': args}) + '\n')
if tool == 'busybox':
    if args == ['arping', '--help']:
        sys.exit(127 if control.get('unsupported_applet') else 0)
    if control.get('arp_error'):
        if control.get('lose_carrier'):
            name = args[args.index('-I') + 1]
            (root / 'sys/class/net' / name / 'carrier').write_text('0\n')
        sys.exit(2)
    sys.exit(0)
if tool == 'udhcpc':
    if not control.get('dhcp_success'):
        sys.exit(1)
    name = args[args.index('-i') + 1]
    state[name] = [control.get('dhcp_address', '192.168.0.25/24')]
    (root / 'addresses.json').write_text(json.dumps(state))
    sys.exit(0)
if tool == 'ip':
    if args[:2] == ['address', 'replace']:
        cidr, name = args[2], args[4]
        state.setdefault(name, [])
        if cidr not in state[name]:
            state[name].append(cidr)
        (root / 'addresses.json').write_text(json.dumps(state))
        sys.exit(0)
    if args[:4] == ['-o', '-4', 'address', 'show']:
        if control.get('read_error'):
            sys.exit(2)
        name = args[args.index('dev') + 1]
        for cidr in state.get(name, []):
            if ':' not in cidr:
                print('4: ' + name + ' inet ' + cidr + ' scope global ' + name)
        sys.exit(0)
sys.exit('Unexpected mock command: ' + tool + ' ' + repr(args))
'''


class AnnouncementTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-announcement-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.run = self.root / 'run'
        for directory in ['dhcp', 'leases', 'announcement-pending']:
            (self.run / directory).mkdir(parents=True, exist_ok=True)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        mock = self.bin / 'mock'
        mock.write_text(MOCK)
        mock.chmod(0o700)
        for name in ['busybox', 'ip', 'udhcpc']:
            (self.bin / name).symlink_to('mock')
        (self.root / 'calls.jsonl').write_text('')
        self.control = {}
        self.addresses = {}
        self.interface('lan0')
        self.plan('device lan0 52:54:00:12:34:02 1 1500 lan static\n')

    def interface(self, name, carrier=True, master=False):
        directory = self.root / 'sys/class/net' / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'carrier').write_text('1\n' if carrier else '0\n')
        (directory / 'ifindex').write_text('4\n')
        if master:
            (directory / 'master').mkdir()

    def plan(self, content):
        (self.run / 'network.plan').write_text(content)

    def pending(self, name='lan0'):
        return self.run / 'announcement-pending' / name

    def invoke(self, command, functions=FUNCTIONS):
        (self.root / 'control.json').write_text(json.dumps(self.control))
        (self.root / 'addresses.json').write_text(json.dumps(self.addresses))
        # Substitute only external paths in the actual shipped functions. All
        # addressing/selection/exit logic remains the implementation under test.
        functions = functions.replace('/sys/class/net/', str(self.root / 'sys/class/net') + '/')
        functions = functions.replace('/bin/busybox', shlex.quote(str(self.bin / 'busybox')))
        script = 'set -eu\numask 077\n'
        script += 'run=' + shlex.quote(str(self.run)) + '\n'
        script += "fail() { printf 'AEGIS NETWORK: %s\\n' \"$*\" >&2; exit 1; }\n"
        script += 'stop_pidfile() { rm -f "$1"; }\n' + VALID_NAME + '\n'
        script += functions + '\n' + command + '\n'
        environment = dict(os.environ, ANNOUNCEMENT_FIXTURE=str(self.root),
                           PATH=str(self.bin) + os.pathsep + os.environ.get('PATH', '/usr/bin:/bin'))
        result = subprocess.run(['/bin/sh', '-c', script], env=environment,
                                # Eight bounded mock arping launches can legitimately
                                # exceed five seconds on a shared/sanitizer CI host.
                                # Test-process deadline, not an appliance setting.
                                text=True, capture_output=True, timeout=15)
        self.addresses = json.loads((self.root / 'addresses.json').read_text())
        return result

    def calls(self):
        return [json.loads(line) for line in (self.root / 'calls.jsonl').read_text().splitlines()]

    def announcements(self):
        return [row['args'] for row in self.calls()
                if row['tool'] == 'busybox' and row['args'] != ['arping', '--help']]

    def expected(self, address, name='lan0'):
        return ['arping', '-q', '-U', '-c', '1', '-w', '1', '-I', name, '-s', address, address]

    def test_static_addresses_exist_before_exact_one_frame_ipv4_only_announcements(self):
        self.interface('br-office')
        self.plan('logical br-office 02:12:34:56:78:90 1 1500 lan static\n'
                  'address br-office 192.168.0.1/24\n'
                  'address br-office 192.168.0.2/24\n'
                  'address br-office fd12::1/64\n')
        result = self.invoke('configure_interface br-office lan static')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.announcements(), [self.expected('192.168.0.1', 'br-office'),
                                               self.expected('192.168.0.2', 'br-office')])
        calls = self.calls()
        replacements = [i for i, row in enumerate(calls) if row['tool'] == 'ip'
                        and row['args'][:2] == ['address', 'replace']]
        first_arp = next(i for i, row in enumerate(calls) if row['tool'] == 'busybox')
        self.assertEqual(len(replacements), 3)
        self.assertLess(max(replacements), first_arp)

    def test_default_dhcp_fallback_announces_only_after_assigning_fallback(self):
        self.plan('device lan0 52:54:00:12:34:02 1 1500 lan dhcp_fallback\n'
                  'fallback lan0 192.168.0.1/24\n')
        result = self.invoke('configure_interface lan0 lan dhcp_fallback')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.announcements(), [self.expected('192.168.0.1')])
        lease = json.loads((self.run / 'leases/lan0.json').read_text())
        self.assertEqual(lease['source'], 'fallback')

    def test_observed_dhcp_address_is_announced_without_guessing_a_static_ip(self):
        self.control.update(dhcp_success=True, dhcp_address='192.168.0.25/24')
        result = self.invoke('configure_interface lan0 lan dhcp')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.announcements(), [self.expected('192.168.0.25')])

    def test_addressless_or_ipv6_only_owner_needs_no_arp_applet(self):
        self.control['unsupported_applet'] = True
        self.addresses['lan0'] = ['fd12::1/64']
        self.pending().touch()
        result = self.invoke('announce_ipv4 lan0')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.announcements(), [])
        self.assertFalse(self.pending().exists())

    def test_unplugged_owner_defers_without_blocking_other_interfaces(self):
        self.interface('lan0', carrier=False)
        self.addresses['lan0'] = ['192.168.0.1/24']
        result = self.invoke('announce_ipv4 lan0')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('deferred', result.stderr)
        self.assertEqual(self.announcements(), [])
        self.assertTrue(self.pending().is_file())
        self.assertEqual(self.pending().stat().st_mode & 0o777, 0o600)

    def test_carrier_loss_during_send_defers_and_stops_remaining_addresses(self):
        self.addresses['lan0'] = ['192.168.0.1/24', '192.168.0.2/24']
        self.control.update(arp_error=True, lose_carrier=True)
        result = self.invoke('announce_ipv4 lan0')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('carrier was lost', result.stderr)
        self.assertEqual(len(self.announcements()), 1)
        self.assertTrue(self.pending().is_file())

    def test_connected_send_failure_uses_guarded_failure_without_retry_loop(self):
        self.addresses['lan0'] = ['192.168.0.1/24', '192.168.0.2/24']
        self.control['arp_error'] = True
        result = self.invoke('announce_ipv4 lan0')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('announcement failed', result.stderr)
        self.assertEqual(len(self.announcements()), 1)
        self.assertFalse(self.pending().exists())

    def test_missing_applet_or_failed_observation_never_claims_an_announcement(self):
        self.addresses['lan0'] = ['192.168.0.1/24']
        for control, expected in [({'unsupported_applet': True}, 'applet is unavailable'),
                                  ({'read_error': True}, 'cannot observe IPv4')]:
            with self.subTest(control=control):
                self.control = control
                result = self.invoke('announce_ipv4 lan0')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertEqual(self.announcements(), [])
                self.assertFalse(self.pending().exists())

    def test_enslaved_port_cannot_announce_an_l3_address(self):
        self.interface('lan0', master=True)
        self.addresses['lan0'] = ['192.168.0.1/24']
        result = self.invoke('announce_ipv4 lan0')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('enslaved port', result.stderr)
        self.assertEqual(self.announcements(), [])

    def test_observed_address_bound_prevents_more_than_eight_frames(self):
        self.addresses['lan0'] = [f'192.168.0.{i}/24' for i in range(1, 10)]
        result = self.invoke('announce_ipv4 lan0')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('too many observed IPv4', result.stderr)
        self.assertEqual(len(self.announcements()), 8)

    def test_deferred_carrier_rise_is_actionable_without_a_fingerprint_change(self):
        self.addresses['lan0'] = ['192.168.0.1/24']
        self.interface('lan0', carrier=False)
        self.assertEqual(self.invoke('announce_ipv4 lan0').returncode, 0)
        self.assertNotEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)
        self.interface('lan0', carrier=True)
        self.assertEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)
        self.assertEqual(self.invoke('announce_ipv4 lan0').returncode, 0)
        self.assertFalse(self.pending().exists())
        self.assertNotEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)

    def test_retry_ignores_foreign_disabled_and_symlink_markers(self):
        self.interface('foreign0')
        self.pending('foreign0').touch()
        self.assertNotEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)
        self.pending().touch()
        for plan in ['device lan0 52:54:00:12:34:02 0 1500 lan static\n',
                     'device lan0 52:54:00:12:34:02 1 1500 lan disabled\n']:
            self.plan(plan)
            self.assertNotEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)
        self.plan('device lan0 52:54:00:12:34:02 1 1500 lan static\n')
        self.pending().unlink()
        self.pending().symlink_to(self.pending('foreign0'))
        self.assertNotEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)

    def test_retry_bounds_configured_count_and_interface_name_length(self):
        self.pending().touch()
        self.plan(''.join(f'device nic{i} 52:54:00:12:34:02 0 1500 dmz disabled\n'
                          for i in range(32))
                  + 'device lan0 52:54:00:12:34:02 1 1500 lan static\n')
        self.assertNotEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)
        long_name = 'abcdefghijklmnop'
        self.interface(long_name)
        self.pending(long_name).touch()
        self.plan(f'device {long_name} 52:54:00:12:34:02 1 1500 lan static\n')
        self.assertNotEqual(self.invoke('announcement_retry_needed', RETRY).returncode, 0)

    def test_existing_worker_selection_excludes_disabled_and_member_ports(self):
        self.plan('')
        (self.run / 'renames').write_text('lan0 lan0 1 1500 lan disabled\n'
                                        'br-office br-office 1 1500 lan static\n'
                                        'vlan20 vlan20 0 1500 lan static\n'
                                        'wan0 wan0 1 1500 wan dhcp\n')
        begin = SOURCE.index('for priority in lan other; do\n')
        end = SOURCE.index('# Hooks and final policy activation', begin)
        worker = 'configure_interface() { printf "%s\\n" "$1" >>"$run/selected"; }\n'
        result = self.invoke(SOURCE[begin:end], worker)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted((self.run / 'selected').read_text().splitlines()), ['br-office', 'wan0'])

    def test_full_build_explicitly_selects_the_required_busybox_applet(self):
        config = (ROOT / 'appliance/buildroot/configs/aegis_x86_64_defconfig').read_text()
        self.assertIn('BR2_PACKAGE_BUSYBOX_CONFIG_FRAGMENT_FILES="$(BR2_EXTERNAL_AEGIS_PATH)/board/x86_64/busybox.fragment"', config)
        fragment = (ROOT / 'appliance/buildroot/board/x86_64/busybox.fragment').read_text()
        self.assertIn('CONFIG_ARPING=y', fragment.splitlines())


if __name__ == '__main__':
    unittest.main(verbosity=2)
