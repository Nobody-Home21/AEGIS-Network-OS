#!/usr/bin/env python3
"""Offline guards for passive ARP evidence and owned diagnostic-peer cleanup."""
import importlib.util
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('arp_observations', Path(__file__).with_name('arp-observations.py'))
arp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arp)
MAC = '52:54:00:12:34:02'
ADDRESS = '192.168.77.10'


def frame(source=MAC, target=ADDRESS, operation=1, tagged=False):
    source = bytes.fromhex(source.replace(':', ''))
    ethernet = b'\xff' * 6 + source
    ethernet += b'\x81\x00\x00\x25\x08\x06' if tagged else b'\x08\x06'
    return (ethernet + struct.pack('!HHBBH', 1, 0x0800, 6, 4, operation)
            + source + socket.inet_aton(ADDRESS) + b'\xff' * 6 + socket.inet_aton(target))


def pcap(frames, link_type=1):
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, link_type)
    return header + b''.join(struct.pack('<IIII', 100 + index, 0, len(value), len(value)) + value
                             for index, value in enumerate(frames))


class PassiveArpTests(unittest.TestCase):
    def observe(self, data, **kwargs):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'capture.pcap'
            path.write_bytes(data)
            return arp.read_arp(path, **kwargs)

    def test_only_exact_sender_target_request_and_packet_window_qualify(self):
        values = [frame(source='02:11:22:33:44:55'), frame(target='192.168.77.250'),
                  frame(operation=2), frame(tagged=True), frame()]
        observed = self.observe(pcap(values))
        self.assertEqual(observed['complete_packets'], 5)
        selected = arp.announcements(observed, ADDRESS, MAC, 0)
        self.assertEqual([value['packet_index'] for value in selected], [5])
        self.assertEqual(arp.announcements(observed, ADDRESS, MAC, 5), [])

    def test_in_progress_tail_is_not_counted_as_a_packet(self):
        data = pcap([frame()]) + struct.pack('<IIII', 200, 0, 42, 42) + b'\xff' * 10
        observed = self.observe(data)
        self.assertTrue(observed['incomplete_tail'])
        self.assertEqual(observed['complete_packets'], 1)
        self.assertEqual(len(arp.announcements(observed, ADDRESS, MAC, 0)), 1)

    def test_wrong_link_type_and_unbounded_records_are_rejected(self):
        with self.assertRaises(RuntimeError):
            self.observe(pcap([frame()], link_type=101))
        with self.assertRaises(RuntimeError):
            self.observe(pcap([]) + struct.pack('<IIII', 1, 0, 2 * 1024 * 1024, 2 * 1024 * 1024))
        with self.assertRaises(RuntimeError):
            self.observe(pcap([frame()]), limit=32)


class DiagnosticPeerCleanupTests(unittest.TestCase):
    def run_finish(self, *, function=None, link_present=1, created_link=1,
                   created_namespace=1, link_error=0, namespace_error=0,
                   passed=1, initial_result=0):
        if function is None:
            source = Path(__file__).with_name('product-dns-peer.sh').read_text()
            start = source.index('finish() {\n')
            end = source.index("\ntrap 'finish $?' EXIT", start)
            function = source[start:end]
        # This private shell model performs no networking. A successful
        # namespace withdrawal schedules pair removal; its next link query
        # returns the last observed presence while removing the pair before
        # a subsequent delete. That is the concrete stale-read race seen in
        # the guest. Genuine delete errors remain independently injectable.
        model = '''set -eu
peer=m04-test-ns
link=m04-test
cascade=0
ip() {
    printf '%s\\n' "$*" >>"$TRACE"
    case "$*" in
        'link show dev m04-test')
            [ "$link_present" = 1 ] || return 1
            if [ "$cascade" = 1 ]; then link_present=0; fi
            return 0 ;;
        'link del m04-test')
            [ "$link_error" = 0 ] || return 2
            if [ "$link_present" != 1 ]; then
                echo 'Cannot find device "m04-test"' >&2
                return 1
            fi
            link_present=0
            return 0 ;;
        'netns del m04-test-ns')
            [ "$namespace_error" = 0 ] || return 2
            cascade=1
            return 0 ;;
        *) echo 'Unexpected modeled network request' >&2; return 98 ;;
    esac
}
'''
        settings = {'link_present': link_present, 'created_link': created_link,
                    'created_namespace': created_namespace, 'link_error': link_error,
                    'namespace_error': namespace_error, 'passed': passed}
        model += ''.join(f'{name}={value}\n' for name, value in settings.items())
        model += function + f'\nfinish {initial_result}\n'
        busybox = os.environ.get('AEGIS_PEER_TEST_BUSYBOX')
        shell = [busybox, 'sh'] if busybox else ['/bin/sh']
        with tempfile.TemporaryDirectory(prefix='aegis-peer-cleanup-model-') as directory:
            trace = Path(directory) / 'trace'
            result = subprocess.run(shell, input=model, text=True,
                                    capture_output=True, timeout=5,
                                    env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                         'TRACE': str(trace)})
            events = trace.read_text().splitlines() if trace.exists() else []
        return result, events

    def test_namespace_cascade_does_not_turn_successful_peer_cleanup_into_failure(self):
        result, _ = self.run_finish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PRODUCT_DNS_PEER_CLEANUP_OK', result.stdout)
        self.assertIn('AEGIS_PRODUCT_DNS_PEER_PASS', result.stdout)

    def test_link_delete_error_still_fails_after_namespace_teardown(self):
        result, events = self.run_finish(link_error=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('netns del m04-test-ns', events)
        self.assertNotIn('AEGIS_PRODUCT_DNS_PEER_PASS', result.stdout)

    def test_namespace_delete_error_still_fails_after_pair_removal(self):
        result, events = self.run_finish(namespace_error=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('link del m04-test', events)
        self.assertNotIn('AEGIS_PRODUCT_DNS_PEER_PASS', result.stdout)

    def test_absent_owned_pair_can_be_cleaned_without_a_second_delete(self):
        result, events = self.run_finish(link_present=0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('link del m04-test', events)
        self.assertIn('AEGIS_PRODUCT_DNS_PEER_PASS', result.stdout)

    def test_uncreated_foreign_link_is_never_deleted(self):
        result, events = self.run_finish(created_link=0, created_namespace=0,
                                         passed=0, initial_result=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(' del ' in event for event in events))
        self.assertNotIn('AEGIS_PRODUCT_DNS_PEER_PASS', result.stdout)

    def test_prior_setup_failure_survives_successful_cleanup(self):
        result, _ = self.run_finish(passed=0, initial_result=7)
        self.assertEqual(result.returncode, 7)
        self.assertNotIn('AEGIS_PRODUCT_DNS_PEER_PASS', result.stdout)


if __name__ == '__main__':
    unittest.main()
