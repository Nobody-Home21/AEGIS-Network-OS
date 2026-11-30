#!/usr/bin/env python3
"""Offline guards against false-positive passive ARP qualification."""
import importlib.util
from pathlib import Path
import socket
import struct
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


if __name__ == '__main__':
    unittest.main()
