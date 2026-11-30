#!/usr/bin/env python3
"""Read Ethernet/ARP headers from bounded QEMU PCAP without exposing payloads.

Packet indexes establish ordering across harness stages. Capture timestamps have
their own clock origin and are used only for differences within one capture.
"""
from pathlib import Path
import socket
import struct


def read_arp(path, limit=32 * 1024 * 1024):
    path = Path(path)
    if path.stat().st_size > limit:
        raise RuntimeError('Passive capture exceeds its size bound')
    orders = {b'\xd4\xc3\xb2\xa1': ('<', 1_000_000), b'\xa1\xb2\xc3\xd4': ('>', 1_000_000),
              b'\x4d\x3c\xb2\xa1': ('<', 1_000_000_000), b'\xa1\xb2\x3c\x4d': ('>', 1_000_000_000)}
    packets, consumed, frames, incomplete = 0, 24, [], False
    mac = lambda value: ':'.join(f'{byte:02x}' for byte in value)
    with path.open('rb') as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in orders:
            raise RuntimeError('Passive capture has no supported PCAP header')
        order, units = orders[header[:4]]
        if struct.unpack_from(order + 'I', header, 20)[0] != 1:
            raise RuntimeError('Passive capture must contain Ethernet frames')
        while True:
            record = stream.read(16)
            if not record:
                break
            if len(record) != 16:
                incomplete = True
                break
            seconds, fraction, captured, original = struct.unpack(order + 'IIII', record)
            if captured > 1024 * 1024 or consumed + 16 + captured > limit:
                raise RuntimeError('Passive capture record exceeds its size bound')
            frame = stream.read(captured)
            if len(frame) != captured:
                incomplete = True
                break
            consumed += 16 + captured
            packets += 1
            if len(frame) < 14:
                continue
            ethertype, start, vlan = struct.unpack_from('!H', frame, 12)[0], 14, None
            if ethertype in [0x8100, 0x88a8] and len(frame) >= 18:
                vlan = struct.unpack_from('!H', frame, 14)[0] & 4095
                ethertype, start = struct.unpack_from('!H', frame, 16)[0], 18
            if ethertype != 0x0806 or len(frame) < start + 28:
                continue
            hardware, protocol, hlen, plen, operation = struct.unpack_from('!HHBBH', frame, start)
            if (hardware, protocol, hlen, plen) != (1, 0x0800, 6, 4):
                continue
            frames.append({'packet_index': packets, 'capture_seconds': seconds + fraction / units,
                           'destination_mac': mac(frame[:6]), 'source_mac': mac(frame[6:12]),
                           'vlan': vlan, 'operation': operation,
                           'sender_mac': mac(frame[start + 8:start + 14]),
                           'sender_ip': socket.inet_ntoa(frame[start + 14:start + 18]),
                           'target_mac': mac(frame[start + 18:start + 24]),
                           'target_ip': socket.inet_ntoa(frame[start + 24:start + 28])})
    return {'complete_packets': packets, 'complete_bytes': consumed, 'incomplete_tail': incomplete,
            'arp_frames': frames, 'payloads_included': False,
            'clock_scope': 'Packet order and capture-relative intervals only; no cross-clock wall-time comparison.'}


def announcements(capture, address, source_mac, after_packet):
    return [frame for frame in capture['arp_frames']
            if frame['packet_index'] > after_packet and frame['operation'] == 1
            and frame['vlan'] is None and frame['destination_mac'] == 'ff:ff:ff:ff:ff:ff'
            and frame['source_mac'] == source_mac and frame['sender_mac'] == source_mac
            and frame['sender_ip'] == address and frame['target_ip'] == address]
