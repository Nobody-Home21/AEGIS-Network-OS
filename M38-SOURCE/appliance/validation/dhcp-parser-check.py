#!/usr/bin/env python3
"""Run the shipping DHCP validators with the exact appliance BusyBox.

Only the pure parser functions are extracted. No interface, route, state file,
firewall, or host networking operation can be executed by this regression gate.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--busybox', type=Path, required=True)
    parser.add_argument('--hook', type=Path, default=Path(__file__).resolve().parents[1] /
                        'buildroot/board/x86_64/overlay/usr/sbin/aegis-network-dhcp')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    binary = args.busybox.resolve(strict=True)
    source = args.hook.read_text()
    functions = source[source.index('valid_ipv4() {'):source.index('\nreject_lease() {')]
    preamble = '''set -eu
awk() { "$AEGIS_TEST_BUSYBOX" awk "$@"; }
grep() { "$AEGIS_TEST_BUSYBOX" grep "$@"; }
''' + functions
    script = preamble + '''
valid_host "$1" || exit 1
prefix=$(prefix_length "$2") || exit 1
valid_subnet_host "$1" "$prefix"
'''
    cases = [
        ('DHCP LAN host with dotted mask', '192.168.77.10', '255.255.255.0', True),
        ('DHCP WAN host with numeric prefix', '10.0.2.15', '24', True),
        ('Fallback LAN host', '192.168.0.1', '24', True),
        ('Reject subnet network address', '192.168.77.0', '24', False),
        ('Reject subnet broadcast address', '192.168.77.255', '24', False),
        ('First /31 peer remains usable', '10.0.0.0', '31', True),
        ('Second /31 peer remains usable', '10.0.0.1', '31', True),
        ('Host route remains usable', '10.0.0.1', '32', True),
        ('Smallest prefix arithmetic', '10.0.0.1', '0', True),
        ('Reject 0/8 address', '0.1.2.3', '24', False),
        ('Reject loopback address', '127.0.0.1', '8', False),
        ('Reject link-local address', '169.254.1.1', '16', False),
        ('Reject multicast address', '224.0.0.1', '24', False),
        ('Reject reserved high address', '240.0.0.1', '24', False),
        ('Reject invalid octet', '999.1.1.1', '24', False),
        ('Reject ambiguous leading zero', '192.168.077.10', '24', False),
        ('Contiguous non-byte mask', '172.16.3.20', '255.255.254.0', True),
        ('Reject noncontiguous mask', '172.16.3.20', '255.0.255.0', False),
        ('Reject oversized prefix', '10.0.0.1', '33', False),
    ]
    checks = []
    for label, address, mask, accepted in cases:
        result = subprocess.run([str(binary), 'sh', '-c', script, 'dhcp-parser-check', address, mask],
                                env=dict(os.environ, AEGIS_TEST_BUSYBOX=str(binary)),
                                capture_output=True, text=True, timeout=5)
        expected = 0 if accepted else 1
        passed = result.returncode == expected
        checks.append({'test': label, 'result': 'PASS' if passed else 'FAIL'})
        if not passed:
            raise RuntimeError(f'{label}: expected exit {expected}, got {result.returncode}: '
                               + result.stderr.strip())
    for label, address, router, prefix, accepted in [
        ('On-link DHCP gateway', '10.66.0.50', '10.66.0.1', '24', True),
        ('Reject off-link DHCP gateway', '10.66.0.50', '10.67.0.1', '24', False),
        ('Peer gateway on /31', '10.0.0.0', '10.0.0.1', '31', True),
        ('Different host excluded from /32', '10.0.0.1', '10.0.0.2', '32', False),
    ]:
        result = subprocess.run([str(binary), 'sh', '-c',
                                 preamble + '\nsame_subnet "$1" "$2" "$3"\n',
                                 'gateway-parser-check', address, router, prefix],
                                env=dict(os.environ, AEGIS_TEST_BUSYBOX=str(binary)),
                                capture_output=True, text=True, timeout=5)
        expected = 0 if accepted else 1
        passed = result.returncode == expected
        checks.append({'test': label, 'result': 'PASS' if passed else 'FAIL'})
        if not passed:
            raise RuntimeError(f'{label}: expected exit {expected}, got {result.returncode}: '
                               + result.stderr.strip())
    report = {'busybox_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'hook_sha256': hashlib.sha256(args.hook.read_bytes()).hexdigest(),
              'passed': len(checks), 'checks': checks, 'host_network_operations': False}
    rendered = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(rendered, end='')


if __name__ == '__main__':
    main()
