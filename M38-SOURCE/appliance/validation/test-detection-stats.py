#!/usr/bin/env python3
"""Regression tests for the diagnostic selector, not appliance sensor evidence."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class NativeStatsSelectorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.script = Path(self.temporary.name)/'stat-fields.awk'
        fixture = Path(__file__).with_name('detection-selftest.sh').read_text()
        program = fixture.split('cat >"$testdir/stat-fields.awk" <<\'AWK\'\n', 1)[1].split('\nAWK\n', 1)[0]
        self.script.write_text(program)
        busybox = os.environ.get('AEGIS_TEST_BUSYBOX')
        self.awk = [busybox, 'awk'] if busybox else ['awk']

    def observe(self, mode, value):
        return subprocess.check_output(self.awk + ['-v', 'mode='+mode, '-f', str(self.script)],
                                       input=json.dumps(value, separators=(',', ':')).encode()).decode()

    def fields(self, mode, value):
        return dict(line.split('=', 1) for line in self.observe(mode, value).splitlines())

    def test_direct_stats_tcp_is_not_shadowed_by_nested_decoder_tcp(self):
        # The first native run exposed this selector error: a nested decoder
        # TCP object appeared before the aggregate TCP counters.
        source = {'event_type': 'stats', 'stats': {'uptime': 30,
                  'decoder': {'pkts': 0, 'bytes': 0, 'tcp': {'invalid_checksum': 0}},
                  'tcp': {'reassembly_gap': 0}, 'ips': {'drop_reason': {'nfq_error': 0}}}}
        fields = self.fields('source', source)
        self.assertEqual(fields['tcp_reassembly_gaps'], '0')
        self.assertEqual(fields['decoder_packets'], '0')
        self.assertEqual(fields['ips_nfq_errors'], '0')
        self.assertEqual(fields['capture_kernel_packets'], 'null')

    def test_missing_counters_remain_distinct_from_real_zero_counters(self):
        source = {'event_type': 'stats', 'stats': {'uptime': 10, 'decoder': {'pkts': 0},
                  'capture': {'kernel_drops': 0}, 'tcp': {'reassembly_gap': 7}}}
        fields = self.fields('source', source)
        self.assertEqual(fields['decoder_packets'], '0')
        self.assertEqual(fields['decoder_bytes'], 'null')
        self.assertEqual(fields['capture_kernel_drops'], '0')
        self.assertEqual(fields['capture_kernel_ifdrops'], 'null')
        self.assertEqual(fields['tcp_reassembly_gaps'], '7')

    def test_nested_names_and_quoted_braces_do_not_select_a_false_health_object(self):
        health = {'assessment': 'baseline', 'source_epoch': 2,
                  'totals': {'decoder_packets': 0}, 'deltas': {'decoder_packets': None}}
        value = {'shadow': {'telemetry': {'sensor': {'assessment': 'false'}}},
                 'message': 'escaped quote " and braces { }',
                 'telemetry': {'shadow': {'sensor': {'assessment': 'also false'}}, 'sensor': health}}
        self.assertEqual(json.loads(self.observe('object', value)), health)
        fields = self.fields('health', value)
        self.assertEqual(fields['assessment'], 'baseline')
        self.assertEqual(fields['source_epoch'], '2')
        self.assertEqual(fields['totals.decoder_packets'], '0')
        self.assertEqual(fields['deltas.decoder_packets'], 'null')


if __name__ == '__main__':
    unittest.main()
