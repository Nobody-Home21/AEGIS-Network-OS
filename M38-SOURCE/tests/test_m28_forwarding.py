import importlib.util
import unittest
from pathlib import Path

source=Path(__file__).resolve().parents[1]/'scripts/benchmark-m28-forwarding.py'
spec=importlib.util.spec_from_file_location('m28bench',source)
bench=importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)

class ForwardingChecks(unittest.TestCase):
    def test_policy_requires_inline_queue_and_deny_precedes_lan_allow(self):
        p=bench.fixture_policy()
        self.assertEqual((p['ips']['enabled'],p['ips']['fail_open'],p['ips']['queue_num']),(True,False,28))
        deny,allow=p['rules'][:2]
        self.assertEqual((deny['action'],deny['protocol'],deny['destination_ports']),('drop','udp',[5029]))
        self.assertEqual(allow['action'],'accept')
    def test_rates_are_grouped_by_streams_and_direction(self):
        cases=[dict(receiver_bps=v,direction=d,streams=s) for v,d,s in
               [(50,'forward',1),(150,'forward',1),(99,'reverse',1),(300,'forward',4)]]
        result=bench.summarize(cases)
        self.assertEqual(result[0]['median_bps'],100)
        self.assertEqual(result[0]['trials'],2)
        self.assertEqual(len(result),3)

    def test_physical_runner_requires_both_ports_and_sensor_evidence(self):
        obj=importlib.util.spec_from_file_location('m28physical',source.with_name('benchmark-m28-hardware.py'))
        module=importlib.util.module_from_spec(obj)
        obj.loader.exec_module(module)
        from types import SimpleNamespace
        from unittest.mock import Mock
        from tempfile import TemporaryDirectory
        import json
        # Fail closed without an actual appliance or the required sensor.
        args=SimpleNamespace(ingress_mac='a',egress_mac='b')
        api=Mock(return_value={'policy':bench.fixture_policy(),'pending_policy':None,'running_current_rules':False})
        with self.assertRaisesRegex(RuntimeError,'active detection pack'): module.snapshot(api,args)
        with TemporaryDirectory() as temp:
            dest=Path(temp)/'result.json'
            bench.write_report(dest,{'complete':False,'cases':[]})
            self.assertFalse(json.loads(dest.read_text())['complete'])
