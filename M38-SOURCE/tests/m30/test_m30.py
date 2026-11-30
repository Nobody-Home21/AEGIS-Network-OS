import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('aegism30',ROOT/'scripts'/'aegis-m30.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def config():
    def endpoint(gw,addr,ips):
        return {'gateway':gw,'address':addr,'probes':[{'host':ip,'port':443} for ip in ips]}
    return {'version':1,'table4':1201,'table6':1202,'priority4':12030,'priority6':12031,'mark':'0x30','uplinks':[
        {'name':'wanA','device':'eth2','weight':3,'ipv4':endpoint('192.0.2.1','192.0.2.10/24',['1.1.1.1','8.8.8.8','9.9.9.9']),
         'ipv6':endpoint('2001:db8:1::1','2001:db8:1::10/64',['2606:4700:4700::1111','2001:4860:4860::8888','2620:fe::fe'])},
        {'name':'wanB','device':'eth3','weight':1,'ipv4':endpoint('198.51.100.1','198.51.100.10/24',['1.0.0.1','8.8.4.4','9.9.9.10']),'ipv6':None}]}

def observations(cfg,value=True):
    return {u['name']:{key:[value]*len(u[key]['probes']) for key in ('ipv4','ipv6') if u[key] is not None} for u in cfg['uplinks']}

class M30(unittest.TestCase):
    def test_valid(self):m.validate(config())
    def test_gateway_off_link_rejected(self):
        c=config();c['uplinks'][0]['ipv4']['gateway']='10.1.1.1'
        with self.assertRaises(m.Unsafe):m.validate(c)
    def test_duplicate_probe_rejected(self):
        c=config();c['uplinks'][0]['ipv4']['probes'][1]['host']='1.1.1.1'
        with self.assertRaises(m.Unsafe):m.validate(c)
    def test_duplicate_device_rejected(self):
        c=config();c['uplinks'][1]['device']='eth2'
        with self.assertRaises(m.Unsafe):m.validate(c)
    def test_bad_config_field_rejected(self):
        c=config();c['uplinks'][0]['ipv6']['shell']='inject'
        with self.assertRaises(m.Unsafe):m.validate(c)
    def test_invalid_mark_rejected(self):
        c=config();c['mark']='0x0'
        with self.assertRaises(m.Unsafe):m.validate(c)
    def test_bool_weight_rejected(self):
        c=config();c['uplinks'][0]['weight']=True
        with self.assertRaises(m.Unsafe):m.validate(c)
    def test_hysteresis_down_and_recovery(self):
        c=config();h={}
        for t in (100,101,102):h=m.update(c,h,observations(c),t)
        self.assertTrue(h['wanA']['ipv6']['up'])
        for t in (103,104,105):h=m.update(c,h,observations(c,False),t)
        self.assertFalse(h['wanA']['ipv4']['up'])
        for t in (106,107,108):h=m.update(c,h,observations(c),t)
        self.assertFalse(h['wanA']['ipv4']['up'])
        h=m.update(c,h,observations(c),115)
        self.assertTrue(h['wanA']['ipv4']['up'])
    def test_fail_closed_both_families(self):
        c=config();self.assertIn('unreachable',m.routes(c,4,{}));self.assertIn('unreachable',m.routes(c,6,{}))
    def test_weighted_ecmp(self):
        c=config();h=m.update(c,{},observations(c),100,recovery=1,hold=0)
        self.assertEqual(m.routes(c,4,h).count('nexthop'),2)
        self.assertEqual(m.routes(c,6,h).count('nexthop'),0)
    def test_partial_family_stays_closed(self):
        c=config();h={'wanB':{'ipv4':{'up':True}}}
        self.assertIn('unreachable',m.routes(c,6,h))
        self.assertIn('198.51.100.1',m.routes(c,4,h))
    def test_plan_never_calls_ip(self):
        c=config()
        with tempfile.TemporaryDirectory() as d,patch.object(m,'exec_ip',side_effect=AssertionError('kernel mutation')):
            p=m.cycle(c,Path(d)/'state.json',False,lambda *_:True)
            self.assertFalse(p['applied']);self.assertFalse((Path(d)/'state.json').exists())
    def test_state_digest_stable(self):
        c=config();self.assertEqual(m.digest(c),m.digest(json.loads(json.dumps(c,sort_keys=True))))
    def test_rule_ownership_rejects_conflict(self):
        c=config();now={'4':{'rules':[{'priority':12030,'table':'1201'}],'routes':[]},'6':{'rules':[],'routes':[]}}
        with self.assertRaises(m.Unsafe):m.owns(c,{},now)
    def test_rule_drift_rejected(self):
        c=config();now={'4':{'rules':[{'priority':12030,'table':'1201','fwmark':'0x31'}],'routes':[{'dst':'default'}]},'6':{'rules':[{'priority':12031,'table':'1202','fwmark':'0x30'}],'routes':[]}}
        old={'installed':{'4':{'routes':[{'dst':'default'}]},'6':{'routes':[]}}}
        with self.assertRaises(m.Unsafe):m.owns(c,old,now)
    def test_safe_argv_no_shell(self):
        with patch.object(m.subprocess,'run') as call:
            call.return_value.returncode=0;call.return_value.stdout='';call.return_value.stderr=''
            m.exec_ip('-4','route','show')
            self.assertEqual(call.call_args.args[0],['ip','-4','route','show'])
            self.assertFalse(call.call_args.kwargs.get('shell',False))

if __name__=='__main__':unittest.main()

class ApplySimulation(unittest.TestCase):
    def test_fresh_apply_orders_routes_before_rules_and_persists(self):
        c=config();calls=[]
        empty={'4':{'rules':[],'routes':[]},'6':{'rules':[],'routes':[]}}
        installed={'4':{'rules':[{'priority':12030,'table':'1201','fwmark':'0x30'}],'routes':[{'dst':'default'}]},'6':{'rules':[{'priority':12031,'table':'1202','fwmark':'0x30'}],'routes':[{'dst':'default'}]}}
        with tempfile.TemporaryDirectory() as d,patch.object(m,'verify_live'),patch.object(m,'snapshot',side_effect=[empty,installed]),patch.object(m,'exec_ip',side_effect=lambda *args,**kw:calls.append(args)):
            path=Path(d)/'state.json'
            report=m.cycle(c,path,True,lambda *_:True)
            self.assertTrue(report['applied'])
            self.assertEqual([p[1] for p in calls],['route','route','rule','rule'])
            self.assertTrue(path.exists())
            self.assertEqual(json.loads(path.read_text())['digest'],m.digest(c))
    def test_kernel_failure_falls_back_to_unreachable(self):
        c=config();calls=[]
        empty={'4':{'rules':[],'routes':[]},'6':{'rules':[],'routes':[]}}
        def execute(*args,**kwargs):
            calls.append(args)
            if len(calls)==2: raise m.Unsafe('simulated IPv6 failure')
        with tempfile.TemporaryDirectory() as d,patch.object(m,'verify_live'),patch.object(m,'snapshot',return_value=empty),patch.object(m,'exec_ip',side_effect=execute):
            path=Path(d)/'state.json'
            with self.assertRaises(m.Unsafe):m.cycle(c,path,True,lambda *_:True)
            self.assertFalse(path.exists())
            self.assertTrue(any('unreachable' in p for p in calls))
