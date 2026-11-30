import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
def load(name, p):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/p)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m
m=load('m29','aegis-m29.py')
o=load('optimizer','m29-optimizer.py')


def config():
    return {'table':201,'mark':'0x29','priority':12029,'uplinks':[
        {'name':'ispA','device':'eth2','gateway':'192.0.2.1','weight':3,'probes':[{'host':'1.1.1.1','port':443},{'host':'8.8.8.8','port':443},{'host':'9.9.9.9','port':443}]},
        {'name':'ispB','device':'eth3','gateway':'198.51.100.1','weight':1,'probes':[{'host':'1.0.0.1','port':443},{'host':'8.8.4.4','port':443},{'host':'149.112.112.112','port':443}]}]}

class M29(unittest.TestCase):
    def test_bond_lacp(self):
        c={'name':'bond0','mode':'802.3ad','members':['eth2','eth3'],'lacp_rate':'fast','min_links':2,'hash_policy':'layer3+4'}
        observed={x:{'ifname':x,'link_type':'ether'} for x in c['members']}
        cmds=m.bond_plan(c,observed,[],{})
        self.assertTrue(any('lacp_rate' in x for x in cmds))
        self.assertTrue(any('xmit_hash_policy' in x for x in cmds))
    def test_bond_modes(self):
        observed={x:{'ifname':x,'link_type':'ether'} for x in ['eth2','eth3']}
        for mode in m.MODES:
            with self.subTest(mode=mode):
                self.assertTrue(m.bond_plan({'name':'bond0','mode':mode,'members':['eth2','eth3']},observed,[],{}))
    def test_reject_protected(self):
        with self.assertRaises(ValueError):
            m.bond_plan({'name':'bond0','mode':'active-backup','members':['eth2','eth3'],'protected_interfaces':['eth2']},{'eth2':{},'eth3':{}},[],{})
    def test_reject_live_address(self):
        with self.assertRaises(ValueError):
            m.bond_plan({'name':'bond0','mode':'active-backup','members':['eth2','eth3']},{'eth2':{},'eth3':{}},[],{'eth2':[{'local':'10.0.0.2'}]})
    def test_injection_rejected(self):
        with self.assertRaises(ValueError):
            m.interface('eth2;touch /tmp/pwn')
    def test_health_hysteresis(self):
        cfg=config(); m.validate_sdwan(cfg)
        prev={}; yes={'ispA':[True,True,False],'ispB':[True,True,True]}
        for n in range(3): prev=m.update_health(cfg,prev,yes,now=100+n)
        self.assertTrue(prev['ispA']['up'])
        for n in range(2): prev=m.update_health(cfg,prev,{'ispA':[False]*3,'ispB':[True]*3},now=104+n)
        self.assertTrue(prev['ispA']['up'])
        prev=m.update_health(cfg,prev,{'ispA':[False]*3,'ispB':[True]*3},now=107)
        self.assertFalse(prev['ispA']['up'])
    def test_fail_closed(self):
        cmd=m.route_command(config(),{})
        self.assertIn('unreachable',cmd)
    def test_weighted_routing(self):
        cmd=m.route_command(config(),{'ispA':{'up':True},'ispB':{'up':True}})
        self.assertEqual(cmd.count('nexthop'),2)
        self.assertIn('3',cmd)
    def test_one_up(self):
        cmd=m.route_command(config(),{'ispA':{'up':False},'ispB':{'up':True}})
        self.assertIn('198.51.100.1',cmd)
        self.assertNotIn('192.0.2.1',cmd)
    def test_bad_uplink(self):
        cfg=config(); cfg['uplinks'][0]['gateway']='test.invalid'
        with self.assertRaises(ValueError): m.validate_sdwan(cfg)
    def test_optimizer_determinism(self):
        links=[dict(throughput_mbps=n,latency_ms=10,jitter_ms=2,loss_pct=0,utilization_pct=30) for n in (100,20)]
        a=o.optimize(links)
        self.assertEqual(a,o.optimize(links))
        self.assertGreater(a['weights'][0],a['weights'][1])
    def test_optimizer_reject_invalid(self):
        with self.assertRaises(ValueError): o.optimize([dict(throughput_mbps=float('nan'),latency_ms=1,jitter_ms=2,loss_pct=0,utilization_pct=10)])

if __name__=='__main__': unittest.main()
