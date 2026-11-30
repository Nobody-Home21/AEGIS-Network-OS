import importlib.util
import pathlib
import unittest

path=pathlib.Path(__file__).parents[2]/'scripts/aegis-m31-policy.py'
spec=importlib.util.spec_from_file_location('m31',path)
m31=importlib.util.module_from_spec(spec);spec.loader.exec_module(m31)

def sample():
    return {'version':1,'lan':['lan0'],'reserved_mark_mask':'0x00ff0000','policy_priority_base':19000,
        'uplinks':[{'name':'wanA','device':'eth1','source4':'10.1.0.2/24','gateway4':'10.1.0.1','weight':60,'table':2100},
                   {'name':'wanB','device':'eth2','source4':'10.2.0.2/24','gateway4':'10.2.0.1','weight':40,'table':2101}]}

class TestPlan(unittest.TestCase):
    def test_two_wans(self):
        p=m31.compile_plan(sample());self.assertEqual(len(p['ip_rules']),2);self.assertEqual(len(p['nat_intents']),2)
    def test_marks_distinct_and_masked(self):
        p=m31.compile_plan(sample());marks=[int(x['fwmark'].split('/')[0],16) for x in p['ip_rules']];self.assertEqual(set(marks),{65536,131072})
    def test_not_applyable(self):
        self.assertEqual(m31.compile_plan(sample())['status'],'CANDIDATE_ONLY_NOT_APPLICABLE')
    def test_duplicate_table(self):
        c=sample();c['uplinks'][1]['table']=2100;self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_duplicate_interface(self):
        c=sample();c['uplinks'][1]['device']='eth1';self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_lan_as_wan(self):
        c=sample();c['uplinks'][0]['device']='lan0';self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_wrong_gateway(self):
        c=sample();c['uplinks'][0]['gateway4']='10.3.0.1';self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_bool_weight(self):
        c=sample();c['uplinks'][0]['weight']=True;self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_unknown_attribute(self):
        c=sample();c['apply']=True;self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_mask_too_small(self):
        c=sample();c['reserved_mark_mask']='0x00010000';self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_mask_noncontiguous(self):
        c=sample();c['reserved_mark_mask']='0x00f50000';self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_duplicate_name(self):
        c=sample();c['uplinks'][1]['name']='wanA';self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_priority_bounds(self):
        c=sample();c['policy_priority_base']=9999;self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_per_wan_nat_match(self):
        p=m31.compile_plan(sample());self.assertNotEqual(p['nat_intents'][0]['mark'],p['nat_intents'][1]['mark'])
    def test_no_ipv6_guesses(self):
        c=sample();c['uplinks'][0]['source4']='2001:db8::2/64';self.assertRaises(m31.Invalid,m31.compile_plan,c)
    def test_wan_limit(self):
        c=sample();c['uplinks']=c['uplinks']*5;self.assertRaises(m31.Invalid,m31.compile_plan,c)

if __name__=='__main__':unittest.main()
