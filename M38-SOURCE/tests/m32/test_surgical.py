"""M32 offline sanity tests for the full-authority AI boundary and Rust source repair.
No external model, firewall, NIC, or root privileges are required for static checks.
"""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('aegis_m32_ai', ROOT/'scripts/aegis-m32-ai-engine.py')
ai = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ai)


class FakeResponse:
    def __init__(self, value):
        self.data = json.dumps(value).encode()
    def __enter__(self):return self
    def __exit__(self, *args):return False
    def read(self, *_):return self.data


class RustIntegrationSanity(unittest.TestCase):
    def test_static_route_regression_restored_to_separate_module(self):
        lib = (ROOT/'src/lib.rs').read_text()
        network = (ROOT/'src/network.rs').read_text()
        routes = (ROOT/'src/network_routing.rs').read_text()
        self.assertIn('pub mod routing;', lib)  # AI specialist task router
        self.assertIn('#[path = "network_routing.rs"]', network)
        self.assertIn('pub use routing::StaticRoute;', network)
        for symbol in ('pub struct StaticRoute', 'pub fn validate(', 'pub fn apply(', 'pub fn observe('):
            self.assertIn(symbol, routes)
        self.assertIn('pub enum Task', (ROOT/'src/routing.rs').read_text())

    def test_native_bond_plumbing_includes_actual_kernel_command_and_restore(self):
        network = (ROOT/'src/network.rs').read_text()
        bond = (ROOT/'src/bonding.rs').read_text()
        self.assertIn('pub bond: Option<bonding::BondConfig>', network)
        self.assertIn('i.bond.as_ref().context("bond options missing")?.link_options()',network)
        self.assertIn('LinkStep::Verify(final_identities)',network)
        self.assertIn('"master".into()',network)
        self.assertIn('"nomaster".into()',network)
        for name in ('802.3ad','balance-rr','active-backup','balance-xor','balance-tlb','balance-alb','broadcast'):
            self.assertIn(name,bond)
        self.assertIn('CONFIG_BONDING=y',(ROOT/'appliance/buildroot/board/x86_64/linux.fragment').read_text())

    def test_appliance_installer_has_ai_service_runtime_and_examples(self):
        build = (ROOT/'appliance/buildroot/configs/aegis_x86_64_defconfig').read_text()
        self.assertIn('BR2_PACKAGE_PYTHON3=y', build)
        self.assertIn('BR2_PACKAGE_PYTHON3_SSL=y', build)
        self.assertIn('BR2_PACKAGE_UTIL_LINUX_FLOCK=y', build)
        root = ROOT/'appliance/buildroot/board/x86_64/overlay'
        self.assertEqual((root/'usr/sbin/aegis-ai-operator').read_bytes(),
                         (ROOT/'scripts/aegis-m32-ai-engine.py').read_bytes())
        self.assertTrue((root/'etc/init.d/S43aegis-ai-operator').exists())

    def test_all_ai_native_operations_are_covered_by_native_enum(self):
        rust = (ROOT/'src/control.rs').read_text()
        import re
        variants = re.findall(r'^    ([A-Z][A-Za-z0-9]+)(?: \{|,)',
                              rust.split('pub enum Operation {',1)[1].split('\n}',1)[0],re.M)
        normalized = {re.sub(r'(?<!^)(?=[A-Z])','_',value).lower() for value in variants}
        self.assertEqual(ai.OPERATIONS, normalized)
        self.assertGreaterEqual(len(normalized),70)


class AgentValidation(unittest.TestCase):
    def test_untrusted_model_decision_cannot_inject_untyped_operations(self):
        cases = [
            {'reason':'pwn','actions':[{'operation':'sh','body':{'command':'reboot'}}]},
            {'reason':'bad','actions':[{'operation':{'kind':'set_network','shell':'x'},'body':{}}]},
            {'reason':'bad','actions':[{'operation':{'kind':'withdraw','id':'../../etc'},'body':{}}]},
            {'reason':'bad','actions':[{'operation':'set_policy','body':[]}]},
            {'reason':'bad','actions':'set_network'},
        ]
        for value in cases:
            with self.subTest(value=value),self.assertRaises(ai.Rejected):
                ai.validate_decision(value)

    def test_good_decision_is_not_operation_type_restricted(self):
        for name in ai.OPERATIONS:
            if name in ('activate','withdraw','feedback'):
                op={'kind':name,'id':'action-1'}
            else:op=name
            decision=ai.validate_decision({'reason':'authorized','actions':[{'operation':op,'body':{}}]})
            self.assertEqual(decision['actions'][0]['operation']['kind'],name)

    def test_observation_secret_key_is_redacted_recursively(self):
        value={'username':'admin','password':'secret','nested':[{'api_key':'key','token':'root'}],
               'source':'eth1'}
        redacted=ai.redact(value)
        self.assertEqual(redacted['password'],'[redacted]')
        self.assertEqual(redacted['nested'][0]['api_key'],'[redacted]')
        self.assertEqual(redacted['source'],'eth1')
        self.assertEqual(value['password'],'secret')

    def test_model_refuses_bad_action_budget(self):
        actions=[{'operation':'status','body':{}}]*17
        with self.assertRaises(ai.Rejected):ai.validate_decision({'reason':'lots','actions':actions})
        self.assertEqual(len(ai.validate_decision({'reason':'lots','actions':actions},max_actions=17)['actions']),17)

    @unittest.skipUnless(os.geteuid()==0,'requires root-owned input fixtures')
    def test_root_only_credential_file_supported_but_not_world_readable(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'provider.key';path.write_text('SECRET-EXTERNAL-AI-TOKEN\n');path.chmod(0o600)
            root=ROOT/'appliance/buildroot/board/x86_64/overlay/etc/aegis/ai-operator.example.json'
            cfg=json.loads(root.read_text())
            cfg['provider'].update(kind='openai_compatible',base_url='https://example.invalid/v1',api_key_file=str(path))
            file=Path(td)/'config.json';file.write_text(json.dumps(cfg));file.chmod(0o600)
            provider=ai.secure_config(file)['provider']
            decision={'reason':'all services healthy','actions':[]}
            seen=[]
            def intercept(req, **_kw):
                seen.append(req)
                return FakeResponse({'choices':[{'message':{'content':json.dumps(decision)}}]})
            with patch.object(ai,'provider_request',intercept):
                self.assertEqual(ai.model_decide(provider,{'service_status':'up'}),decision)
            self.assertIn('SECRET-EXTERNAL-AI-TOKEN',seen[0].get_header('Authorization'))
            self.assertNotIn('SECRET-EXTERNAL-AI-TOKEN',seen[0].data.decode())
            path.chmod(0o640)
            with patch.object(ai,'provider_request',intercept),self.assertRaises(ai.Rejected):
                ai.model_decide(provider,{})

    def test_models_all_four_provider_response_formats(self):
        decision={'reason':'no changes necessary','actions':[]}
        providers={
            'ollama':{'message':{'content':json.dumps(decision)}},
            'openai_compatible':{'choices':[{'message':{'content':json.dumps(decision)}}]},
            'anthropic':{'content':[{'type':'text','text':json.dumps(decision)}]},
            'gemini':{'candidates':[{'content':{'parts':[{'text':json.dumps(decision)}]}}]},
        }
        for kind, output in providers.items():
            with self.subTest(kind=kind):
                provider={'kind':kind,'base_url':'https://models.invalid/v1','model':'model-1',
                          'api_key_env':'EXAMPLE_KEY' if kind!='ollama' else None,
                          'api_key_file':None,'timeout_seconds':10}
                with patch.dict(os.environ,{'EXAMPLE_KEY':'test-key'}),\
                     patch.object(ai,'provider_request',return_value=FakeResponse(output)):
                    self.assertEqual(ai.model_decide(provider,{}),decision)

    @unittest.skipUnless(os.geteuid()==0,'requires root-owned journal fixtures')
    def test_audit_reopens_with_hash_chain_continuation(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'audit';a=ai.Audit(f)
            a.append({'type':'first'});a.close()
            b=ai.Audit(f);b.append({'type':'second'});b.close()
            records=[json.loads(s) for s in f.read_text().splitlines()]
            self.assertEqual([r['sequence'] for r in records],[1,2])
            self.assertEqual(records[1]['previous_hash'],records[0]['hash'])
            raw=json.dumps({k:v for k,v in records[1].items() if k!='hash'},sort_keys=True,separators=(',',':')).encode()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),records[1]['hash'])

    def test_failed_native_response_stops_further_changes(self):
        class FakeNative:
            def __init__(self):self.calls=[]
            def call(self,operation,body):
                self.calls.append(operation['kind'])
                if operation['kind']=='set_network':return {'status':409,'body':{'error':'revision conflict'}}
                return {'status':200,'body':{'revision':2}}
        class FakeAudit:
            def __init__(self):self.entries=[]
            def append(self,value):self.entries.append(value)
        client=FakeNative();audit=FakeAudit()
        res=ai.execute_cycle(client,audit,{},3,decide=lambda p,o:{'reason':'configuration','actions':[
            {'operation':'set_network','body':{'revision':1}},
            {'operation':'system_power','body':{'action':'reboot'}}]})
        self.assertEqual([r['status'] for r in res['result']],[409])
        self.assertNotIn('system_power',client.calls)
        self.assertEqual([e['type'] for e in audit.entries],
                         ['decision','dispatch_requested','dispatch_result'])

if __name__=='__main__':unittest.main()
