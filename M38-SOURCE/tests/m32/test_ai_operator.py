import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import struct
import tempfile
import threading
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('ai_engine', ROOT/'scripts/aegis-m32-ai-engine.py')
ai=importlib.util.module_from_spec(spec); spec.loader.exec_module(ai)


class DummyNative:
    def __init__(self, path):
        self.path=str(path);self.operations=[];self.closed=False
        self.listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.listener.bind(self.path)
        os.chmod(self.path,0o660)
        self.listener.listen(8)
        self.t=threading.Thread(target=self.run,daemon=True)
        self.t.start()
    def run(self):
        while not self.closed:
            try:
                client,_=self.listener.accept()
            except OSError:return
            with client:
                try:
                    length=struct.unpack('!I',ai.recv_exact(client,4))[0]
                    query=json.loads(ai.recv_exact(client,length))
                    self.operations.append(query)
                    op=query['operation']['kind']
                    if op=='policy':body={'revision':1,'ai':{'mode':'autonomous'},'secret_key':'should-not-leak'}
                    else:body={'changed':True,'revision':1,'kind':op}
                    data=json.dumps({'status':200,'body':body}).encode()
                    client.sendall(struct.pack('!I',len(data))+data)
                except (BrokenPipeError,ValueError,OSError,ai.Rejected): pass
    def close(self):
        self.closed=True
        self.listener.close()
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:s.connect(self.path)
        except OSError:pass
        self.t.join(timeout=1)


@unittest.skipUnless(os.geteuid()==0, 'test is designed for root-owned appliance credential socket')
class FullAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.d=Path(self.tmp.name)
        self.sock=self.d/'control.sock'
        self.tokenfile=self.d/'token'
        self.token='ab'*32
        self.tokenfile.write_text(self.token+'\n')
        self.tokenfile.chmod(0o600)
        self.service=DummyNative(self.sock)
        self.client=ai.NativeControl(str(self.sock),str(self.tokenfile),timeout=2)
        self.audit=ai.Audit(self.d/'audit.jsonl')
    def tearDown(self):
        self.audit.close();self.service.close();self.tmp.cleanup()
    def test_authenticated_native_full_admin_operations_and_no_token_to_model(self):
        seen=[]
        def engine(_provider,observations):
            seen.append(json.dumps(observations))
            return {'reason':'controlled network update','actions':[
                {'operation':'set_network','body':{'expected_revision':1,'config':{'schema_version':1}}},
                {'operation':'update_stage','body':{'version':'M32'}},
                {'operation':'system_power','body':{'action':'reboot'}}]}
        result=ai.execute_cycle(self.client,self.audit,{},4,decide=engine)
        self.assertEqual(result['decisions'],3)
        self.assertEqual(result['result'][-1]['status'],200)
        self.assertNotIn(self.token,seen[0]);self.assertNotIn('should-not-leak',seen[0])
        self.assertIn('set_network',[r['operation']['kind'] for r in self.service.operations])
        self.assertIn('system_power',[r['operation']['kind'] for r in self.service.operations])
        self.assertEqual(len(self.service.operations),len(ai.OBSERVE)+3)
        self.assertTrue((self.d/'audit.jsonl').read_text().count('\n')>=7)
    def test_rejects_injected_command_and_forged_fields(self):
        for item in [
            {'reason':'x','actions':[{'operation':'execute_shell','body':{'cmd':'rm -rf /'}}]},
            {'reason':'x','actions':[{'operation':{'kind':'status','extra':'x'},'body':{}}]},
            {'reason':'x','actions':[{'operation':{'kind':'activate','id':'bad/id'},'body':{}}]},
            {'reason':'x','actions':[{'operation':'set_policy','body':'not-a-dict'}]},
        ]:
            with self.assertRaises(ai.Rejected):ai.validate_decision(item)
        with self.assertRaises(ai.Rejected):self.client.call({'kind':'anything'}, {})
        self.assertEqual(self.service.operations,[])
    def test_token_privacy_is_enforced(self):
        self.tokenfile.chmod(0o644)
        with self.assertRaises(ai.Rejected):self.client.call({'kind':'status'}, {})
    def test_tampered_audit_refuses_reopen(self):
        self.audit.append({'type':'test','data':'record'})
        self.audit.close()
        lines=(self.d/'audit.jsonl').read_text()
        (self.d/'audit.jsonl').write_text(lines.replace('record','changed'))
        with self.assertRaises(ai.Rejected): ai.Audit(self.d/'audit.jsonl')
        self.audit=ai.Audit(self.d/'audit-recovered.jsonl')
    def test_all_operations_match_native_rust_enum(self):
        rust=(ROOT/'src/control.rs').read_text()
        enum=rust.split('pub enum Operation {',1)[1].split('\n}',1)[0]
        import re
        variants=re.findall(r'^    ([A-Z][A-Za-z0-9]+)(?: \{|,)',enum,re.M)
        snake=lambda s:re.sub(r'(?<!^)(?=[A-Z])','_',s).lower()
        expected={snake(v) for v in variants}
        self.assertEqual(ai.OPERATIONS,expected)
    def test_private_provider_config_enforces_no_plaintext_remote(self):
        cfg=json.loads((ROOT/'appliance/buildroot/board/x86_64/overlay/etc/aegis/ai-operator.example.json').read_text())
        self.assertFalse(cfg['enabled'])
        path=self.d/'ai.json';path.write_text(json.dumps(cfg));path.chmod(0o600)
        self.assertEqual(ai.secure_config(path)['provider']['kind'],'ollama')
        cfg['provider']['base_url']='http://198.51.100.5:80'
        path.write_text(json.dumps(cfg))
        with self.assertRaises(ai.Rejected):ai.secure_config(path)

if __name__=='__main__': unittest.main()
