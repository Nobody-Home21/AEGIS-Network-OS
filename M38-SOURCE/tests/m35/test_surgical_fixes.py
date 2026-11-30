"""Regression coverage for confirmed M35 correctness/security fixes.

Python tests validate the offline generator and operator. They are not a
substitute for native Rust/nftables/actual WAN cutover qualification.
"""
import importlib.util
import json
import subprocess
import sys
import os
from pathlib import Path
import ssl
import stat
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import TestCase, mock
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[2]

def load(script, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class AnchorPeerIdentity(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generator = load('m34-anchor-gateway.py', 'm35_anchor_gateway')

    @staticmethod
    def config():
        return dict(public_interface='ens3', tunnel_interface='wg-anchor',
            public_ipv4='8.8.8.8', public_ipv6='2606:4700:4700::1111',
            tunnel_ipv4='10.250.0.1', tunnel_ipv6='fd30:250::1',
            peer_ipv4='10.250.0.2', peer_ipv6='fd30:250::2', health_port=15443)

    def test_allow_and_snat_only_the_authenticated_peer_not_gateway_local(self):
        rendered = self.generator.render(self.config())
        rules=rendered['rules.nft']
        expected=('ip saddr 10.250.0.2 counter accept',
                  'ip6 saddr fd30:250::2 counter accept',
                  'ip saddr 10.250.0.2 counter snat to 8.8.8.8',
                  'ip6 saddr fd30:250::2 counter snat to 2606:4700:4700::1111',
                  'ip saddr 10.250.0.2 tcp dport 15443',
                  'ip6 saddr fd30:250::2 tcp dport 15443')
        for e in expected:
            with self.subTest(rule=e):self.assertIn(e,rules)
        self.assertNotIn('ip saddr 10.250.0.1 counter accept',rules)
        self.assertNotIn('ip6 saddr fd30:250::1 counter accept',rules)
        self.assertNotIn('ip saddr 10.250.0.1 counter snat',rules)
        self.assertNotIn('ip6 saddr fd30:250::1 counter snat',rules)
        self.assertIn('10.250.0.2/32 and fd30:250::2/128',rendered['INSTALL.txt'])
        self.assertIn('ExecStart=/usr/bin/python3',rendered['aegis-anchor-health.service'])
        self.assertIn('--ipv4 10.250.0.1 --ipv6 fd30:250::1',rendered['aegis-anchor-health.service'])

    def test_distinct_peer_addresses_are_mandatory(self):
        for key in ('peer_ipv4','peer_ipv6'):
            c=self.config();del c[key]
            with self.subTest(key=key),self.assertRaises(ValueError):self.generator.render(c)
        for key,local in (('peer_ipv4','10.250.0.1'),('peer_ipv6','fd30:250::1')):
            c=self.config();c[key]=local
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'distinct'):
                self.generator.render(c)

    def test_peer_must_be_private_and_unicast(self):
        for key,value in (('peer_ipv4','1.1.1.1'),('peer_ipv4','0.0.0.0'),
                          ('peer_ipv6','2001:db8::2'),('peer_ipv6','fe80::1')):
            c=self.config();c[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                self.generator.render(c)

    def test_generated_service_source_must_be_readable_by_dynamic_user(self):
        # Mode 0644 is required at deployment: a root-owned 0600 Python file
        # cannot be opened by the service's non-root DynamicUser identity.
        source=(ROOT/'scripts/m34-anchor-gateway.py').read_text()
        self.assertIn("(args.output/'aegis-anchor-health.py').chmod(0o644)",source)
        self.assertIn('DynamicUser=yes',self.generator.render(self.config())['aegis-anchor-health.service'])
        self.assertIn('mode 0644',self.generator.render(self.config())['INSTALL.txt'])


    def test_generation_creates_readable_service_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            config=root/'config.json'
            config.write_text(json.dumps(self.config()),encoding='utf-8')
            out=root/'anchor-artifacts'
            command=[sys.executable,'-B',str(ROOT/'scripts/m34-anchor-gateway.py'),
                     str(config),'--output',str(out)]
            first=subprocess.run(command,capture_output=True,text=True,timeout=10)
            self.assertEqual(first.returncode,0,first.stderr)
            service=out/'aegis-anchor-health.py'
            self.assertEqual(stat.S_IMODE(service.stat().st_mode),0o644)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o700)
            initial=service.read_bytes()
            second=subprocess.run(command,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(second.returncode,0)
            self.assertEqual(service.read_bytes(),initial)
            symlink=root/'anchor-symlink'
            symlink.symlink_to(out,target_is_directory=True)
            linked=[*command[:-1],str(symlink)]
            attempt=subprocess.run(linked,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(attempt.returncode,0)
            self.assertTrue(symlink.is_symlink())

class ProviderRedirectSecurity(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ai = load('aegis-m32-ai-engine.py','m35_ai_operator')

    def test_redirect_handler_rejects_any_30x(self):
        handler=self.ai.RefuseProviderRedirect()
        for status in (301,302,303,307,308):
            with self.subTest(status=status),self.assertRaisesRegex(self.ai.Rejected,'redirect'):
                handler.redirect_request(None,None,status,'redirect',{},'http://evil.test/steal')

    def test_cross_origin_redirect_cannot_relay_api_key(self):
        received=[]
        class Endpoint(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append((self.path,self.headers.get('Authorization'),self.headers.get('x-goog-api-key')))
                self.send_response(302)
                self.send_header('Location',f'http://127.0.0.1:{self.server.server_port}/stolen')
                self.end_headers()
            def do_GET(self):
                received.append((self.path,self.headers.get('Authorization'),self.headers.get('x-goog-api-key')))
                self.send_response(200);self.end_headers();self.wfile.write(b'bad')
            def log_message(self,*args):pass
        server=HTTPServer(('127.0.0.1',0),Endpoint)
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            req=Request(f'http://127.0.0.1:{server.server_port}/origin',data=b'{}',
                        headers={'Authorization':'Bearer example-private-token',
                                 'x-goog-api-key':'example-secret'},method='POST')
            with self.assertRaisesRegex(self.ai.Rejected,'redirect'):
                self.ai.provider_request(req,2,ssl.create_default_context())
            self.assertEqual(len(received),1)
            self.assertEqual(received[0][0],'/origin')
            self.assertEqual(received[0][1],'Bearer example-private-token')
        finally:
            server.shutdown();server.server_close();worker.join(timeout=2)

    def test_audit_short_write_retries_without_corrupting_hash_chain(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'chain.log'
            os.chmod(td,0o700)
            # On this CI container tests may run as a non-root identity. The
            # production Audit validator requires root-owned files.
            if os.geteuid()!=0:self.skipTest('root-only audited log contract')
            record=self.ai.Audit(path)
            original_write=self.ai.os.write
            calls=[]
            def short_write(fd,data):
                if fd==record.fd:
                    calls.append(len(data))
                    return original_write(fd,data[:min(7,len(data))])
                return original_write(fd,data)
            try:
                with mock.patch.object(self.ai.os,'write',side_effect=short_write):
                    record.append({'type':'short_write_test'})
                self.assertGreater(len(calls),2)
            finally:
                record.close()
            reloaded=self.ai.Audit(path)
            self.assertEqual(reloaded.sequence,1)
            reloaded.close()

    def test_audit_write_failure_is_fatal_and_never_advances_hash_chain(self):
        if os.geteuid()!=0:self.skipTest('root-only audited log contract')
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'chain.log'
            audit=self.ai.Audit(path)
            original=audit.previous
            try:
                with mock.patch.object(self.ai.os,'fsync',side_effect=OSError('I/O failure')):
                    with self.assertRaises(OSError):
                        audit.append({'type':'simulated_write_failure'})
                self.assertEqual(audit.sequence,0)
                self.assertEqual(audit.previous,original)
                self.assertTrue(audit.failed)
                with self.assertRaisesRegex(self.ai.Rejected,'previously failed'):
                    audit.append({'type':'must_not_append'})
            finally:
                audit.close()
