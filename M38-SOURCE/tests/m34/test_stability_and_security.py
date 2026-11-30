"""Offline contract tests. These do not execute nftables or live networking."""
import importlib.util
import pathlib
from unittest import TestCase, mock

ROOT=pathlib.Path(__file__).resolve().parents[2]

def load(script, name):
    spec=importlib.util.spec_from_file_location(name, ROOT/'scripts'/script)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class AnchorHardening(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.generator=load('m34-anchor-gateway.py','m34_gateway_hardening')
        cls.health=load('m34-anchor-health.py','m34_anchor_health_hardening')
    def fixture(self):
        return dict(public_interface='enp1s0',tunnel_interface='wg-anchor',
            public_ipv4='8.8.8.8',public_ipv6='2606:4700:4700::1111',
            tunnel_ipv4='10.24.1.1',tunnel_ipv6='fd24:1::1',
            peer_ipv4='10.24.1.2',peer_ipv6='fd24:1::2',health_port=15371)
    def test_forward_is_default_deny_and_explicit_source_scoped(self):
        rules=self.generator.render(self.fixture())['rules.nft']
        self.assertIn('policy drop;', rules)
        self.assertIn('iifname "wg-anchor" oifname "enp1s0" ip saddr 10.24.1.2 counter accept',rules)
        self.assertIn('iifname "wg-anchor" oifname "enp1s0" ip6 saddr fd24:1::2 counter accept',rules)
        self.assertNotIn('iifname "wg-anchor" oifname "enp1s0" counter accept',rules)
        self.assertIn('iifname "enp1s0" oifname "wg-anchor" ct state { established, related } counter accept',rules)
    def test_health_port_accepts_only_the_configured_tunnel_source(self):
        rules=self.generator.render(self.fixture())['rules.nft']
        self.assertIn('ip saddr 10.24.1.2 tcp dport 15371 counter accept',rules)
        self.assertIn('ip6 saddr fd24:1::2 tcp dport 15371 counter accept',rules)
        self.assertIn('tcp dport 15371 counter drop',rules)
    def test_disallow_non_rfc1918_and_non_ula_source(self):
        for key,value in (('tunnel_ipv4','100.64.0.1'),('tunnel_ipv4','198.18.0.1'),
                          ('tunnel_ipv6','fe80::1'),('tunnel_ipv6','2001:db8::1')):
            with self.subTest(key=key,value=value):
                c=self.fixture();c[key]=value
                with self.assertRaises(ValueError): self.generator.render(c)
    def test_health_requires_both_families_success(self):
        with mock.patch.object(self.health,'outbound_ready',side_effect=[True,True]) as outbound:
            self.assertTrue(self.health.public_egress_ready('8.8.8.8','2606:4700::1111',443))
            self.assertEqual(outbound.call_count,2)
        for results in ([False,True],[True,False]):
            with mock.patch.object(self.health,'outbound_ready',side_effect=results) as outbound:
                self.assertFalse(self.health.public_egress_ready('8.8.8.8','2606:4700::1111',443))
    def test_health_external_ports_are_specific_and_bound(self):
        with mock.patch.object(self.health.socket,'socket') as factory:
            sock=factory.return_value.__enter__.return_value
            sock.settimeout.return_value=None
            self.health.outbound_ready('8.8.8.8',('1.1.1.1',),443)
            sock.bind.assert_called_with(('8.8.8.8',0))
            sock.connect.assert_called_with(('1.1.1.1',443))
    def test_anchor_script_is_offline_no_auto_deploy(self):
        source=(ROOT/'scripts/m34-anchor-gateway.py').read_text()
        self.assertNotIn('subprocess.run',source)
        self.assertNotIn('os.system(',source)
        self.assertNotIn('flush ruleset',source)
        self.assertIn('Refusing to overwrite a nonempty output directory',source)
    def test_v6_runtime_avoids_steady_state_route_churn(self):
        src=(ROOT/'src/sdwan_dualstack.rs').read_text()
        guard=src[src.index('let mut routes_changed=false;'):src.index('if let Some(anchor)=&cfg.egress_anchor {',src.index('let mut routes_changed=false;'))]
        self.assertIn('if routes_changed {',guard)
        self.assertIn('map6(cfg,&vec![false;cfg.uplinks.len()])?',guard)
        self.assertIn('map6(cfg,&healthy)?;',guard)
        self.assertLess(guard.index('if routes_changed {'),guard.index('wan_route6(wan,wan.table)?'))
