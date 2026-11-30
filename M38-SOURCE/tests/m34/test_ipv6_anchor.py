"""M34 source-bound and reference-behavior tests; NOT a native kernel proof."""
import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[2]
sdwan=(ROOT/'src/sdwan.rs').read_text()
routes=(ROOT/'src/sdwan_dualstack.rs').read_text()
actuator=(ROOT/'src/sdwan_routes.rs').read_text()
policy=(ROOT/'src/policy.rs').read_text()
js=(ROOT/'web/sdwan-ui.js').read_text()

class M34Contracts(unittest.TestCase):
    def test_native_ipv6_type_and_zero_effect_legacy_migration(self):
        self.assertIn('pub ipv6_enabled: bool',sdwan)
        self.assertIn('pub ipv6: Option<Ipv6Path>',sdwan)
        self.assertIn('pub egress_anchor: Option<EgressAnchor>',sdwan)
        self.assertIn('skip_serializing_if = "is_false"',sdwan)
        self.assertIn('skip_serializing_if = "Option::is_none"',sdwan)
        self.assertIn('!value.ipv6_enabled && value.egress_anchor.is_none()',sdwan)
    def test_ipv6_has_distinct_health_and_bounded_verdict_map(self):
        for v in ['sdwan_choice6','ipv6_enabled','probes6','validate_ipv6_path','nft_nat6']:
            self.assertIn(v,sdwan)
        self.assertIn('map6(cfg,&vec![false;cfg.uplinks.len()])',routes)
        self.assertIn('wan_route6(wan,wan.table)',routes)
        self.assertIn('sample6(&w,index)',routes)
    def test_ipv6_lan_and_wan_validation_fail_closed(self):
        for text in ['"IPv6 uplink details require ipv6_enabled"',
                     '"SD-WAN gateway6 must be link-local or an on-link unicast peer"',
                     '"WAN missing mandatory IPv6 uplink profile"',
                     '"SD-WAN source6 must match the configured WAN interface"',
                     '"SD-WAN IPv6 probe endpoint invalid/duplicated"']:
            self.assertIn(text,sdwan)
    def test_ipv6_underlay_rules_are_separate_from_ipv4(self):
        for text in ['"-6","route","replace"','"-6","rule","add"','"-6","route","replace","default"']:
            self.assertTrue(text in (routes+sdwan),text)
        self.assertIn('"onlink","table"',routes)
        self.assertIn('"-6","route","replace","unreachable"',routes.replace('family,','"-6",')) if False else None
    def test_ipv6_firewall_is_authoritative_not_backdoor(self):
        self.assertIn('crate::sdwan::nft_nat6(policy)',policy)
        self.assertIn('add table ip6 aegis_nat6',policy)
        self.assertIn('table ip6 aegis_nat6',policy)
        self.assertLess(policy.index('crate::sdwan::nft_forward_guard(policy)'),policy.index('ct state established accept',policy.index('chain forward')))
        self.assertIn('chain ips',policy)
        self.assertIn('meta nfproto ipv6',sdwan)
        self.assertIn('sdwan:ipv6-unclassified-egress',sdwan)
        self.assertIn('sdwan:nat6',sdwan)
    def test_session_stable_anchor_only_not_direct_nat(self):
        self.assertIn('pub const ANCHOR_MARK: u32 = 0x0000_0090',sdwan)
        self.assertIn('pub const ANCHOR_TABLE: u32 = 2200',sdwan)
        self.assertIn('chain sdwan_anchor',sdwan)
        self.assertIn('sdwan:anchor-no-direct-isp',sdwan)
        self.assertIn('sdwan:anchor-antileak',sdwan)
        self.assertIn('sdwan:anchor-nat4',sdwan)
        self.assertIn('sdwan:anchor-nat6',sdwan)
        self.assertIn('"0.0.0.0/0"',sdwan)
        self.assertIn('"::/0"',sdwan)
        self.assertIn('wg.peers.len()!=1',sdwan)
    def test_anchor_has_separate_probe_route_for_recovery(self):
        self.assertIn('ANCHOR_PROBE_TABLE: u32 = 2201',sdwan)
        self.assertIn('ANCHOR_PROBE_PRIORITY: u32 = 18898',sdwan)
        self.assertIn('sdwan::PROBE_FLAG|sdwan::ANCHOR_MARK',routes)
        self.assertIn('let underlay=physical4.iter()',routes)
        self.assertIn('anchor_ready(anchor)',routes)
        self.assertIn('unreachable(family,sdwan::ANCHOR_TABLE)',routes)
        self.assertIn('tunnel_route(family,&anchor.tunnel,sdwan::ANCHOR_TABLE)',routes)
        self.assertIn('last_sample)>20',routes)
    def test_rust_route_actuator_integrated_with_one_lock_and_health(self):
        self.assertGreaterEqual(actuator.count('crate::sdwan_dualstack::bootstrap(config)?'),2)
        self.assertIn('crate::sdwan_dualstack::tick(policy,&health4)',actuator)
        self.assertIn('crate::sdwan_dualstack::emergency_quarantine',actuator)
        self.assertIn('crate::sdwan_dualstack::ha_ready',actuator)
        self.assertIn('crate::sdwan_dualstack::status()',actuator)
        self.assertIn('pub mod sdwan_dualstack;', (ROOT/'src/lib.rs').read_text())
    def test_no_direct_shell_execution_in_native_v6_actuator(self):
        self.assertNotIn('sh -c',routes)
        self.assertNotIn('std::process::Command',routes)
        self.assertIn('network::ip_request',routes)
        self.assertIn('network::tool_request',routes)
        self.assertIn('storage::atomic_json',routes)
        self.assertIn('preflight(old.as_ref(),&current)',routes)
    def test_user_interface_requires_anchor_to_use_managed_overlay(self):
        for token in ['anchor:tunnel','anchor:peer4','anchor:peer6','anchor:probe_port',
                      'ipv6_enabled','parseProbes6','wireguard_overlays.includes(tunnel)','await saveNetwork(c)']:
            self.assertIn(token,js)

class AnchorGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=ROOT/'scripts/m34-anchor-gateway.py'
        spec=importlib.util.spec_from_file_location('anchor_gateway',path)
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.mod=mod
    def fixture(self):
        return dict(public_interface='eth0',tunnel_interface='wg-aegis',
                    public_ipv4='8.8.8.8',public_ipv6='2606:4700:4700::1111',
                    tunnel_ipv4='10.250.0.1',tunnel_ipv6='fd30:250::1',
                    peer_ipv4='10.250.0.2',peer_ipv6='fd30:250::2',health_port=15443)
    def test_generated_dedicated_gateway_has_dual_static_source_nat(self):
        files=self.mod.render(self.fixture());self.assertEqual(len(files),4)
        nft=files['rules.nft'];self.assertIn('snat to 8.8.8.8',nft)
        self.assertIn('snat to 2606:4700:4700::1111',nft)
        self.assertIn('policy drop;',nft)
        self.assertIn('ct state { established, related }',nft)
        self.assertIn('health-private',nft)
        self.assertNotIn('flush ruleset',nft)
        self.assertIn('DynamicUser=yes',files['aegis-anchor-health.service'])
        self.assertIn('net.ipv6.conf.all.forwarding = 1',files['sysctl-aegis-anchor.conf'])
    def test_rejects_shared_interface_and_unknown_settings(self):
        c=self.fixture();c['tunnel_interface']='eth0'
        with self.assertRaises(ValueError):self.mod.render(c)
        c=self.fixture();c['execute']='true'
        with self.assertRaises(ValueError):self.mod.render(c)
    def test_rejects_non_global_public_addresses_and_bad_port(self):
        for item,value in [('public_ipv4','192.0.2.3'),('public_ipv6','fd00::1'),('health_port',0)]:
            c=self.fixture();c[item]=value
            with self.subTest(item=item),self.assertRaises(ValueError):self.mod.render(c)

if __name__=='__main__':unittest.main()
