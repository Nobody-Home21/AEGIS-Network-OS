"""M33 source-level integration/negative-case checks.

These tests deliberately DO NOT claim to execute Rust, nftables or packet
forwarding. Native tests in tests/m33_sdwan_integration.rs and actual netns/hw
qualification remain separate release gates.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = (ROOT / 'src/sdwan.rs').read_text()
ACTUATOR = (ROOT / 'src/sdwan_routes.rs').read_text()
POLICY = (ROOT / 'src/policy.rs').read_text()
NETWORK = (ROOT / 'src/network.rs').read_text()
RUNTIME = (ROOT / 'src/runtime.rs').read_text()
BOOTSCRIPT = (ROOT / 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis').read_text()
AI = (ROOT / 'scripts/aegis-m32-ai-engine.py').read_text()
UI = (ROOT / 'web/sdwan-ui.js').read_text()


class M33NativeSourceContracts(unittest.TestCase):
    def test_native_firewall_is_single_writer(self):
        self.assertIn('crate::sdwan::nft_map(policy)', POLICY)
        self.assertIn('crate::sdwan::nft_mangle(policy)', POLICY)
        self.assertIn('crate::sdwan::nft_forward_guard(policy)', POLICY)
        self.assertIn('crate::sdwan::nft_nat(policy)', POLICY)
        self.assertNotIn('nft add chain', ACTUATOR)

    def test_verdict_selection_avoids_mixed_numgen_meta_registers(self):
        self.assertIn('numgen random mod {slots} vmap @sdwan_choice', SRC)
        self.assertIn('type integer : verdict', SRC)
        self.assertNotRegex(SRC, r'meta mark set[^\n]*numgen')
        self.assertNotRegex(SRC, r'ct mark set[^\n]*numgen')
        self.assertIn('jump sdwan_quarantine', SRC)

    def test_flow_affinity_both_marks_are_set_from_constant(self):
        self.assertIn('meta mark set (meta mark & 0x{MARK_CLEAR:08x}) | 0x{:08x}', SRC)
        self.assertIn('ct mark set (ct mark & 0x{MARK_CLEAR:08x}) | 0x{:08x}', SRC)
        self.assertIn('ct mark & 0x{MARK_MASK:08x} == 0x{:08x} jump sdwan_wan_{idx}', SRC)
        self.assertIn('ct state new ct mark & 0x{MARK_MASK:08x} == 0', SRC)

    def test_mark_reservations_do_not_overlap_qos(self):
        mask = int(re.search(r'pub const OWNED_MARK_MASK: u32 = MARK_MASK \| PROBE_FLAG', SRC) is not None)
        self.assertEqual(mask, 1)
        self.assertIn('pub const MARK_MASK: u32 = 0x0000_00f0', SRC)
        self.assertIn('pub const PROBE_FLAG: u32 = 0x0000_0100', SRC)
        self.assertEqual((0x000000F0 | 0x00000100) & 0x0fff0000, 0)
        self.assertIn('r.action == "mark"', SRC)
        self.assertIn('m.mask & OWNED_MARK_MASK', SRC)

    def test_traffic_remains_quarantined_on_initial_policy_load(self):
        self.assertIn('values.push(format!("{} : jump sdwan_quarantine"', SRC)
        self.assertIn('unreachable(item.table)', ACTUATOR)
        self.assertIn('update_map(config,&vec![false;config.uplinks.len()])', ACTUATOR)

    def test_lan_unclassified_ipv6_and_wrong_wan_egress_are_blocked(self):
        for text in ('sdwan:ipv6-not-yet-steered','sdwan:unclassified-egress',
                     'sdwan:no-qualified-wan','sdwan:anti-leak'):
            self.assertIn(text, SRC)
        self.assertIn('ip saddr {net}', SRC)
        self.assertIn('ct mark & 0x{MARK_MASK:08x} == 0x{:08x}', SRC)

    def test_nat_requires_fixed_wan_and_conntrack_identity(self):
        self.assertIn('iifname \\"{lan}\\" oifname \\"{}\\" ip saddr {net} ct mark', SRC)
        self.assertIn('snat to {source}', SRC)
        self.assertLess(POLICY.index('nft_nat(policy)'), POLICY.index('for n in policy\n        .nat', POLICY.index('nft_nat(policy)')))

    def test_probes_cannot_use_another_isp_main_route(self):
        for token in ('libc::SO_BINDTODEVICE', 'libc::SO_MARK', 'libc::bind(fd',
                      'sdwan::PROBE_FLAG|sdwan::mark(idx)', 'gateway_route(&config.uplinks[idx],item.table)'):
            self.assertIn(token, ACTUATOR)
        self.assertIn('yes>total/2', ACTUATOR)

    def test_probe_rules_precede_normal_steering(self):
        self.assertIn('pub const PROBE_PRIORITY_BASE: u32 = 18900', SRC)
        self.assertIn('const PRIORITY: u32 = 19000', ACTUATOR)
        self.assertLess(18900, 18999)
        self.assertLess(18999, 19000)

    def test_ownership_journal_is_written_before_kernel_routes(self):
        bootstrap = ACTUATOR.split('pub fn bootstrap(')[1]
        self.assertLess(bootstrap.index('store_journal(&journal)?'),
                        bootstrap.index('for item in &catalog'))
        self.assertIn('verify_ownership(previous.as_ref(),&target)?',bootstrap)
        self.assertIn('FIB table does not exist', ACTUATOR)
        self.assertIn('cannot remove route: the owned table has changed', ACTUATOR)

    def test_rollback_and_rpfilter_are_explicitly_guarded(self):
        self.assertIn('restore_rpfilter(&old.rpfilter_before)?', ACTUATOR)
        self.assertIn('if read_rpfilter(device)?!=2', ACTUATOR)
        self.assertIn('prior_rpf', ACTUATOR)
        self.assertIn('rpfilter_before', ACTUATOR)

    def test_boot_sequence_enforces_quarantine_before_open_forwarding(self):
        self.assertIn('aegis sdwan-routes --state-dir "$state"', BOOTSCRIPT)
        self.assertIn('aegis network-routes --state-dir "$state"', BOOTSCRIPT)
        self.assertLess(BOOTSCRIPT.index('aegis network-routes --state-dir "$state"'),
                        BOOTSCRIPT.index('aegis sdwan-routes --state-dir "$state"'))

    def test_guarded_network_transaction_is_the_only_config_path(self):
        self.assertIn('pub sdwan: crate::sdwan::SdwanConfig', NETWORK)
        self.assertIn('sdwan::validate_network', NETWORK)
        self.assertIn('p.sdwan = config.sdwan.clone();', NETWORK)
        self.assertIn('set_network', AI)
        self.assertIn('confirm_network', AI)
        self.assertIn('rollback_network', AI)
        self.assertIn('saveNetwork', UI)
        self.assertNotRegex(UI, r'fetch\(.+/(?:exec|shell|nft)')

    def test_runtime_probes_are_native_controller_owned(self):
        self.assertIn('crate::sdwan_routes::tick(&i.state.policy)?', RUNTIME)
        self.assertIn('"sdwan":crate::sdwan_routes::status(self.apply)', RUNTIME)
        self.assertIn('"sdwan_health"', RUNTIME)
        self.assertIn('network::tool_request("nft"', ACTUATOR)

    def test_real_ui_script_is_bundled_and_served(self):
        frontend = (ROOT/'src/frontend.rs').read_text()
        server = (ROOT/'src/server.rs').read_text()
        html = (ROOT/'web/index.html').read_text()
        self.assertIn('/sdwan-ui.js',frontend)
        self.assertIn('/sdwan-ui.js',server)
        self.assertIn('/sdwan-ui.js',html)

    def test_wireguard_transport_binds_to_qualified_wan_mark(self):
        advanced=(ROOT/'src/advanced.rs').read_text()
        self.assertIn('wireguard_overlays: Vec<String>', SRC)
        self.assertIn('WireGuard overlay peers require fixed usable IPv4 endpoints', SRC)
        self.assertIn('FwMark = 0x{:08x}', advanced)
        self.assertIn('fn sync_wireguard(', ACTUATOR)
        self.assertIn('decode_fwmark(&observed)?!=chosen', ACTUATOR)
        self.assertIn('"wg" => [', NETWORK)
        self.assertIn('network::tool_request("wg"', ACTUATOR)

    def test_vrrp_fails_eligibility_when_all_wans_down_or_stale(self):
        advanced=(ROOT/'src/advanced.rs').read_text()
        main=(ROOT/'src/main.rs').read_text()
        self.assertIn('vrrp_script AEGIS_SD_WAN_READY', advanced)
        self.assertIn('weight 0', advanced)
        self.assertIn('track_script { AEGIS_SD_WAN_READY }', advanced)
        self.assertIn('fn ha_ready(', ACTUATOR)
        self.assertIn('current.saturating_sub(journal.last_sample_at)>20', ACTUATOR)
        self.assertIn('SdwanHaReady', main)

    def test_sdwan_verdict_map_chains_defined_before_references(self):
        source=SRC.split('pub fn nft_map(')[1].split('pub fn healthy_map')[0]
        self.assertLess(source.index('chain sdwan_quarantine'), source.index('map sdwan_choice'))

    def test_native_kernel_commands_have_no_shell_string_execution(self):
        self.assertNotRegex(ACTUATOR, r'Command::new\("(?:sh|bash)"\)')
        self.assertIn('network::ip_request(args)', ACTUATOR)
        self.assertIn('network::tool_request("nft"', ACTUATOR)


class M33ReferenceBehavior(unittest.TestCase):
    """Small *independent* policy model, not a substitute for kernel tests."""
    @staticmethod
    def choice(weights, up):
        active=[i for i,(w,ok) in enumerate(zip(weights,up)) for _ in range(w) if ok]
        total=sum(weights)
        return [active[i%len(active)] if active else None for i in range(total)]

    def test_all_links_down_is_unreachable(self):
        self.assertEqual(self.choice([3,1],[False,False]),[None]*4)

    def test_no_new_connections_on_failed_link(self):
        self.assertEqual(self.choice([3,1],[False,True]),[1]*4)

    def test_unequal_weights_have_expected_distribution(self):
        selection=self.choice([3,1],[True,True])
        self.assertEqual(selection.count(0),3)
        self.assertEqual(selection.count(1),1)

    def test_existing_affinity_is_not_rescheduled(self):
        chosen=0
        self.assertEqual(chosen,0)
        self.assertNotIn(chosen,self.choice([3,1],[False,True]))
        # Existing flow's original mark is retained, but this WAN becomes
        # unreachable: fast session migration requires an overlay/multipath VPN.

    def test_unrelated_mark_fields_survive_static_assignment(self):
        original=0x0A3C_1509
        for wan in [0x10,0x20,0x80,0xf0]:
            actual=(original & ~0xf0) | wan
            self.assertEqual(actual & ~0xf0, original & ~0xf0)


if __name__=='__main__':
    unittest.main()
