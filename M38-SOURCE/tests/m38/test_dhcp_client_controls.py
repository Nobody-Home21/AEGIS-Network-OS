#!/usr/bin/env python3
"""Verify DHCP control safety contracts and cross-layer integration in the released source.

These are structural host tests; they do not prove a live DHCP lease can be renewed.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
NETWORK = (ROOT / 'src/network.rs').read_text()
SERVER = (ROOT / 'src/server.rs').read_text()
CONTROL = (ROOT / 'src/control.rs').read_text()
JS = (ROOT / 'web/app.js').read_text()
S40 = (ROOT / 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis').read_text()
HOOK = (ROOT / 'appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-dhcp').read_text()
QUICKSTART = (ROOT / 'web/quickstart.js').read_text()


class DhcpClientContract(unittest.TestCase):
    def test_guarded_operation_only_in_authenticated_route_allowlist(self):
        self.assertIn('DhcpClientAction => ("POST", "/api/network/dhcp-client/action".into())', CONTROL)
        self.assertIn('("POST", "/api/network/dhcp-client/action") => DhcpClientAction', CONTROL)
        self.assertIn('"/network/dhcp-client/action", post(dhcp_client_action)', SERVER)
        self.assertIn('admin_task(s, event, move |app|', SERVER)
        self.assertIn('require a live AEGIS appliance', NETWORK)

    def test_runtime_command_cannot_signal_arbitrary_processes(self):
        for text in ('SYS_pidfd_open', 'SYS_pidfd_send_signal',
                     'metadata.uid() != 0', 'metadata.nlink() != 1',
                     'has_arg(b"-i", name.as_bytes())',
                     'has_arg(b"-p", expected_pidfile.as_bytes())',
                     'available_ids(&state.config, &inventory)',
                     'network-service.guard', 'state.pending.is_some()'):
            self.assertIn(text, NETWORK)
        self.assertNotIn('Command::new("kill")', NETWORK)

    def test_release_survives_reconcile_and_renew_reenables(self):
        self.assertIn('released-until-renew-or-reboot', NETWORK)
        self.assertIn('fs::remove_file(&marker)?;', NETWORK)
        self.assertIn('network-reconcile.request', NETWORK)
        self.assertIn('"$run/dhcp-suspended/$name"', S40)
        self.assertIn('"source":"released"', S40)
        self.assertIn('mkdir -p /var/log "$data" "$run/leases" "$run/dhcp" "$run/dhcp-suspended"', S40)
        self.assertIn('configured management interface', NETWORK)
        self.assertIn('DHCP fallback address failed for $name', S40)
        self.assertIn('announce_ipv4 "$name"', S40)

    def test_route_distance_becomes_real_kernel_route_metric(self):
        self.assertIn('pub dhcp_route_distance: Option<u32>', NETWORK)
        self.assertIn('"dhcp_metric {} {}', NETWORK)
        self.assertIn('$1=="dhcp_metric"', S40)
        self.assertIn('metric=$manual_metric', S40)
        self.assertIn('ipcmd route replace default via "$gateway" dev "$interface" metric "$metric"', HOOK)
        self.assertIn('[ "$metric" -ge 1 ] && [ "$metric" -le 65535 ]', HOOK)

    def test_peer_dns_controls_effective_resolver_selection(self):
        self.assertIn('pub dhcp_use_peer_dns: bool', NETWORK)
        self.assertIn('i.dhcp_use_peer_dns && obs(&i.id)', NETWORK)
        self.assertIn('item.dhcp_use_peer_dns=!enabled||f.has(\'use_peer_dns\')', JS)
        self.assertIn('Use DNS servers offered by this DHCP client', JS)

    def test_ui_has_actions_with_confirmation_and_persistent_preferences(self):
        for name in ('dhcp-client-renew','dhcp-client-release','route_distance','use_peer_dns','dhcp_client_controls'):
            self.assertIn(name, JS)
        self.assertIn('window.confirm(', JS)
        self.assertIn('if(state.network.pending)throw new Error', JS)
        self.assertIn('manual_metric', S40)
        self.assertIn('i.dhcp_route_distance=null', QUICKSTART)


if __name__ == '__main__':
    unittest.main()
