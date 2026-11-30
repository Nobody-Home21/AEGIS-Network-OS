"""Source-integration guards for UX4 (not a substitute for compiling Rust or live network tests)."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def source(path):
    return (ROOT / path).read_text(encoding="utf-8")


class UX4Contract(unittest.TestCase):
    def test_provider_submit_never_uses_native_get(self):
        js = source("web/app.js")
        self.assertIn("event.target.closest('#modal')", js)
        self.assertIn('event.preventDefault()', js)
        self.assertIn('<form method="dialog"', js)
        self.assertIn("providerFormPayload(form)", js)
        self.assertIn("'/providers','PUT'", js)
        self.assertIn('name="credential" type="password"', js)
        self.assertIn('Credential reference must be an uppercase variable name', js)
        self.assertIn('history.replaceState', js)

    def test_provider_probe_is_isolated_and_routed(self):
        ai = source("src/ai.rs")
        worker = source("src/worker.rs")
        server = source("src/server.rs")
        control = source("src/control.rs")
        self.assertIn('pub enum ProbeMode', ai)
        self.assertIn('probe_with_ca(', ai)
        self.assertIn('MAX_OUTPUT', worker)
        self.assertIn('command.arg("probe-worker")', worker)
        self.assertIn('configure_child(&mut command', worker)
        self.assertIn('worker_is_unprivileged()', worker)
        self.assertIn('post(provider_probe)', server)
        self.assertIn('Invalid AI provider probe request', server)
        self.assertIn('("POST", "/api/providers/probe")', control)
        self.assertIn('Self::ProviderProbe => 16384', control)

    def test_dynamic_model_and_validated_save(self):
        js = source("web/app.js")
        self.assertIn('provider-model-options', js)
        self.assertIn('data-modal-action="provider-discover"', js)
        self.assertIn('data-modal-action="provider-test"', js)
        self.assertIn('form.dataset.probePassed', js)
        self.assertIn('model ID manually', js)
        self.assertIn("api('/providers/probe','POST'", js)

    def test_dashboard_preference_survives_login(self):
        js = source("web/app.js")
        self.assertIn('localStorage.getItem(trafficPreferenceKey)', js)
        self.assertIn('localStorage.setItem(trafficPreferenceKey,name)', js)
        self.assertIn('state.trafficInterface=savedTrafficInterface();', js)

    def test_dhcp_client_under_services_and_staged(self):
        nav = source("web/index.html")
        js = source("web/app.js")
        self.assertIn('data-page="dhcp_clients"', nav)
        self.assertIn('function dhcpClientsPage()', js)
        self.assertIn('function dhcpClientDialog(', js)
        self.assertIn('async function saveDhcpClient(', js)
        self.assertIn('await saveNetwork(config)', js)
        self.assertIn('item.dhcp_server=false;', js)

    def test_wan_mac_override_preserves_identity(self):
        net = source("src/network.rs")
        js = source("web/app.js")
        self.assertIn('pub mac_override: Option<String>', net)
        self.assertIn('permanent_mac: Option<String>', net)
        self.assertIn('fn physical_mac_steps', net)
        self.assertIn('VerifyPhysicalMac', net)
        self.assertIn('physical WAN interface', net)
        self.assertIn('name="mac_override"', js)
        self.assertIn('interface.mac_override.as_deref() == Some(actual.mac.as_str())', net)


if __name__ == "__main__":
    unittest.main()
