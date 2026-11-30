use aegis::{advanced::AdvancedConfig, policy::Policy, runtime::Snapshot};
use serde_json::{json, Value};
use std::path::Path;

const ROWS: [&str; 6] = [
    "dhcp_relay",
    "ipv6",
    "prefix_delegation",
    "wireguard",
    "tunnels",
    "vrfs",
];

fn configured_rows() -> Value {
    json!({
        "dhcp_relay":[{"interface":"lan0","local_address":"192.168.50.1","servers":["192.0.2.53"],"server_interface":"wan0"}],
        "ipv6":[{"interface":"lan0","mode":"stateful","lease_seconds":3600,"ra_interval":30,"router_lifetime":1800,"dns_servers":["2001:db8:50::1"]}],
        "prefix_delegation":[{"uplink":"wan0","iaid":1,"downstream":[{"interface":"lan0","subnet_id":0,"prefix_length":64}]}],
        "wireguard":[{"name":"wg-lab","private_key_id":"optional-fixture-key","listen_port":51820,"addresses":["10.80.0.1/24"],"mtu":1420,"peers":[]}],
        "tunnels":[{"name":"gre-lab","kind":"gre","local":"203.0.113.2","remote":"203.0.113.3","parent":"wan0","mtu":1400}],
        "vrfs":[{"name":"vrf-lab","table":100,"interfaces":["lan0"]}]
    })
}

#[test]
fn omitted_optional_row_activation_cannot_start_services_or_kernel_links() {
    let config: AdvancedConfig = serde_json::from_value(configured_rows()).unwrap();
    let encoded = serde_json::to_value(&config).unwrap();
    for name in ROWS {
        assert_eq!(encoded[name][0]["enabled"], false, "{name}");
        assert_eq!(encoded[name].as_array().unwrap().len(), 1, "{name}");
    }
    assert!(!config.dhcpv6_server_enabled());
    assert!(!config.router_advertisements_enabled());
    let mut policy = Policy::example();
    policy.advanced = config.clone();
    policy.validate().unwrap();
    let plan =
        aegis::advanced::compile(&config, &policy, Path::new("/private/optional-fixture")).unwrap();
    assert!(plan.commands.is_empty());
    assert!(plan.services.is_empty());
    assert!(aegis::advanced::input_rules(&config).is_empty());
    assert!(!aegis::extensions::dhcpv6_required(&policy));
    let ipv6 = aegis::policy::compile_dhcpv6(&policy).unwrap();
    assert!(
        !ipv6.contains("enable-ra")
            && !ipv6.contains("dhcp-range=")
            && !ipv6.contains("dhcp-relay=")
    );
}

#[test]
fn explicit_persisted_activation_and_legacy_global_intent_survive_roundtrip() {
    let mut value = configured_rows();
    for name in ROWS {
        value[name][0]["enabled"] = json!(true);
    }
    let config: AdvancedConfig = serde_json::from_value(value).unwrap();
    assert_eq!(config.dhcpv6_enabled, None);
    assert_eq!(config.router_advertisements_enabled, None);
    assert!(config.dhcpv6_server_enabled());
    assert!(config.router_advertisements_enabled());
    let mut policy = Policy::example();
    policy.advanced = config.clone();
    let snapshot = Snapshot::new(policy);
    let stored = serde_json::to_value(&snapshot).unwrap();
    for name in ROWS {
        assert_eq!(
            stored["policy"]["advanced"][name][0]["enabled"], true,
            "{name}"
        );
    }
    let restored: Snapshot = serde_json::from_value(stored).unwrap();
    assert_eq!(restored.policy.advanced, config);
    assert!(restored.policy.advanced.dhcpv6_server_enabled());
    assert!(restored.policy.advanced.router_advertisements_enabled());
}

#[test]
fn explicit_disabled_rows_retain_values_when_saved_and_reopened() {
    let mut value = configured_rows();
    for name in ROWS {
        value[name][0]["enabled"] = json!(false);
    }
    let config: AdvancedConfig = serde_json::from_value(value.clone()).unwrap();
    let bytes = serde_json::to_vec(&config).unwrap();
    let restored: AdvancedConfig = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(restored, config);
    let encoded = serde_json::to_value(restored).unwrap();
    for name in ROWS {
        for (field, original) in value[name][0].as_object().unwrap() {
            assert_eq!(&encoded[name][0][field], original, "{name}/{field}");
        }
    }
}

#[test]
fn nts_and_passive_routing_defaults_remain_safety_preferences() {
    let server: aegis::advanced::TimeServer =
        serde_json::from_value(json!({"host":"time.example"})).unwrap();
    assert!(server.nts);
    let interface: aegis::advanced::OspfInterface =
        serde_json::from_value(json!({"interface":"lan0","area":"0.0.0.0","cost":10})).unwrap();
    assert!(interface.passive);
}

#[test]
fn retained_disabled_rows_remain_configured_but_are_not_eligible_or_running() {
    let mut value = configured_rows();
    for name in ROWS {
        value[name][0]["enabled"] = json!(false);
    }
    let mut policy = Policy::example();
    policy.advanced = serde_json::from_value(value).unwrap();
    let view = aegis::services::status(&policy, false);
    for name in ["dhcpv6", "router_advertisements", "dhcpv4_relay"] {
        assert_eq!(view[name]["configured"], true, "{name}");
        assert_eq!(view[name]["configured_interfaces"], json!(["lan0"]));
        assert_eq!(view[name]["enabled"], false, "{name}");
        assert_eq!(view[name]["eligible"], false, "{name}");
        assert_eq!(view[name]["eligible_interfaces"], json!([]));
        assert_eq!(view[name]["running"], false, "{name}");
        assert_eq!(view[name]["state"], "disabled", "{name}");
    }
    policy.advanced.dhcpv6_enabled = Some(true);
    policy.advanced.router_advertisements_enabled = Some(true);
    let view = aegis::services::status(&policy, false);
    for name in ["dhcpv6", "router_advertisements"] {
        assert_eq!(view[name]["enabled"], true, "{name}");
        assert_eq!(view[name]["configured"], true, "{name}");
        assert_eq!(view[name]["eligible"], false, "{name}");
        assert_eq!(view[name]["state"], "no_enabled_interfaces", "{name}");
        assert_eq!(view[name]["running"], false, "{name}");
    }
    assert_eq!(view["dhcpv6"]["listening"], false);
    policy.advanced.ipv6.clear();
    let view = aegis::services::status(&policy, false);
    assert_eq!(view["dhcpv6"]["state"], "not_configured");
    assert_eq!(view["dhcpv6"]["configured"], false);
}

#[test]
fn omitted_mutation_globals_preserve_each_existing_master_switch() {
    use aegis::{network::NetworkConfig, runtime::Runtime};
    let directory = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
    let mut network: NetworkConfig =
        serde_json::from_value(runtime.network_status().unwrap()["config"].clone()).unwrap();
    let current = runtime.snapshot().unwrap().policy;
    let ipv4 = current
        .interfaces
        .iter()
        .find(|i| i.name == "lan0")
        .unwrap()
        .addresses
        .iter()
        .find(|value| {
            value
                .parse::<ipnet::IpNet>()
                .is_ok_and(|network| network.addr().is_ipv4())
        })
        .unwrap()
        .clone();
    let lan = network
        .interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap();
    lan.ipv4_mode = "static".into();
    lan.fallback_address = None;
    lan.addresses = vec![ipv4, "2001:db8:50::1/64".into()];
    let outcome = runtime
        .stage_network(network.clone(), network.revision)
        .unwrap();
    runtime
        .confirm_network(outcome["commit_id"].as_str().unwrap())
        .unwrap();
    let mut config: AdvancedConfig = serde_json::from_value(json!({
        "ipv6":[{"interface":"lan0","mode":"stateful","lease_seconds":3600,"ra_interval":30,"router_lifetime":1800,"dns_servers":["2001:db8:50::1"],"enabled":true}]
    })).unwrap();
    assert_eq!(config.dhcpv6_enabled, None);
    assert_eq!(config.router_advertisements_enabled, None);
    let revision = runtime.snapshot().unwrap().policy.revision;
    let outcome = runtime
        .configure_advanced(config.clone(), revision)
        .unwrap();
    runtime
        .confirm_network(outcome["commit_id"].as_str().unwrap())
        .unwrap();
    let saved = runtime.snapshot().unwrap().policy;
    assert_eq!(saved.advanced.dhcpv6_enabled, Some(false));
    assert_eq!(saved.advanced.router_advertisements_enabled, Some(false));
    assert!(saved.advanced.ipv6[0].enabled);
    assert!(!aegis::extensions::dhcpv6_required(&saved));

    config.dhcpv6_enabled = Some(true);
    config.router_advertisements_enabled = Some(false);
    let outcome = runtime
        .configure_advanced(config.clone(), saved.revision)
        .unwrap();
    runtime
        .confirm_network(outcome["commit_id"].as_str().unwrap())
        .unwrap();
    let saved = runtime.snapshot().unwrap().policy;
    config.dhcpv6_enabled = None;
    config.router_advertisements_enabled = None;
    config.ipv6[0].lease_seconds = 7200;
    let outcome = runtime.configure_advanced(config, saved.revision).unwrap();
    runtime
        .confirm_network(outcome["commit_id"].as_str().unwrap())
        .unwrap();
    let saved = runtime.snapshot().unwrap().policy;
    assert_eq!(saved.advanced.dhcpv6_enabled, Some(true));
    assert_eq!(saved.advanced.router_advertisements_enabled, Some(false));
    assert_eq!(saved.advanced.ipv6[0].lease_seconds, 7200);
    assert!(aegis::extensions::dhcpv6_required(&saved));
    assert!(!aegis::policy::compile_dhcpv6(&saved)
        .unwrap()
        .contains("enable-ra"));
    drop(runtime);
    let reopened = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
    assert_eq!(reopened.snapshot().unwrap().policy.advanced, saved.advanced);
}
