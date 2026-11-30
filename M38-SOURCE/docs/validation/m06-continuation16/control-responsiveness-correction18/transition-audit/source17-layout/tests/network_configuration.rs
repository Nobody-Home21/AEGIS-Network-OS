use aegis::{
    network::{self, InventoryInterface, Lease, NetworkConfig},
    policy::{self, Policy, RawRule},
    runtime::{self, Runtime},
    storage,
};
use std::collections::BTreeMap;

fn hardware(count: usize) -> Vec<InventoryInterface> {
    (0..count)
        .map(|index| {
            let mac = format!("52:54:00:12:34:{:02x}", index + 1);
            InventoryInterface {
                id: mac.clone(),
                mac,
                name: format!("eth{index}"),
                ifindex: index as u32 + 2,
                device_path: format!("/devices/pci0000:00/0000:00:{index:02x}.0"),
                carrier: true,
                mtu: 1500,
                addresses: vec![],
                kind: "ethernet".into(),
                parent: None,
                vlan_id: None,
                master: None,
                operstate: "up".into(),
            }
        })
        .collect()
}
fn addressed(
    count: usize,
    dhcp_lan: bool,
) -> (
    NetworkConfig,
    Vec<InventoryInterface>,
    BTreeMap<String, Lease>,
) {
    let mut inventory = hardware(count);
    let config = NetworkConfig::defaults(&inventory);
    let mut leases = BTreeMap::new();
    for (i, c) in inventory.iter_mut().zip(&config.interfaces) {
        i.name = c.name.clone();
        if !c.enabled {
            continue;
        }
        let address = if c.role == "wan" {
            "10.0.2.15/24"
        } else if dhcp_lan {
            "192.168.7.45/24"
        } else {
            "192.168.0.1/24"
        };
        i.addresses = vec![address.into()];
        leases.insert(
            i.name.clone(),
            Lease {
                interface: i.name.clone(),
                address: address.into(),
                router: String::new(),
                dns: vec![],
                source: if c.role == "wan" || dhcp_lan {
                    "dhcp".into()
                } else {
                    "fallback".into()
                },
            },
        );
    }
    (config, inventory, leases)
}
#[test]
fn defaults_use_nic_zero_wan_nic_one_lan_and_keep_every_extra_port_manageable() {
    let c = NetworkConfig::defaults(&hardware(12));
    c.validate().unwrap();
    assert_eq!(c.interfaces[0].role, "wan");
    assert_eq!(c.interfaces[1].role, "lan");
    assert_eq!(
        c.interfaces[1].fallback_address.as_deref(),
        Some("192.168.0.1/24")
    );
    assert_eq!(c.interfaces[1].ipv4_mode, "dhcp_fallback");
    assert_eq!(c.interfaces.len(), 12);
    assert!(c.interfaces[2..].iter().all(|i| !i.enabled));
    assert!(!c.management.allow_wan);
    assert_eq!(c.management.interfaces, vec![c.interfaces[1].id.clone()]);
}
#[test]
fn one_nic_is_lan_for_both_dhcp_and_static_fallback() {
    for dynamic in [false, true] {
        let (c, i, l) = addressed(1, dynamic);
        assert_eq!(c.interfaces[0].role, "lan");
        let (obs, warnings) = network::observations(&c, &i, &l).unwrap();
        assert!(warnings.is_empty());
        let (p, _, forwarding) =
            network::effective_policy(&Policy::example(), &c, None, &obs, &l, &[]).unwrap();
        assert!(!forwarding);
        assert!(p.nat.is_empty());
        assert!(p.rules.is_empty());
        assert_eq!(p.management.interface, "lan0");
        assert_eq!(p.dhcp.is_empty(), dynamic);
        assert_eq!(p.interfaces[0].dhcp_client, dynamic);
        assert!(p.interfaces[0].addresses.contains(&if dynamic {
            "192.168.7.45/24".into()
        } else {
            "192.168.0.1/24".into()
        }));
    }
}

#[test]
fn unleased_dhcp_wan_retains_client_ingress_for_delayed_server_recovery() {
    let (config, mut inventory, mut leases) = addressed(2, false);
    inventory[0].addresses.clear();
    leases.remove("wan0");
    let (observed, _) = network::observations(&config, &inventory, &leases).unwrap();
    let (policy, _, forwarding) =
        network::effective_policy(&Policy::example(), &config, None, &observed, &leases, &[])
            .unwrap();
    assert!(!forwarding);
    assert!(policy.nat.is_empty());
    let wan = policy.interfaces.iter().find(|i| i.name == "wan0").unwrap();
    assert!(wan.dhcp_client);
    assert!(wan.addresses.is_empty());
    assert!(
        !policy
            .interfaces
            .iter()
            .find(|i| i.name == "lan0")
            .unwrap()
            .dhcp_client
    );
    let nft = policy::compile_nft(&policy, &[], runtime::now()).unwrap();
    assert!(nft.contains("iifname \"wan0\" udp sport 67 udp dport 68 accept"));
}
#[test]
fn routing_uses_observed_lan_subnet_and_does_not_compete_with_upstream_dhcp() {
    for dynamic in [false, true] {
        let (c, i, l) = addressed(2, dynamic);
        let (obs, _) = network::observations(&c, &i, &l).unwrap();
        let (p, _, forwarding) =
            network::effective_policy(&Policy::example(), &c, None, &obs, &l, &[]).unwrap();
        assert!(forwarding);
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.nat.len(), 1);
        assert_eq!(
            p.rules[0].source,
            if dynamic {
                "192.168.7.0/24"
            } else {
                "192.168.0.0/24"
            }
        );
        assert_eq!(p.dhcp.is_empty(), dynamic);
        if !dynamic {
            assert_eq!(p.dhcp[0].gateway, "192.168.0.1");
            assert_eq!(p.dhcp[0].start, "192.168.0.100");
        }
        assert!(p.ai.protected_networks.iter().any(|n| n
            == if dynamic {
                "192.168.7.45/32"
            } else {
                "192.168.0.1/32"
            }));
    }
}
#[test]
fn wan_management_requires_both_explicit_permission_and_selected_port() {
    let mut c = NetworkConfig::defaults(&hardware(2));
    c.management.interfaces.push(c.interfaces[0].id.clone());
    assert!(c.validate().is_err());
    c.management.allow_wan = true;
    c.validate().unwrap();
    let (_, i, l) = addressed(2, false);
    let (obs, _) = network::observations(&c, &i, &l).unwrap();
    let (p, _, _) = network::effective_policy(&Policy::example(), &c, None, &obs, &l, &[]).unwrap();
    assert_eq!(p.management.additional_interfaces, vec!["wan0"]);
    let nft = policy::compile_nft(&p, &[], runtime::now()).unwrap();
    assert!(nft.contains("iifname != { \"lan0\", \"wan0\" } tcp dport 8443"));
}
#[test]
fn manual_broad_input_accept_cannot_override_lan_only_web_boundary() {
    let mut p = Policy::example();
    p.management.networks = vec!["192.168.50.10/32".into()];
    let mut r = p.rules[0].clone();
    r.id = "broad-input".into();
    r.chain = "input".into();
    r.in_interface.clear();
    r.out_interface.clear();
    r.source.clear();
    p.rules.insert(0, r);
    let nft = policy::compile_nft(&p, &[], runtime::now()).unwrap();
    assert!(
        nft.find("protected:management-ingress").unwrap() < nft.find("manual:broad-input").unwrap()
    );
    assert!(
        nft.find("protected:management\"").unwrap()
            < nft.find("protected:management-source").unwrap()
    );
    assert!(
        nft.find("protected:management-source").unwrap() < nft.find("manual:broad-input").unwrap()
    );
    assert!(nft.find("protected:ssh-source").unwrap() < nft.find("manual:broad-input").unwrap());
}
#[test]
fn rename_rewrites_policy_references_and_preserves_manual_evaluation_order() {
    let (old, mut i, mut l) = addressed(2, false);
    let (obs, _) = network::observations(&old, &i, &l).unwrap();
    let (mut p, protected, _) =
        network::effective_policy(&Policy::example(), &old, None, &obs, &l, &[]).unwrap();
    let mut before = p.rules[0].clone();
    before.id = "manual-before".into();
    before.action = "drop".into();
    let mut after = before.clone();
    after.id = "manual-after".into();
    p.rules.insert(0, before);
    p.rules.push(after);
    p.raw.push(RawRule {
        id: "manual-raw".into(),
        family: "ip".into(),
        interface: "lan0".into(),
        source: String::new(),
        destination: String::new(),
        protocol: "any".into(),
        action: "drop".into(),
        enabled: false,
    });
    p.geo.scopes.push(aegis::geo::GeoScope {
        id: "lan-country-scope".into(),
        enabled: true,
        chain: aegis::geo::GeoChain::Forward,
        direction: aegis::geo::GeoDirection::Inbound,
        interfaces: vec!["lan0".into()],
    });
    p.granular_rules.push(aegis::granular_firewall::Rule {
        id: "lan-granular".into(),
        in_interfaces: vec!["lan0".into()],
        ..Default::default()
    });
    p.qos.links.push(
        serde_json::from_value(serde_json::json!({
            "interface":"lan0","direction":"egress","bandwidth_kbit":10000,"default_class":2,
            "classes":[{"id":2,"rate_kbit":10000,"ceil_kbit":10000}]
        }))
        .unwrap(),
    );
    p.advanced.ipv6.push(
        serde_json::from_value(serde_json::json!({
            "interface":"lan0","mode":"slaac","lease_seconds":43200,
            "ra_interval":200,"router_lifetime":1800,"dns_servers":[],"enabled":false
        }))
        .unwrap(),
    );
    p.advanced.dhcp_relay.push(
        serde_json::from_value(serde_json::json!({
            "interface":"lan0","local_address":"192.168.0.1","servers":["198.51.100.10"],
            "server_interface":"wan0","enabled":false
        }))
        .unwrap(),
    );
    p.advanced.wireguard.push(serde_json::from_value(serde_json::json!({
        "name":"wg-scope","zone":"vpn","private_key_id":"scope-key","listen_port":51820,
        "addresses":["10.77.0.1/24"],"mtu":1420,"peers":[{"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","allowed_ips":["10.77.0.2/32"]}],"enabled":true
    })).unwrap());
    p.ips.interfaces.push("wg-scope".into());
    p.ai.allowed_zones.push("vpn".into());
    let ids = p.rules.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
    let mut c = old.clone();
    c.interfaces[1].name = "office0".into();
    i[1].name = "office0".into();
    let mut lease = l.remove("lan0").unwrap();
    lease.interface = "office0".into();
    l.insert("office0".into(), lease);
    let (obs, _) = network::observations(&c, &i, &l).unwrap();
    let (updated, _, _) =
        network::effective_policy(&p, &c, Some(&old), &obs, &l, &protected).unwrap();
    assert_eq!(
        updated
            .rules
            .iter()
            .map(|r| r.id.clone())
            .collect::<Vec<_>>(),
        ids
    );
    assert!(updated.rules.iter().all(|r| r.in_interface == "office0"));
    assert_eq!(updated.raw[0].interface, "office0");
    assert_eq!(updated.management.interface, "office0");
    assert_eq!(updated.ips.interfaces, vec!["office0", "wg-scope"]);
    assert!(updated.ai.allowed_zones.contains(&"vpn".into()));
    assert_eq!(updated.geo.scopes[0].interfaces, vec!["office0"]);
    assert_eq!(updated.granular_rules[0].in_interfaces, vec!["office0"]);
    assert_eq!(updated.qos.links[0].interface, "office0");
    assert_eq!(updated.advanced.ipv6[0].interface, "office0");
    assert_eq!(updated.advanced.dhcp_relay[0].interface, "office0");
    assert_eq!(updated.advanced.dhcp_relay[0].server_interface, "wan0");
}
#[test]
fn learned_wan_lan_overlap_preserves_lan_and_disables_forwarding() {
    let (c, mut i, mut l) = addressed(2, true);
    i[0].addresses = vec!["192.168.7.9/24".into()];
    l.get_mut("wan0").unwrap().address = i[0].addresses[0].clone();
    let (obs, warnings) = network::observations(&c, &i, &l).unwrap();
    assert_eq!(warnings.len(), 1);
    assert_eq!(
        obs.iter().find(|o| o.name == "wan0").unwrap().source,
        "conflict"
    );
    let (p, _, forwarding) =
        network::effective_policy(&Policy::example(), &c, None, &obs, &l, &[]).unwrap();
    assert!(!forwarding);
    assert_eq!(p.management.interface, "lan0");
    assert!(p.interfaces[0].addresses.is_empty());
}
#[test]
fn lease_json_cannot_forge_addresses_or_enable_a_server_on_a_dynamic_lan() {
    let (c, i, mut l) = addressed(1, true);
    l.get_mut("lan0").unwrap().address = "203.0.113.5/24".into();
    let (obs, _) = network::observations(&c, &i, &l).unwrap();
    assert_eq!(obs[0].source, "unassigned");
    let (p, _, _) = network::effective_policy(&Policy::example(), &c, None, &obs, &l, &[]).unwrap();
    assert!(p.dhcp.is_empty());
    assert_eq!(p.interfaces[0].addresses, vec!["192.168.7.45/24"]);
}
#[test]
fn invalid_names_modes_ids_overlaps_and_management_lockout_are_rejected() {
    let base = NetworkConfig::defaults(&hardware(2));
    for name in [
        "lo",
        "-bad",
        ".bad",
        "agtmp1",
        "agx026252bf6b09",
        "bad name",
        "eth0;reboot",
        "abcdefghijklmnop",
    ] {
        let mut c = base.clone();
        c.interfaces[1].name = name.into();
        assert!(c.validate().is_err(), "{name}");
    }
    let mut c = base.clone();
    c.interfaces[1].enabled = false;
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.interfaces[1].id = "52:54:00:00:00:99".into();
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.interfaces[0].ipv4_mode = "static".into();
    c.interfaces[0].addresses = vec!["192.168.0.4/24".into()];
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.interfaces[1].ipv4_mode = "dhcp".into();
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.interfaces[1].fallback_address = Some("0.0.0.0/0".into());
    assert!(c.validate().is_err());
    let mut c = base.clone();
    c.management.interfaces.clear();
    assert!(c.validate().is_err());
}
#[test]
fn network_revision_confirmation_and_rollback_are_separate_from_policy_confirmations() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let view = rt.network_status().unwrap();
    let mut c: NetworkConfig = serde_json::from_value(view["config"].clone()).unwrap();
    c.interfaces[1].name = "office0".into();
    let staged = rt.stage_network(c.clone(), 1).unwrap();
    assert!(rt.stage_network(c, 1).is_err());
    assert!(rt.replace_policy(rt.snapshot().unwrap().policy, 1).is_err());
    assert!(rt.confirm_network("wrong").is_err());
    rt.confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let mut c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    c.interfaces[1].name = "badlater".into();
    rt.stage_network(c, 2).unwrap();
    rt.rollback_network().unwrap();
    let view = rt.network_status().unwrap();
    assert_eq!(view["config"]["interfaces"][1]["name"], "office0");
    assert!(view["pending"].is_null());
    assert_eq!(view["config"]["revision"], 4);
}
#[test]
fn expired_and_rebooted_candidates_cannot_be_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let stage = rt.stage_network(c, 1).unwrap();
    let path = dir.path().join("network.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&storage::read_bounded(&path, 262144).unwrap()).unwrap();
    state["pending"]["boot_id"] = "different-boot".into();
    storage::atomic_json(&path, &state).unwrap();
    assert_eq!(network::pending_action(dir.path()).unwrap(), "rollback");
    assert!(rt
        .confirm_network(stage["commit_id"].as_str().unwrap())
        .is_err());
    rt.tick(runtime::now()).unwrap();
    assert!(rt.network_status().unwrap()["pending"].is_null());
}

#[test]
fn confirmation_starts_once_after_services_and_never_renews_an_expired_window() {
    let dir = tempfile::tempdir().unwrap();
    let policy = Policy::example();
    let view = network::view(dir.path(), &policy, false).unwrap();
    let config: NetworkConfig = serde_json::from_value(view["config"].clone()).unwrap();
    let staged = network::stage(dir.path(), &policy, config, 1, false).unwrap();
    let path = dir.path().join("network.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["pending"]["phase"] = serde_json::json!("services_starting");
    value["pending"]["deadline"] = serde_json::json!(runtime::now() + 20);
    storage::atomic_json(&path, &value).unwrap();
    assert!(network::confirm(dir.path(), staged["commit_id"].as_str().unwrap()).is_err());
    let before = runtime::now();
    let receipt = network::mark_ready(dir.path()).unwrap().unwrap();
    assert_eq!(receipt["phase"], "applied");
    assert!(receipt["deadline"].as_u64().unwrap() >= before + network::CONFIRM_SECONDS);
    let ready = std::fs::read(&path).unwrap();
    assert!(network::mark_ready(dir.path()).unwrap().is_none());
    assert_eq!(std::fs::read(&path).unwrap(), ready);
    value = serde_json::from_slice(&ready).unwrap();
    value["pending"]["deadline"] = serde_json::json!(1);
    storage::atomic_json(&path, &value).unwrap();
    assert!(network::mark_ready(dir.path()).is_err());
    assert_eq!(network::pending_action(dir.path()).unwrap(), "rollback");
    value["pending"]["phase"] = serde_json::json!("services_starting");
    storage::atomic_json(&path, &value).unwrap();
    assert!(network::mark_ready(dir.path()).is_err());
    assert!(network::confirm(dir.path(), staged["commit_id"].as_str().unwrap()).is_err());
}
#[test]
fn zero_nic_configuration_is_valid_for_local_recovery() {
    let c = NetworkConfig::defaults(&[]);
    c.validate().unwrap();
    let (p, _, forward) =
        network::effective_policy(&Policy::example(), &c, None, &[], &BTreeMap::new(), &[])
            .unwrap();
    assert!(!forward);
    assert!(!p.dns.enabled);
    assert!(p.dhcp.is_empty());
    assert!(p.rules.is_empty());
}

#[test]
fn saved_legacy_roles_and_static_addresses_survive_upgrade_without_shell_evaluation() {
    let inv = hardware(3);
    let mut p = Policy::example();
    p.management.https_port = 9443;
    let records = format!("WAN_MAC={}\nLAN_MAC={}\n", inv[1].mac, inv[0].mac);
    let c = network::migrate_legacy(&p, &inv, &records).unwrap();
    let lan = c.interfaces.iter().find(|i| i.id == inv[0].id).unwrap();
    assert_eq!(lan.name, "lan0");
    assert_eq!(lan.ipv4_mode, "static");
    assert_eq!(
        lan.addresses,
        p.interfaces
            .iter()
            .find(|i| i.name == "lan0")
            .unwrap()
            .addresses
    );
    assert_eq!(c.management.interfaces, vec![inv[0].id.clone()]);
    assert_eq!(c.management.https_port, 9443);
    assert!(!c.interfaces[2].enabled);
    assert!(network::migrate_legacy(&p, &inv, &format!("{records}PATH=/tmp\n")).is_err());
    assert!(
        network::migrate_legacy(&p, &inv, "WAN_MAC=$(reboot)\nLAN_MAC=52:54:00:00:00:02\n")
            .is_err()
    );
}

#[test]
fn network_rollback_snapshot_retains_a_large_valid_manual_policy() {
    let dir = tempfile::tempdir().unwrap();
    let mut policy = Policy::example();
    let original = policy.rules[0].clone();
    policy.rules = (0..1024)
        .map(|index| {
            let mut r = original.clone();
            r.id = format!("operator-rule-{index}");
            r.name = format!("Preserved operator rule {index}");
            r
        })
        .collect();
    policy.validate().unwrap();
    let v = network::view(dir.path(), &policy, false).unwrap();
    let mut c: NetworkConfig = serde_json::from_value(v["config"].clone()).unwrap();
    c.interfaces[1].name = "office0".into();
    network::stage(dir.path(), &policy, c, 1, false).unwrap();
    assert!(
        std::fs::metadata(dir.path().join("network.json"))
            .unwrap()
            .len()
            > 256 * 1024
    );
    assert!(network::has_pending(dir.path()).unwrap());
    network::request_rollback(dir.path()).unwrap();
    network::rollback_lab(dir.path()).unwrap();
    assert_eq!(
        network::view(dir.path(), &policy, false).unwrap()["config"]["interfaces"][1]["name"],
        "lan0"
    );
}

#[test]
fn configured_dmz_dhcp_is_honored_without_an_automatic_dmz_wan_allow() {
    let (mut c, mut inv, leases) = addressed(3, false);
    let dmz = &mut c.interfaces[2];
    dmz.enabled = true;
    dmz.ipv4_mode = "static".into();
    dmz.addresses = vec!["172.16.5.1/24".into()];
    dmz.dhcp_server = true;
    inv[2].addresses = dmz.addresses.clone();
    c.validate().unwrap();
    let (obs, _) = network::observations(&c, &inv, &leases).unwrap();
    let (p, _, _) =
        network::effective_policy(&Policy::example(), &c, None, &obs, &leases, &[]).unwrap();
    assert!(p.dns.listen_interfaces.contains(&"nic2".into()));
    assert!(p
        .dhcp
        .iter()
        .any(|d| d.interface == "nic2" && d.gateway == "172.16.5.1"));
    assert!(p.rules.iter().all(|r| r.in_interface != "nic2"));
}

#[test]
fn reserved_ipv4_and_ipv6_only_management_are_rejected_before_a_restart() {
    let base = NetworkConfig::defaults(&hardware(1));
    for address in [
        "0.1.2.3/24",
        "127.0.0.2/8",
        "169.254.1.2/16",
        "224.1.2.3/24",
        "240.1.2.3/24",
        "192.168.0.0/24",
        "192.168.0.255/24",
    ] {
        let mut c = base.clone();
        c.interfaces[0].fallback_address = Some(address.into());
        assert!(c.validate().is_err(), "{address}");
    }
    let mut c = base;
    c.interfaces[0].ipv4_mode = "static".into();
    c.interfaces[0].fallback_address = None;
    c.interfaces[0].addresses = vec!["2001:db8::1/64".into()];
    assert!(c.validate().is_err());
}

#[test]
fn audit_failure_prevents_a_new_stage_but_does_not_prevent_truthful_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let original = rt.network_status().unwrap();
    let mut config: NetworkConfig = serde_json::from_value(original["config"].clone()).unwrap();
    config.interfaces[1].name = "office0".into();
    let staged = rt.stage_network(config.clone(), 1).unwrap();
    assert_eq!(staged["audit_recorded"], true);
    let audit = dir.path().join("audit.jsonl");
    std::fs::rename(&audit, dir.path().join("audit-preserved.jsonl")).unwrap();
    std::fs::create_dir(&audit).unwrap();
    assert!(rt
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .is_err());
    assert!(rt.status().unwrap()["mutation_blocked"].as_bool().unwrap());
    assert!(!rt.network_status().unwrap()["pending"].is_null());
    let recovered = rt.rollback_network().unwrap();
    assert_eq!(recovered["rollback_requested"], true);
    assert_eq!(recovered["audit_recorded"], false);
    assert!(recovered["warning"].as_str().unwrap().contains("saved"));
    let after = rt.network_status().unwrap();
    assert!(after["pending"].is_null());
    assert_eq!(after["config"]["interfaces"][1]["name"], "lan0");
    assert!(rt
        .stage_network(config, after["config"]["revision"].as_u64().unwrap())
        .is_err());
}
