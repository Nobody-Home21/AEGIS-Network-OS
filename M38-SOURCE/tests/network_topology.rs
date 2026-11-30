use aegis::{
    network::{self, InventoryInterface, NetworkConfig, NetworkInterface},
    policy::{DhcpReservation, Policy},
    runtime::Runtime,
};

fn hardware(count: usize) -> Vec<InventoryInterface> {
    (0..count)
        .map(|index| {
            let mac = format!("52:54:00:12:34:{:02x}", index + 1);
            InventoryInterface {
                id: mac.clone(),
                mac,
                name: format!("eth{index}"),
                ifindex: index as u32 + 2,
                device_path: format!("/devices/pci/{index}"),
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

fn add_vlan(config: &mut NetworkConfig, parent: &str, id: &str, tag: u16) -> String {
    let mut vlan = config
        .interfaces
        .iter()
        .find(|i| i.id == parent)
        .unwrap()
        .clone();
    vlan.id = format!("vlan-{id}");
    vlan.mac.clear();
    vlan.kind = "vlan".into();
    vlan.name = format!("vlan{tag}");
    vlan.parent = Some(parent.into());
    vlan.vlan_id = Some(tag);
    vlan.members.clear();
    vlan.stp = true;
    vlan.ipv4_mode = "disabled".into();
    vlan.addresses.clear();
    vlan.fallback_address = None;
    vlan.dhcp_server = false;
    let id = vlan.id.clone();
    config.interfaces.push(vlan);
    id
}

fn bridge_lan(config: &mut NetworkConfig) -> String {
    let source = config
        .interfaces
        .iter_mut()
        .find(|i| i.role == "lan" && i.ipv4_mode != "disabled")
        .unwrap();
    let mut bridge = source.clone();
    bridge.id = "bridge-office".into();
    bridge.mac.clear();
    bridge.kind = "bridge".into();
    bridge.name = "br-office".into();
    bridge.members = vec![source.id.clone()];
    source.ipv4_mode = "disabled".into();
    source.addresses.clear();
    source.fallback_address = None;
    source.dhcp_server = false;
    for id in &mut config.management.interfaces {
        if *id == source.id {
            *id = bridge.id.clone();
        }
    }
    let id = bridge.id.clone();
    config.interfaces.push(bridge);
    id
}

fn port_mut<'a>(config: &'a mut NetworkConfig, id: &str) -> &'a mut NetworkInterface {
    config.interfaces.iter_mut().find(|i| i.id == id).unwrap()
}

#[test]
fn old_physical_state_roundtrips_without_new_fields_and_defaults_remain_identical() {
    let original = NetworkConfig::defaults(&hardware(2));
    let encoded = serde_json::to_value(&original).unwrap();
    for port in encoded["interfaces"].as_array().unwrap() {
        for field in ["kind", "parent", "vlan_id", "members", "stp"] {
            assert!(
                port.get(field).is_none(),
                "physical defaults must omit {field}"
            );
        }
    }
    let decoded: NetworkConfig = serde_json::from_value(encoded).unwrap();
    assert_eq!(original, decoded);
    assert_eq!(decoded.interfaces[0].role, "wan");
    assert_eq!(
        decoded.interfaces[1].fallback_address.as_deref(),
        Some("192.168.0.1/24")
    );
}

#[test]
fn tagged_management_follows_stable_parent_identity_after_renaming() {
    let inv = hardware(1);
    let mut config = NetworkConfig::defaults(&inv);
    let parent = config.interfaces[0].id.clone();
    let id = add_vlan(&mut config, &parent, "management", 20);
    config.interfaces[0].name = "trunk0".into();
    let vlan = port_mut(&mut config, &id);
    vlan.ipv4_mode = "static".into();
    vlan.addresses = vec!["192.168.20.1/24".into()];
    config.management.interfaces = vec![id.clone()];
    config.validate().unwrap();
    network::validate_restore_inventory(&config, &inv).unwrap();
    assert!(network::validate_restore_inventory(&config, &[]).is_err());
    let plan = network::link_commands(&config, &inv).unwrap();
    let add = &plan[0];
    assert!(add.windows(2).any(|s| s == ["link", "trunk0"]));
    assert!(add.windows(2).any(|s| s == ["id", "20"]));
    assert!(add.windows(2).any(|s| s == ["protocol", "802.1Q"]));
    assert!(!add.contains(&"alias".into()));
    assert!(plan.iter().any(|command| command
        .windows(2)
        .any(|s| s == ["alias", "aegis-managed:vlan-management"])));
    assert!(add.contains(&network::logical_mac(&id)));
    assert_eq!(
        port_mut(&mut config, &id).parent.as_deref(),
        Some(parent.as_str())
    );
}

#[test]
fn duplicate_tags_qinq_invalid_ids_mtu_and_shell_tokens_are_rejected() {
    let mut config = NetworkConfig::defaults(&hardware(1));
    let parent = config.interfaces[0].id.clone();
    let first = add_vlan(&mut config, &parent, "first", 20);
    config.validate().unwrap();
    let mut duplicate = config.clone();
    let second = add_vlan(&mut duplicate, &parent, "second", 20);
    port_mut(&mut duplicate, &second).name = "guest20".into();
    assert!(duplicate.validate().is_err());
    for tag in [0, 4095, 65535] {
        let mut invalid = config.clone();
        port_mut(&mut invalid, &first).vlan_id = Some(tag);
        assert!(invalid.validate().is_err());
    }
    let mut nested = config.clone();
    add_vlan(&mut nested, &first, "nested", 30);
    assert!(nested.validate().is_err());
    for (field, value) in [
        ("name", "lan;reboot"),
        ("id", "vlan-$(id)"),
        ("mac", "52:54:00:12:34:09"),
    ] {
        let mut invalid = config.clone();
        let vlan = port_mut(&mut invalid, &first);
        match field {
            "name" => vlan.name = value.into(),
            "id" => vlan.id = value.into(),
            _ => vlan.mac = value.into(),
        }
        assert!(network::link_commands(&invalid, &hardware(1)).is_err());
    }
    let mut jumbo = config;
    port_mut(&mut jumbo, &first).mtu = 9000;
    assert!(jumbo.validate().is_err());
}

#[test]
fn bridge_requires_single_l3_owner_same_zone_unique_members_and_acyclic_dependencies() {
    let mut config = NetworkConfig::defaults(&hardware(3));
    let bridge = bridge_lan(&mut config);
    config.validate().unwrap();
    let member = config.interfaces[1].id.clone();
    let mut duplicate = config.clone();
    port_mut(&mut duplicate, &bridge)
        .members
        .push(member.clone());
    assert!(duplicate.validate().is_err());
    let mut addressed_member = config.clone();
    port_mut(&mut addressed_member, &member).ipv4_mode = "dhcp".into();
    assert!(addressed_member.validate().is_err());
    let mut mixed = config.clone();
    let wan = mixed.interfaces[0].id.clone();
    port_mut(&mut mixed, &wan).ipv4_mode = "disabled".into();
    port_mut(&mut mixed, &bridge).members.push(wan);
    assert!(mixed.validate().is_err());
    let mut jumbo = config.clone();
    port_mut(&mut jumbo, &bridge).mtu = 9000;
    assert!(jumbo.validate().is_err());
    let mut cyclic = config.clone();
    let vlan = add_vlan(&mut cyclic, &bridge, "cycle", 50);
    port_mut(&mut cyclic, &bridge).members.push(vlan);
    assert!(cyclic.dependency_order().is_err());
    let mut wrong_parent = config;
    add_vlan(&mut wrong_parent, &member, "enslaved", 60);
    assert!(wrong_parent.validate().is_err());
}

#[test]
fn bridge_can_restore_with_one_surviving_member_but_not_without_a_hardware_path() {
    let inv = hardware(3);
    let mut config = NetworkConfig::defaults(&inv);
    let bridge = bridge_lan(&mut config);
    config.interfaces[2].enabled = true;
    config.interfaces[2].role = "lan".into();
    let other = config.interfaces[2].id.clone();
    port_mut(&mut config, &bridge).members.push(other);
    config.validate().unwrap();
    network::validate_restore_inventory(&config, &[inv[2].clone()]).unwrap();
    assert!(network::validate_restore_inventory(&config, &[inv[0].clone()]).is_err());
}

#[test]
fn creation_orders_vlan_bridge_dependencies_and_sets_actual_stp_clock_units() {
    let inv = hardware(2);
    let mut config = NetworkConfig::defaults(&inv);
    let bridge = bridge_lan(&mut config);
    add_vlan(&mut config, &bridge, "upstream", 20);
    let commands = network::link_commands(&config, &inv).unwrap();
    let joined = commands.iter().map(|c| c.join(" ")).collect::<Vec<_>>();
    assert!(
        joined[0].contains("type bridge forward_delay 400 hello_time 100 max_age 600 stp_state 1")
    );
    let first_member = joined
        .iter()
        .position(|s| s.ends_with("dev lan0 master br-office"))
        .unwrap();
    let last_rename = joined
        .iter()
        .rposition(|s| s.starts_with("link set dev agx") && s.contains(" name "))
        .unwrap();
    assert!(first_member > last_rename);
    let bridge_temporary = format!("agx{}", network::logical_mac(&bridge).replace(':', ""));
    assert!(joined
        .iter()
        .any(|s| s.starts_with(&format!("link add link {bridge_temporary} name "))));
    assert!(
        joined.iter().position(|s| s.contains("type vlan")).unwrap()
            > joined
                .iter()
                .position(|s| s.contains("type bridge"))
                .unwrap()
    );
    let mut vlan_member = NetworkConfig::defaults(&inv);
    let parent = vlan_member.interfaces[1].id.clone();
    let vlan = add_vlan(&mut vlan_member, &parent, "member", 30);
    let mut new_bridge = vlan_member.interfaces.last().unwrap().clone();
    new_bridge.id = "bridge-tagged".into();
    new_bridge.kind = "bridge".into();
    new_bridge.name = "br-tagged".into();
    new_bridge.parent = None;
    new_bridge.vlan_id = None;
    new_bridge.members = vec![vlan];
    vlan_member.interfaces.push(new_bridge);
    let commands = network::link_commands(&vlan_member, &inv).unwrap();
    let joined = commands.iter().map(|c| c.join(" ")).collect::<Vec<_>>();
    assert!(
        joined.iter().position(|s| s.contains("type vlan")).unwrap()
            < joined
                .iter()
                .position(|s| s.contains("type bridge"))
                .unwrap()
    );
}

#[test]
fn physical_id_is_immutable_while_logical_creation_confirmation_and_rollback_are_guarded() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let mut config: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let original = config.clone();
    let bridge = bridge_lan(&mut config);
    let staged = rt.stage_network(config, original.revision).unwrap();
    let policy = rt.snapshot().unwrap().policy;
    assert_eq!(policy.management.interface, "br-office");
    assert!(policy.interfaces.iter().any(|i| i.name == "br-office"));
    let status = rt.network_status().unwrap();
    assert_eq!(status["config"]["management"]["interfaces"][0], bridge);
    assert!(rt.confirm_network("wrong").is_err());
    assert!(!staged["commit_id"].as_str().unwrap().is_empty());
    rt.rollback_network().unwrap();
    let restored = rt.network_status().unwrap();
    assert_eq!(
        restored["config"]["interfaces"].as_array().unwrap().len(),
        2
    );
    assert_eq!(rt.snapshot().unwrap().policy.management.interface, "lan0");
    let mut changed: NetworkConfig = serde_json::from_value(restored["config"].clone()).unwrap();
    changed.interfaces[0].id = "52:54:00:11:22:33".into();
    changed.interfaces[0].mac = changed.interfaces[0].id.clone();
    assert!(rt.stage_network(changed.clone(), changed.revision).is_err());
}

#[test]
fn exact_bridge_transfer_preserves_manual_dns_custom_pool_reservations_and_rules() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let mut policy = rt.snapshot().unwrap().policy;
    let original = policy.revision;
    policy.rules[0].id = "manual-office-route".into();
    policy.rules[0].source = "192.168.0.0/24".into();
    policy
        .interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .addresses = vec!["192.168.0.1/24".into()];
    policy.dns.listen_mode = "manual".into();
    policy.dns.upstream_mode = "manual".into();
    policy.dns.upstream_servers = vec!["8.8.4.4".into()];
    policy.dhcp[0].start = "192.168.0.50".into();
    policy.dhcp[0].end = "192.168.0.60".into();
    policy.dhcp[0].gateway = "192.168.0.1".into();
    policy.dhcp[0].dns_servers = vec!["192.168.0.1".into()];
    policy.dhcp_reservations.push(DhcpReservation {
        interface: "lan0".into(),
        mac: "52:54:00:aa:bb:cc".into(),
        address: "192.168.0.55".into(),
        hostname: "printer".into(),
    });
    let replaced = rt.replace_policy(policy, original).unwrap();
    rt.confirm(replaced["commit_id"].as_str().unwrap()).unwrap();
    let mut config: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let revision = config.revision;
    bridge_lan(&mut config);
    let staged = rt.stage_network(config, revision).unwrap();
    let p = rt.snapshot().unwrap().policy;
    assert_eq!(p.dns.listen_interfaces, ["br-office"]);
    assert_eq!(p.dns.upstream_servers, ["8.8.4.4"]);
    assert_eq!(p.dhcp[0].interface, "br-office");
    assert_eq!(p.dhcp[0].start, "192.168.0.50");
    assert_eq!(p.dhcp_reservations[0].interface, "br-office");
    assert_eq!(
        p.rules
            .iter()
            .find(|r| r.id == "manual-office-route")
            .unwrap()
            .in_interface,
        "br-office"
    );
    assert_eq!(p.ips.interfaces, ["br-office"]);
    rt.confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let mut next: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let bridge = next
        .interfaces
        .iter()
        .find(|i| i.kind == "bridge")
        .unwrap()
        .clone();
    let physical = port_mut(&mut next, &bridge.members[0]);
    physical.ipv4_mode = bridge.ipv4_mode.clone();
    physical.addresses = bridge.addresses.clone();
    physical.fallback_address = bridge.fallback_address.clone();
    physical.dhcp_server = bridge.dhcp_server;
    next.management.interfaces = bridge.members.clone();
    next.interfaces.retain(|i| i.id != bridge.id);
    let staged = rt.stage_network(next.clone(), next.revision).unwrap();
    assert_eq!(
        rt.snapshot().unwrap().policy.dhcp_reservations[0].interface,
        "lan0"
    );
    rt.confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
}

#[test]
fn nonmatching_bridge_address_transfer_is_rejected_before_staging_or_policy_loss() {
    let dir = tempfile::tempdir().unwrap();
    let policy = Policy::example();
    let view = network::view(dir.path(), &policy, false).unwrap();
    let mut config: NetworkConfig = serde_json::from_value(view["config"].clone()).unwrap();
    let bridge = bridge_lan(&mut config);
    port_mut(&mut config, &bridge).fallback_address = Some("192.168.8.1/24".into());
    assert!(network::stage(dir.path(), &policy, config, 1, false).is_err());
    assert!(network::view(dir.path(), &policy, false).unwrap()["pending"].is_null());
}

#[test]
fn disabled_links_and_missing_parents_do_not_produce_stray_link_commands() {
    let inv = hardware(2);
    let mut config = NetworkConfig::defaults(&inv);
    let parent = config.interfaces[0].id.clone();
    let vlan = add_vlan(&mut config, &parent, "offline", 70);
    port_mut(&mut config, &vlan).enabled = false;
    let commands = network::link_commands(&config, &inv).unwrap();
    assert_eq!(commands.last().unwrap().last().unwrap(), "down");
    assert!(network::link_commands(&config, &[inv[1].clone()])
        .unwrap()
        .is_empty());
}

#[test]
fn custom_dhcp_scope_survives_lease_acquisition_restart_and_fallback_but_explicit_disable_wins() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let config: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let first = rt.stage_network(config.clone(), config.revision).unwrap();
    rt.confirm_network(first["commit_id"].as_str().unwrap())
        .unwrap();
    let mut p = rt.snapshot().unwrap().policy;
    p.dhcp[0].start = "192.168.0.40".into();
    p.dhcp[0].end = "192.168.0.59".into();
    p.dhcp[0].lease_seconds = 7200;
    let custom = p.dhcp[0].clone();
    let staged = rt
        .configure_services(p.dns.clone(), p.dhcp, p.dhcp_reservations, p.revision)
        .unwrap();
    rt.confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        rt.network_status().unwrap()["retained_dhcp"][0]["pool"]["start"],
        custom.start
    );

    // Simulate the policy observation that an appliance installs after obtaining
    // an upstream lease. Saved interface configuration remains DHCP-fallback.
    let mut leased = rt.snapshot().unwrap().policy;
    let lan = leased
        .interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap();
    lan.dhcp_client = true;
    lan.addresses = vec!["192.168.77.10/24".into()];
    leased.dhcp.clear();
    let replaced = rt.replace_policy(leased.clone(), leased.revision).unwrap();
    rt.confirm(replaced["commit_id"].as_str().unwrap()).unwrap();
    let c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let staged = rt.stage_network(c.clone(), c.revision).unwrap();
    assert!(rt.snapshot().unwrap().policy.dhcp.is_empty());
    rt.confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let retained = rt.network_status().unwrap();
    assert_eq!(retained["retained_dhcp"][0]["active"], false);
    assert_eq!(retained["retained_dhcp"][0]["pool"]["start"], custom.start);
    drop(rt);

    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let mut falling_back = rt.snapshot().unwrap().policy;
    let lan = falling_back
        .interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap();
    lan.dhcp_client = false;
    lan.addresses = vec!["192.168.0.1/24".into()];
    let replaced = rt
        .replace_policy(falling_back.clone(), falling_back.revision)
        .unwrap();
    rt.confirm(replaced["commit_id"].as_str().unwrap()).unwrap();
    let c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let staged = rt.stage_network(c.clone(), c.revision).unwrap();
    assert_eq!(rt.snapshot().unwrap().policy.dhcp, vec![custom.clone()]);
    rt.confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();

    // Rollback restores the cache too; a subsequently confirmed deletion clears
    // both the server preference and retained custom scope across another open.
    let p = rt.snapshot().unwrap().policy;
    rt.configure_services(p.dns, vec![], p.dhcp_reservations, p.revision)
        .unwrap();
    assert!(rt.network_status().unwrap()["retained_dhcp"]
        .as_array()
        .unwrap()
        .is_empty());
    rt.rollback_network().unwrap();
    assert_eq!(rt.snapshot().unwrap().policy.dhcp, vec![custom]);
    assert_eq!(
        rt.network_status().unwrap()["retained_dhcp"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let p = rt.snapshot().unwrap().policy;
    let removed = rt
        .configure_services(p.dns, vec![], p.dhcp_reservations, p.revision)
        .unwrap();
    rt.confirm_network(removed["commit_id"].as_str().unwrap())
        .unwrap();
    drop(rt);
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let c: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    assert!(
        !c.interfaces
            .iter()
            .find(|i| i.name == "lan0")
            .unwrap()
            .dhcp_server
    );
    let staged = rt.stage_network(c.clone(), c.revision).unwrap();
    assert!(rt.snapshot().unwrap().policy.dhcp.is_empty());
    assert!(rt.network_status().unwrap()["retained_dhcp"]
        .as_array()
        .unwrap()
        .is_empty());
    rt.confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
}

#[test]
fn generated_rule_controls_and_order_survive_a_bridge_identity_transfer() {
    let mut inv = hardware(2);
    let old = NetworkConfig::defaults(&inv);
    inv[0].name = "wan0".into();
    inv[0].addresses = vec!["10.0.2.15/24".into()];
    inv[1].name = "lan0".into();
    inv[1].addresses = vec!["192.168.0.1/24".into()];
    let leases = std::collections::BTreeMap::from([(
        "lan0".into(),
        network::Lease {
            interface: "lan0".into(),
            address: "192.168.0.1/24".into(),
            router: String::new(),
            dns: vec![],
            source: "fallback".into(),
        },
    )]);
    let (observed, _) = network::observations(&old, &inv, &leases).unwrap();
    let (mut policy, protected, _) =
        network::effective_policy(&Policy::example(), &old, None, &observed, &leases, &[]).unwrap();
    let mut before = policy.rules[0].clone();
    before.id = "before-generated".into();
    before.action = "drop".into();
    let mut after = before.clone();
    after.id = "after-generated".into();
    policy.rules[0].enabled = false;
    policy.rules[0].log = true;
    policy.rules.insert(0, before);
    policy.rules.push(after);
    policy.nat[0].enabled = false;
    let mut next = old.clone();
    let bridge = bridge_lan(&mut next);
    inv[1].addresses.clear();
    inv[1].master = Some("br-office".into());
    let mut live_bridge = inv[1].clone();
    live_bridge.id = bridge.clone();
    live_bridge.name = "br-office".into();
    live_bridge.kind = "bridge".into();
    live_bridge.mac = network::logical_mac(&bridge);
    live_bridge.master = None;
    live_bridge.ifindex = 5;
    live_bridge.addresses = vec!["192.168.0.1/24".into()];
    inv.push(live_bridge);
    let leases = std::collections::BTreeMap::from([(
        "br-office".into(),
        network::Lease {
            interface: "br-office".into(),
            address: "192.168.0.1/24".into(),
            router: String::new(),
            dns: vec![],
            source: "fallback".into(),
        },
    )]);
    let (observed, _) = network::observations(&next, &inv, &leases).unwrap();
    let (changed, _, _) =
        network::effective_policy(&policy, &next, Some(&old), &observed, &leases, &protected)
            .unwrap();
    assert_eq!(changed.rules[0].id, "before-generated");
    assert_eq!(changed.rules[2].id, "after-generated");
    assert!(changed.rules[1]
        .id
        .contains(&network::logical_mac(&bridge).replace(':', "")));
    assert!(!changed.rules[1].enabled);
    assert!(changed.rules[1].log);
    assert_eq!(changed.rules[1].in_interface, "br-office");
    assert!(!changed.nat[0].enabled);
}

#[test]
fn wan_spoof_uses_a_separate_optional_wire_mac_and_validates_it() {
    let mut cfg = NetworkConfig::defaults(&hardware(2));
    let original_id = cfg.interfaces[0].id.clone();
    let original_mac = cfg.interfaces[0].mac.clone();
    cfg.interfaces[0].mac_override = Some("02:aa:bb:cc:dd:ee".into());
    cfg.validate().expect("WAN spoof must retain the permanent NIC identity");
    let encoded = serde_json::to_value(&cfg).unwrap();
    let roundtrip: NetworkConfig = serde_json::from_value(encoded).unwrap();
    assert_eq!(roundtrip.interfaces[0].id, original_id);
    assert_eq!(roundtrip.interfaces[0].mac, original_mac);
    assert_eq!(roundtrip.interfaces[0].mac_override.as_deref(), Some("02:aa:bb:cc:dd:ee"));
    cfg.interfaces[0].role = "lan".into();
    assert!(cfg.validate().is_err(), "spoof on a LAN is not authorized");
    cfg.interfaces[0].role = "wan".into();
    cfg.interfaces[0].mac_override = Some("ff:ff:ff:ff:ff:ff".into());
    assert!(cfg.validate().is_err(), "multicast/broadcast MAC must be rejected");
    let duplicate_mac = cfg.interfaces[1].mac.clone();
    cfg.interfaces[0].mac_override = Some(duplicate_mac);
    assert!(cfg.validate().is_err(), "MAC override must not duplicate another NIC");
}
