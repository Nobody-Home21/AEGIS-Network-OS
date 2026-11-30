use aegis::{
    network::{
        self, BridgeVlanConfig, BridgeVlanPort, BridgeVlanRouter, InventoryInterface,
        NetworkConfig, StaticRoute,
    },
    runtime::Runtime,
};

fn hardware(count: usize) -> Vec<InventoryInterface> {
    (0..count)
        .map(|n| {
            let mac = format!("52:54:00:12:34:{:02x}", n + 1);
            InventoryInterface {
                id: mac.clone(),
                mac,
                name: format!("eth{n}"),
                ifindex: n as u32 + 2,
                device_path: format!("/devices/pci/{n}"),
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

fn route(id: &str) -> StaticRoute {
    StaticRoute {
        id: "office".into(),
        enabled: true,
        destination: "198.51.100.0/24".into(),
        interface_id: Some(id.into()),
        gateway: Some("192.0.2.2".into()),
        metric: 73,
        kind: "unicast".into(),
        onlink: false,
    }
}

fn routed() -> NetworkConfig {
    let mut config = NetworkConfig::defaults(&hardware(2));
    let wan = &mut config.interfaces[0];
    wan.ipv4_mode = "static".into();
    wan.addresses = vec!["192.0.2.1/24".into(), "2001:db8:2::1/64".into()];
    config.routes.push(route(&wan.id));
    config
}

fn filtered() -> (NetworkConfig, Vec<InventoryInterface>) {
    let inv = hardware(3);
    let mut config = NetworkConfig::defaults(&inv);
    let mut bridge = config.interfaces[1].clone();
    bridge.id = "bridge-office".into();
    bridge.kind = "bridge".into();
    bridge.mac.clear();
    bridge.name = "br-office".into();
    bridge.members = vec![
        config.interfaces[1].id.clone(),
        config.interfaces[2].id.clone(),
    ];
    bridge.bridge_vlan = Some(BridgeVlanConfig {
        ports: vec![
            BridgeVlanPort {
                interface_id: bridge.members[0].clone(),
                mode: "access".into(),
                pvid: Some(10),
                tagged: vec![],
            },
            BridgeVlanPort {
                interface_id: bridge.members[1].clone(),
                mode: "trunk".into(),
                pvid: None,
                tagged: vec![10, 20],
            },
        ],
        router: BridgeVlanRouter {
            pvid: Some(10),
            tagged: vec![20],
        },
    });
    for member in &mut config.interfaces[1..] {
        member.enabled = true;
        member.role = "lan".into();
        member.ipv4_mode = "disabled".into();
        member.addresses.clear();
        member.fallback_address = None;
        member.dhcp_server = false;
    }
    config.management.interfaces = vec![bridge.id.clone()];
    config.interfaces.push(bridge);
    (config, inv)
}

#[test]
fn physical_defaults_omit_new_routes_and_vlan_fields_and_keep_old_deserialization() {
    let config = NetworkConfig::defaults(&hardware(2));
    let json = serde_json::to_value(&config).unwrap();
    assert!(json.get("routes").is_none());
    assert!(json["interfaces"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v.get("bridge_vlan").is_none()));
    assert_eq!(
        serde_json::from_value::<NetworkConfig>(json).unwrap(),
        config
    );
}

#[test]
fn static_routes_require_canonical_prefixes_bounded_metrics_and_compatible_gateways() {
    let config = routed();
    config.validate().unwrap();
    for bad in [
        "198.51.100.1/24",
        "198.51.100.0",
        "default",
        "0.0.0.0/0;reboot",
    ] {
        let mut invalid = config.clone();
        invalid.routes[0].destination = bad.into();
        assert!(invalid.validate().is_err(), "accepted destination {bad}");
    }
    for bad in [
        "2001:db8:2::2",
        "192.0.2.1",
        "127.0.0.1",
        "224.0.0.1",
        "0.0.0.0",
        "0.0.0.1",
        "192.0.2.2 dev lo",
    ] {
        let mut invalid = config.clone();
        invalid.routes[0].gateway = Some(bad.into());
        assert!(invalid.validate().is_err(), "accepted gateway {bad}");
    }
    let mut offlink = config.clone();
    offlink.routes[0].gateway = Some("203.0.113.1".into());
    assert!(offlink.validate().is_err());
    offlink.routes[0].onlink = true;
    offlink.validate().unwrap();
    offlink.routes[0].gateway = None;
    assert!(offlink.validate().is_err());
    let mut high = config.clone();
    high.routes[0].metric = 1_000_001;
    assert!(high.validate().is_err());
    high.routes[0].metric = 0;
    high.validate().unwrap();
    high.routes[0].destination = "2001:db8:3::/64".into();
    high.routes[0].gateway = Some("2001:db8:2::2".into());
    assert!(
        high.validate().is_err(),
        "IPv6 metric zero must not silently become Linux metric1024"
    );
    high.routes[0].metric = 73;
    high.validate().unwrap();
}

#[test]
fn configured_subnet_broadcast_gateways_are_rejected_even_with_onlink() {
    for (address, gateway) in [
        ("192.0.2.1/24", "192.0.2.255"),
        ("192.0.2.1/25", "192.0.2.127"),
        ("192.0.2.1/30", "192.0.2.3"),
    ] {
        for onlink in [false, true] {
            for enabled in [false, true] {
                let mut config = routed();
                config.interfaces[0].addresses = vec![address.into()];
                config.routes[0].gateway = Some(gateway.into());
                config.routes[0].onlink = onlink;
                config.routes[0].enabled = enabled;
                assert!(
                    config
                        .validate()
                        .unwrap_err()
                        .to_string()
                        .contains("broadcast"),
                    "broadcast {gateway} on {address} was not rejected"
                );
            }
        }
    }
    let mut fallback = routed();
    fallback.routes[0].interface_id = Some(fallback.interfaces[1].id.clone());
    fallback.routes[0].gateway = Some("192.168.0.255".into());
    fallback.routes[0].onlink = true;
    assert!(fallback
        .validate()
        .unwrap_err()
        .to_string()
        .contains("broadcast"));
    fallback.routes[0].interface_id = Some(fallback.interfaces[0].id.clone());
    assert!(fallback
        .validate()
        .unwrap_err()
        .to_string()
        .contains("broadcast"));
}

#[test]
fn static_point_to_point_and_host_prefixes_preserve_valid_gateway_endpoints() {
    for (address, gateway, onlink) in [
        ("192.0.2.254/31", "192.0.2.255", false),
        ("192.0.2.255/31", "192.0.2.254", false),
        ("192.0.2.1/32", "192.0.2.255", true),
        ("192.0.2.255/32", "192.0.2.254", true),
    ] {
        let mut config = routed();
        config.interfaces[0].addresses = vec![address.into()];
        config.routes[0].gateway = Some(gateway.into());
        config.routes[0].onlink = onlink;
        config.validate().unwrap();
        if address.ends_with("/32") {
            config.routes[0].onlink = false;
            assert!(config.validate().is_err());
            config.routes[0].onlink = true;
            config.routes[0].gateway = Some(address.split('/').next().unwrap().into());
            assert!(config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("appliance address"));
        }
    }
}

#[test]
fn broadcast_gateway_is_rejected_before_network_staging_changes_state() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let before = rt.network_status().unwrap();
    let mut candidate: NetworkConfig = serde_json::from_value(before["config"].clone()).unwrap();
    candidate.interfaces[0].ipv4_mode = "static".into();
    candidate.interfaces[0].addresses = vec!["192.0.2.1/24".into()];
    candidate.interfaces[0].fallback_address = None;
    candidate.routes.push(route(&candidate.interfaces[0].id));
    candidate.routes[0].gateway = Some("192.0.2.255".into());
    candidate.routes[0].onlink = true;
    assert!(rt
        .stage_network(candidate.clone(), candidate.revision)
        .unwrap_err()
        .to_string()
        .contains("broadcast"));
    let after = rt.network_status().unwrap();
    assert_eq!(after["config"], before["config"]);
    assert_eq!(after["pending"], before["pending"]);
}

#[test]
fn route_types_and_stable_interfaces_cannot_bypass_layer3_or_same_key_validation() {
    let config = routed();
    let mut duplicate = config.clone();
    duplicate.routes.push(config.routes[0].clone());
    duplicate.routes[1].id = "second".into();
    assert!(duplicate.validate().is_err());
    duplicate.routes[1].metric += 1;
    duplicate.validate().unwrap();
    let mut renamed = config.clone();
    renamed.interfaces[0].name = "uplink-new".into();
    renamed.validate().unwrap();
    assert_eq!(
        renamed.routes[0].interface_id,
        config.routes[0].interface_id
    );
    for kind in ["blackhole", "unreachable", "prohibit"] {
        let mut discard = config.clone();
        discard.routes[0].kind = kind.into();
        assert!(discard.validate().is_err());
        discard.routes[0].interface_id = None;
        discard.routes[0].gateway = None;
        discard.validate().unwrap();
    }
    let mut invalid = config.clone();
    invalid.routes[0].kind = "throw".into();
    assert!(invalid.validate().is_err());
    invalid = config.clone();
    invalid.routes[0].interface_id = None;
    assert!(invalid.validate().is_err());
    invalid = config.clone();
    invalid.interfaces[0].enabled = false;
    assert!(invalid.validate().is_err());
    invalid.routes[0].enabled = false;
    invalid.validate().unwrap();
    let (mut bridged, _) = filtered();
    let mut member_route = route(&bridged.interfaces[1].id);
    member_route.gateway = None;
    bridged.routes.push(member_route);
    assert!(bridged.validate().is_err());
}

#[test]
fn explicit_bridge_vlan_policy_has_no_ambient_vlan1_and_requires_every_port() {
    let (config, inv) = filtered();
    config.validate().unwrap();
    let commands = network::link_commands(&config, &inv).unwrap();
    let create = commands
        .iter()
        .find(|c| c.windows(2).any(|p| p == ["type", "bridge"]))
        .unwrap();
    assert!(create.windows(2).any(|p| p == ["vlan_filtering", "1"]));
    assert!(create.windows(2).any(|p| p == ["vlan_default_pvid", "0"]));
    let mut missing = config.clone();
    missing.interfaces[3]
        .bridge_vlan
        .as_mut()
        .unwrap()
        .ports
        .pop();
    assert!(missing.validate().is_err());
    let mut untyped = config.clone();
    untyped.interfaces[0].bridge_vlan = untyped.interfaces[3].bridge_vlan.clone();
    assert!(untyped.validate().is_err());
    for mode in ["access", "hybrid", "invented"] {
        let mut wrong = config.clone();
        wrong.interfaces[3].bridge_vlan.as_mut().unwrap().ports[1].mode = mode.into();
        assert!(wrong.validate().is_err());
    }
    let mut duplicate = config.clone();
    duplicate.interfaces[3]
        .bridge_vlan
        .as_mut()
        .unwrap()
        .router
        .tagged
        .push(10);
    assert!(duplicate.validate().is_err());
    let mut no_cpu = config.clone();
    no_cpu.interfaces[3]
        .bridge_vlan
        .as_mut()
        .unwrap()
        .router
        .pvid = None;
    assert!(no_cpu.validate().is_err());
}

#[test]
fn management_restore_needs_a_present_port_that_admits_its_vlan() {
    let (mut config, inv) = filtered();
    network::validate_restore_inventory(&config, &[inv[1].clone()]).unwrap();
    network::validate_restore_inventory(&config, &[inv[2].clone()]).unwrap();
    config.interfaces[3].bridge_vlan.as_mut().unwrap().ports[1].tagged = vec![20];
    config.validate().unwrap();
    assert!(network::validate_restore_inventory(&config, &[inv[2].clone()]).is_err());
    let mut isolated = config.clone();
    isolated.interfaces[3].bridge_vlan.as_mut().unwrap().ports[0].pvid = Some(30);
    assert!(isolated.validate().is_err());
}

#[test]
fn vlan_child_requires_explicit_cpu_tag_and_management_member_path() {
    let (mut config, _) = filtered();
    let mut child = config.interfaces[3].clone();
    child.id = "vlan-guest".into();
    child.kind = "vlan".into();
    child.name = "guest20".into();
    child.parent = Some("bridge-office".into());
    child.vlan_id = Some(20);
    child.members.clear();
    child.bridge_vlan = None;
    child.ipv4_mode = "static".into();
    child.addresses = vec!["192.168.20.1/24".into()];
    child.fallback_address = None;
    child.dhcp_server = false;
    config.interfaces.push(child);
    config.validate().unwrap();
    config.management.interfaces = vec!["vlan-guest".into()];
    config.validate().unwrap();
    let mut no_cpu = config.clone();
    no_cpu.interfaces[3]
        .bridge_vlan
        .as_mut()
        .unwrap()
        .router
        .tagged
        .clear();
    assert!(no_cpu.validate().is_err());
    config.interfaces[3].bridge_vlan.as_mut().unwrap().ports[1].tagged = vec![10];
    assert!(config.validate().is_err());
}

#[test]
fn routes_persist_confirm_and_rollback_through_existing_network_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let mut config: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    let mut selected = route(&config.interfaces[0].id);
    selected.gateway = None;
    config.routes.push(selected);
    let pending = rt.stage_network(config.clone(), config.revision).unwrap();
    assert_eq!(
        rt.network_status().unwrap()["config"]["routes"][0]["id"],
        "office"
    );
    assert_eq!(rt.network_status().unwrap()["routing"]["available"], false);
    assert!(
        !dir.path().join("routes-owned.json").exists(),
        "read-only lab view must not create kernel ownership"
    );
    rt.confirm_network(pending["commit_id"].as_str().unwrap())
        .unwrap();
    drop(rt);
    let rt = Runtime::open(dir.path(), false, "/not-used/nft".into()).unwrap();
    let mut next: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    assert_eq!(next.routes, config.routes);
    next.routes.clear();
    rt.stage_network(next.clone(), next.revision).unwrap();
    rt.rollback_network().unwrap();
    let restored: NetworkConfig =
        serde_json::from_value(rt.network_status().unwrap()["config"].clone()).unwrap();
    assert_eq!(restored.routes, config.routes);
}
