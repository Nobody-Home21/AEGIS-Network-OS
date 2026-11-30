use aegis::network::{InventoryInterface, NetworkConfig};

fn network() -> NetworkConfig {
    let hardware = (1..=2)
        .map(|n| {
            let mac = format!("52:54:00:fe:11:{n:02x}");
            InventoryInterface {
                id: mac.clone(), mac, name: format!("eth{n}"), ifindex: n + 1,
                device_path: format!("/devices/pci/{n}"), carrier: true, mtu: 1500,
                addresses: vec![], kind: "ethernet".into(), parent: None,
                vlan_id: None, master: None, operstate: "up".into(),
            }
        })
        .collect::<Vec<_>>();
    NetworkConfig::defaults(&hardware)
}

#[test]
fn old_configuration_is_backward_compatible_and_keeps_original_preferences() {
    let original = network();
    let mut old = serde_json::to_value(&original).unwrap();
    for iface in old["interfaces"].as_array_mut().unwrap() {
        let object = iface.as_object_mut().unwrap();
        object.remove("dhcp_route_distance");
        object.remove("dhcp_use_peer_dns");
    }
    let parsed: NetworkConfig = serde_json::from_value(old).unwrap();
    parsed.validate().unwrap();
    assert!(parsed.interfaces.iter().all(|i| i.dhcp_route_distance.is_none() && i.dhcp_use_peer_dns));
}

#[test]
fn manual_metric_and_peer_dns_are_persistent_and_validated() {
    let mut config = network();
    let wan = &mut config.interfaces[0];
    assert_eq!(wan.ipv4_mode, "dhcp");
    wan.dhcp_route_distance = Some(1);
    wan.dhcp_use_peer_dns = false;
    config.validate().unwrap();
    let raw = serde_json::to_vec(&config).unwrap();
    let restored: NetworkConfig = serde_json::from_slice(&raw).unwrap();
    assert_eq!(restored.interfaces[0].dhcp_route_distance, Some(1));
    assert!(!restored.interfaces[0].dhcp_use_peer_dns);
    let mut invalid = config.clone();
    invalid.interfaces[0].dhcp_route_distance = Some(0);
    assert!(invalid.validate().is_err());
    invalid.interfaces[0].dhcp_route_distance = Some(65536);
    assert!(invalid.validate().is_err());
    invalid.interfaces[0].dhcp_route_distance = Some(65535);
    invalid.validate().unwrap();
}

#[test]
fn dhcp_specific_settings_cannot_stick_to_disabled_or_static_ports() {
    let mut config = network();
    config.interfaces[0].dhcp_route_distance = Some(3);
    config.interfaces[0].ipv4_mode = "disabled".into();
    assert!(config.validate().is_err());
    config.interfaces[0].dhcp_route_distance = None;
    config.interfaces[0].dhcp_use_peer_dns = false;
    assert!(config.validate().is_err());
    config.interfaces[0].dhcp_use_peer_dns = true;
    config.validate().unwrap();
}
