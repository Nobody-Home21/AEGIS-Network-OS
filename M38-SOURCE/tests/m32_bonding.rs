//! M32 native bonding configuration and guarded command projection.
//! Requires cargo test and a Rust 1.88+ toolchain; does not create kernel links.
use aegis::network::{self, bonding::BondConfig, InventoryInterface, NetworkConfig, NetworkInterface};

fn hardware(count: usize) -> Vec<InventoryInterface> {
    (0..count).map(|n| {
        let mac = format!("52:54:00:77:22:{:02x}", n + 1);
        InventoryInterface {
            id: mac.clone(), mac, name: format!("eth{n}"), ifindex: n as u32 + 2,
            device_path: format!("/devices/pci/{n}"), carrier: true, mtu: 1500,
            addresses: vec![], kind: "ethernet".into(), parent: None,
            vlan_id: None, master: None, operstate: "up".into(),
        }
    }).collect()
}

fn mode(name: &str) -> BondConfig {
    BondConfig {
        mode: name.into(), miimon_ms: 100, xmit_hash_policy: "layer2+3".into(),
        lacp_rate: "slow".into(), updelay_ms: 200, downdelay_ms: 200,
    }
}

fn configured(name: &str) -> (NetworkConfig, Vec<InventoryInterface>) {
    let inv = hardware(3);
    let mut cfg = NetworkConfig::defaults(&inv);
    for slave in &mut cfg.interfaces[1..3] {
        slave.role = "lan".into();
        slave.enabled = true;
        slave.ipv4_mode = "disabled".into();
        slave.addresses.clear();
        slave.fallback_address = None;
        slave.dhcp_server = false;
    }
    cfg.interfaces.push(NetworkInterface {
        id: "bond-lan".into(), mac: String::new(), mac_override: None, name: "bond0".into(),
        label: "Office LACP".into(), role: "lan".into(), enabled: true, mtu: 1500,
        ipv4_mode: "static".into(), addresses: vec!["192.168.44.1/24".into()],
        fallback_address: None, dhcp_server: false,
        dhcp_route_distance: None, dhcp_use_peer_dns: true,
        kind: "bond".into(), parent: None, vlan_id: None,
        members: vec![inv[1].id.clone(), inv[2].id.clone()], stp: false,
        bridge_vlan: None, bond: Some(mode(name)),
    });
    cfg.management.interfaces = vec!["bond-lan".into()];
    cfg.canonicalize();
    (cfg, inv)
}

#[test]
fn seven_bonding_modes_have_canonical_network_and_shell_free_commands() {
    for mode in ["802.3ad", "balance-rr", "active-backup", "balance-xor",
                 "broadcast", "balance-tlb", "balance-alb"] {
        let (cfg, hw) = configured(mode);
        cfg.validate().unwrap();
        let commands = network::link_commands(&cfg, &hw).unwrap();
        assert!(commands.iter().any(|c| c.windows(2).any(|w| w[0] == "type" && w[1] == "bond")
                && c.windows(2).any(|w| w[0] == "mode" && w[1] == mode)), "{mode}");
        assert_eq!(commands.iter().filter(|c| c.windows(2).any(|w| w[0] == "master" && w[1] == "bond0")).count(), 2);
        assert!(commands.iter().any(|c| c.windows(2).any(|w| w[0] == "address" && w[1] == network::logical_mac("bond-lan"))));
        assert!(commands.iter().all(|args| args.iter().all(|a| !a.contains(';'))));
    }
}

#[test]
fn bond_slave_must_be_isolated_from_layer3_and_dhcp() {
    let (cfg, _) = configured("802.3ad");
    for change in ["wan_zone", "address", "dhcp_server", "disabled_port", "mtu"] {
        let mut invalid = cfg.clone();
        let slave = &mut invalid.interfaces[1];
        match change {
            "wan_zone" => slave.role = "wan".into(),
            "address" => {slave.ipv4_mode = "static".into(); slave.addresses.push("192.168.99.1/24".into());},
            "dhcp_server" => slave.dhcp_server = true,
            "disabled_port" => slave.enabled = false,
            "mtu" => slave.mtu = 1400,
            _ => unreachable!(),
        }
        assert!(invalid.validate().is_err(), "{change}");
    }
}

#[test]
fn bond_rejects_invalid_monitor_lacp_and_ownership() {
    let (cfg, _) = configured("802.3ad");
    let mut invalid = cfg.clone();
    invalid.interfaces[3].bond.as_mut().unwrap().miimon_ms = 0;
    assert!(invalid.validate().is_err());
    invalid = cfg.clone();
    invalid.interfaces[3].bond.as_mut().unwrap().lacp_rate = "instant".into();
    assert!(invalid.validate().is_err());
    invalid = cfg.clone();
    invalid.interfaces[3].members[1] = invalid.interfaces[3].members[0].clone();
    assert!(invalid.validate().is_err());
    invalid = cfg.clone();
    invalid.interfaces[3].bond = None;
    assert!(invalid.validate().is_err());
    invalid = cfg.clone();
    invalid.interfaces[3].stp = true;
    assert!(invalid.validate().is_err());
}

#[test]
fn topology_rejects_bond_with_management_path_without_hardware() {
    let (cfg, hw) = configured("active-backup");
    cfg.validate().unwrap();
    assert!(network::validate_restore_inventory(&cfg, &hw).is_ok());
    assert!(network::validate_restore_inventory(&cfg, &hw[..1]).is_err());
    // Bond remains available with one surviving physical link; LACP throughput
    // or negotiation quality still needs separate switch/link-state checks.
    assert!(network::validate_restore_inventory(&cfg, &hw[..2]).is_ok());
}

#[test]
fn old_ethernet_json_remains_compatible_without_bond_field() {
    let (mut cfg, _) = configured("active-backup");
    cfg.interfaces.pop();
    cfg.management.interfaces = vec![cfg.interfaces[1].id.clone()];
    cfg.interfaces[1].ipv4_mode = "dhcp_fallback".into();
    cfg.interfaces[1].fallback_address = Some("192.168.0.1/24".into());
    cfg.interfaces[1].dhcp_server = true;
    let value = serde_json::to_value(&cfg).unwrap();
    assert!(value["interfaces"].as_array().unwrap().iter().all(|v| v.get("bond").is_none()));
    let restored: NetworkConfig = serde_json::from_value(value).unwrap();
    assert!(restored.interfaces.iter().all(|i| i.bond.is_none()));
}
