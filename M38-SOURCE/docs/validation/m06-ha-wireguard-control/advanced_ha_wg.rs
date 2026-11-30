use aegis::{
    advanced::{self, AdvancedConfig, HaConfig, Tunnel, TunnelKind, WireGuard, WireGuardPeer},
    policy::{Interface, Policy},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::path::Path;

fn policy() -> Policy {
    let mut p = Policy::example();
    let wan = p.interfaces.iter_mut().find(|i| i.name == "wan0").unwrap();
    wan.addresses = vec!["192.0.2.1/24".into()];
    wan.dhcp_client = false;
    p.interfaces.push(Interface {
        name: "sync0".into(),
        zone: "dmz".into(),
        addresses: vec!["198.51.100.1/30".into()],
        dhcp_client: false,
    });
    p
}

fn configuration() -> AdvancedConfig {
    AdvancedConfig {
        wireguard: vec![WireGuard {
            name: "wgha0".into(),
            zone: "vpn".into(),
            private_key_id: "ha-private-v1".into(),
            listen_port: 51820,
            addresses: vec!["10.80.0.1/30".into()],
            mtu: 1420,
            peers: vec![WireGuardPeer {
                public_key: STANDARD.encode([7u8; 32]),
                preshared_key_id: None,
                endpoint: Some("192.0.2.2:51820".into()),
                allowed_ips: vec!["10.80.0.2/32".into()],
                keepalive_seconds: 25,
                install_routes: false,
            }],
            enabled: true,
        }],
        ha: HaConfig {
            enabled: true,
            interface: "wan0".into(),
            router_id: 42,
            priority: 120,
            local_address: "192.0.2.1".into(),
            peer_address: "192.0.2.2".into(),
            virtual_addresses: vec!["192.0.2.254/24".into()],
            state_sync: true,
            sync_interface: "wgha0".into(),
            sync_local: "10.80.0.1".into(),
            sync_peer: "10.80.0.2".into(),
        },
        ..AdvancedConfig::default()
    }
}

#[test]
fn ha_sync_selects_managed_wireguard_with_exact_peer_scope_and_ordered_daemons() {
    let c = configuration();
    let plan = advanced::compile(&c, &policy(), Path::new("/tmp/aegis-ha-wg")).unwrap();
    let sync = &plan.files["conntrackd.conf"];
    assert!(sync.contains("IPv4_address 10.80.0.1\n"));
    assert!(sync.contains("IPv4_Destination_Address 10.80.0.2\n"));
    assert!(sync.contains("Interface wgha0\n"));
    assert!(plan.files["keepalived.conf"].contains("interface wan0\n"));
    assert_eq!(plan.services[0].id, "conntrackd");
    assert_eq!(plan.services[1].id, "keepalived");
    assert!(plan.commands.iter().any(|command| {
        command.binary == "/usr/bin/wg"
            && command.arguments == ["setconf", "wgha0", "/tmp/aegis-ha-wg/wg-wgha0.conf"]
    }));
    assert!(plan.commands.iter().any(|command| {
        command.arguments == ["address", "add", "10.80.0.1/30", "dev", "wgha0"]
    }));
    assert!(advanced::input_rules(&c).contains(
        "iifname \"wgha0\" ip saddr 10.80.0.2 udp dport 3780 accept comment \"service:state-sync\""
    ));
}

#[test]
fn ha_sync_rejects_missing_disabled_unassigned_or_uncovered_wireguard() {
    let mut missing = configuration();
    missing.wireguard.clear();
    assert!(advanced::validate(&missing, &policy()).is_err());

    let mut disabled = configuration();
    disabled.wireguard[0].enabled = false;
    assert!(advanced::validate(&disabled, &policy()).is_err());

    let mut unassigned = configuration();
    unassigned.ha.sync_local = "10.80.0.3".into();
    assert!(advanced::validate(&unassigned, &policy()).is_err());

    let mut uncovered = configuration();
    uncovered.wireguard[0].peers[0].allowed_ips = vec!["10.81.0.0/24".into()];
    let mut without_sync = uncovered.clone();
    without_sync.ha.state_sync = false;
    assert!(advanced::validate(&without_sync, &policy()).is_ok());
    assert!(advanced::validate(&uncovered, &policy()).is_err());
}

#[test]
fn ha_sync_keeps_base_interface_and_ipv4_contracts() {
    let mut c = configuration();
    c.wireguard.clear();
    c.ha.sync_interface = "sync0".into();
    c.ha.sync_local = "198.51.100.1".into();
    c.ha.sync_peer = "198.51.100.2".into();
    assert!(advanced::validate(&c, &policy()).is_ok());

    let mut c = configuration();
    c.wireguard[0].addresses.push("2001:db8:80::1/64".into());
    c.wireguard[0].peers[0]
        .allowed_ips
        .push("2001:db8:80::2/128".into());
    c.ha.sync_local = "2001:db8:80::1".into();
    c.ha.sync_peer = "2001:db8:80::2".into();
    assert!(advanced::validate(&c, &policy()).is_err());
}

#[test]
fn ha_wireguard_exception_does_not_expand_election_or_other_virtual_interfaces() {
    let mut c = configuration();
    c.ha.interface = "wgha0".into();
    c.ha.local_address = "10.80.0.1".into();
    c.ha.peer_address = "10.80.0.2".into();
    c.ha.virtual_addresses = vec!["10.80.0.3/30".into()];
    assert!(advanced::validate(&c, &policy()).is_err());

    let mut c = configuration();
    c.wireguard.clear();
    c.tunnels.push(Tunnel {
        name: "greha0".into(),
        zone: "vpn".into(),
        kind: TunnelKind::Gre,
        local: "192.0.2.1".into(),
        remote: "192.0.2.2".into(),
        parent: "wan0".into(),
        mtu: 1420,
        key: 42,
        destination_port: 0,
        addresses: vec!["10.80.0.1/30".into()],
        enabled: true,
    });
    c.ha.sync_interface = "greha0".into();
    let mut without_sync = c.clone();
    without_sync.ha.state_sync = false;
    assert!(advanced::validate(&without_sync, &policy()).is_ok());
    assert!(advanced::validate(&c, &policy()).is_err());
}
