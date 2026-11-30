use aegis::{
    advanced::*,
    policy::{Interface, Policy},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{fs, path::Path};

fn policy() -> Policy {
    let mut p = Policy::example();
    let wan = p.interfaces.iter_mut().find(|i| i.name == "wan0").unwrap();
    wan.addresses = vec!["192.0.2.1/24".into()];
    wan.dhcp_client = false;
    p.interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .addresses
        .push("2001:db8:50::1/64".into());
    p.interfaces.push(Interface {
        name: "dmz0".into(),
        zone: "dmz".into(),
        addresses: vec!["198.51.100.1/24".into()],
        dhcp_client: false,
    });
    p
}
fn wg() -> WireGuard {
    WireGuard {
        name: "wg0".into(),
        zone: "vpn".into(),
        private_key_id: "site-key-v1".into(),
        listen_port: 51820,
        addresses: vec!["10.80.0.1/24".into()],
        mtu: 1420,
        peers: vec![WireGuardPeer {
            public_key: STANDARD.encode([1u8; 32]),
            preshared_key_id: Some("psk-v1".into()),
            endpoint: Some("[2001:db8::2]:51820".into()),
            allowed_ips: vec!["10.81.0.0/24".into()],
            keepalive_seconds: 25,
            install_routes: true,
        }],
        enabled: true,
    }
}
fn routing() -> DynamicRouting {
    DynamicRouting {
        enabled: true,
        router_id: "192.0.2.1".into(),
        local_as: 65001,
        bgp: vec![BgpPeer {
            address: "192.0.2.2".into(),
            remote_as: 65002,
            import_prefixes: vec!["203.0.113.0/24".into()],
            export_prefixes: vec!["198.51.100.0/24".into()],
            maximum_prefix: 100,
            multihop: 0,
        }],
        originate: vec!["198.51.100.0/24".into()],
        ospf: vec![
            OspfInterface {
                interface: "lan0".into(),
                area: "0.0.0.0".into(),
                cost: 10,
                passive: true,
                ipv6: false,
            },
            OspfInterface {
                interface: "lan0".into(),
                area: "0.0.0.0".into(),
                cost: 10,
                passive: false,
                ipv6: true,
            },
        ],
    }
}
fn ha() -> HaConfig {
    HaConfig {
        enabled: true,
        interface: "wan0".into(),
        router_id: 42,
        priority: 120,
        local_address: "192.0.2.1".into(),
        peer_address: "192.0.2.2".into(),
        virtual_addresses: vec!["192.0.2.254/24".into()],
        state_sync: true,
        sync_interface: "dmz0".into(),
        sync_local: "198.51.100.1".into(),
        sync_peer: "198.51.100.2".into(),
    }
}

#[test]
fn virtual_topology_is_visible_without_mutating_physical_publisher() {
    let p = policy();
    let mut c = AdvancedConfig::default();
    c.wireguard.push(wg());
    let view = virtual_interfaces(&c);
    assert_eq!(view[0].name, "wg0");
    assert_eq!(view[0].zone, "vpn");
    assert!(!p.interfaces.iter().any(|i| i.name == "wg0"));
    c.routing = routing();
    c.routing.ospf[0].interface = "wg0".into();
    assert!(validate(&c, &p).is_ok());
    c.wireguard[0].name = "wan0".into();
    assert!(validate(&c, &p).is_err());
}

#[test]
fn wireguard_validates_keys_routes_and_endpoint_brackets() {
    let p = policy();
    let mut c = AdvancedConfig::default();
    c.wireguard.push(wg());
    assert!(validate(&c, &p).is_ok());
    let baseline = c.clone();
    c.wireguard[0].peers[0].public_key = STANDARD.encode([0u8; 32]);
    assert!(validate(&c, &p).is_err());
    c = baseline.clone();
    c.wireguard[0].peers[0].endpoint = Some("2001:db8::2:51820".into());
    assert!(validate(&c, &p).is_err());
    c = baseline.clone();
    c.wireguard[0].zone = "vpn\naccept".into();
    assert!(validate(&c, &p).is_err());
    c = baseline.clone();
    let mut peer = c.wireguard[0].peers[0].clone();
    peer.public_key = STANDARD.encode([3u8; 32]);
    peer.allowed_ips = vec!["10.81.0.128/25".into()];
    c.wireguard[0].peers.push(peer);
    assert!(validate(&c, &p).is_err());
    c = baseline;
    let mut other = c.wireguard[0].clone();
    other.name = "wg1".into();
    other.listen_port = 51821;
    c.wireguard.push(other);
    assert!(validate(&c, &p).is_err());
}

#[test]
fn wireguard_compiles_secrets_as_references_and_owned_topology() {
    let mut c = AdvancedConfig::default();
    c.wireguard.push(wg());
    let plan = compile(&c, &policy(), Path::new("/tmp/aegis-native")).unwrap();
    assert!(plan.files["wg-wg0.conf"].contains("PrivateKey = @secret:site-key-v1@"));
    assert!(plan.files["wg-wg0.conf"].contains("PresharedKey = @secret:psk-v1@"));
    let add = &plan.commands[0];
    assert_eq!(add.binary, "/usr/sbin/ip");
    assert!(add
        .arguments
        .windows(2)
        .any(|p| p == ["alias", "aegis:advanced:v1:wg0"]));
    assert!(plan
        .commands
        .iter()
        .any(|c| c.arguments.windows(2).any(|p| p == ["proto", "243"])));
    assert!(plan.commands.iter().all(|c| c.binary != "/bin/sh"));
}

#[test]
fn secret_import_is_immutable_private_and_never_echoes_value() {
    let temp = tempfile::tempdir().unwrap();
    let value = STANDARD.encode([2u8; 32]);
    let result = store_secret(temp.path(), "key-v1", &value).unwrap();
    assert!(!result.to_string().contains(&value));
    assert!(store_secret(temp.path(), "key-v1", &value).is_ok());
    assert!(store_secret(temp.path(), "key-v1", &STANDARD.encode([3u8; 32])).is_err());
    assert!(store_secret(temp.path(), "../escape", &value).is_err());
    assert!(store_secret(temp.path(), "bad", &format!("{value}\n")).is_err());
    assert!(store_secret(temp.path(), "empty", &STANDARD.encode([0u8; 32])).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(temp.path().join("secrets/key-v1.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn generation_references_do_not_bypass_missing_or_corrupt_keys() {
    let temp = tempfile::tempdir().unwrap();
    let mut c = AdvancedConfig::default();
    c.wireguard.push(wg());
    assert!(preflight(&c, &policy(), temp.path(), false).is_err());
    store_secret(temp.path(), "site-key-v1", &STANDARD.encode([2u8; 32])).unwrap();
    store_secret(temp.path(), "psk-v1", &STANDARD.encode([4u8; 32])).unwrap();
    let result = preflight(&c, &policy(), temp.path(), false).unwrap();
    assert_eq!(result["native_checks"], false);
    assert!(!result.to_string().contains(&STANDARD.encode([2u8; 32])));
    let root = fs::read_dir(temp.path().join("generations"))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .is_ok_and(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        })
        .next()
        .unwrap()
        .unwrap()
        .path();
    let generated = fs::read_to_string(root.join("wg-wg0.conf")).unwrap();
    assert!(generated.contains(&STANDARD.encode([2u8; 32])));
    assert!(!generated.contains("@secret:"));
    assert!(preflight(&c, &policy(), temp.path(), false).is_ok());
    fs::write(root.join("wg-wg0.conf"), "tampered").unwrap();
    assert!(preflight(&c, &policy(), temp.path(), false).is_err());
}

#[test]
fn first_use_generation_creates_nested_service_directories_before_writing() {
    let temp = tempfile::tempdir().unwrap();
    let mut c = AdvancedConfig::default();
    c.time.enabled = true;
    c.time.servers.push(TimeServer {
        host: "time.example.net".into(),
        nts: true,
        use_custom_trust: false,
    });
    c.routing = routing();
    let result = preflight(&c, &policy(), temp.path(), false).unwrap();
    assert_eq!(result["native_checks"], false);
    let generation = fs::read_dir(temp.path().join("generations"))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .is_ok_and(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        })
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(fs::read_to_string(generation.join("time/chrony.conf"))
        .unwrap()
        .contains("time.example.net"));
    assert!(generation.join("routing/zebra.conf").is_file());
    assert!(generation.join("routing/bgpd.conf").is_file());
    assert!(preflight(&c, &policy(), temp.path(), false).is_ok());
    #[cfg(unix)]
    {
        let moved = temp.path().join("moved-time");
        fs::rename(generation.join("time"), &moved).unwrap();
        std::os::unix::fs::symlink(&moved, generation.join("time")).unwrap();
        assert!(preflight(&c, &policy(), temp.path(), false).is_err());
    }
}

#[test]
fn time_custom_trust_is_explicit_public_and_preserves_system_roots() {
    let mut c = AdvancedConfig::default();
    c.time.enabled = true;
    c.time.servers = vec![
        TimeServer {
            host: "192.0.2.2".into(),
            nts: true,
            use_custom_trust: true,
        },
        TimeServer {
            host: "time.example.net".into(),
            nts: true,
            use_custom_trust: false,
        },
    ];
    assert!(validate(&c, &policy()).is_err());
    c.time
        .trusted_ca_certificates_pem
        .push(include_str!("ai_test_ca.pem").into());
    let plan = compile(&c, &policy(), Path::new("/tmp/ae-time")).unwrap();
    assert!(plan.files["time/chrony.conf"]
        .contains("ntstrustedcerts 1 /tmp/ae-time/time/trusted-ca.pem"));
    assert!(plan.files["time/chrony.conf"].contains("server 192.0.2.2 iburst nts certset 1"));
    assert!(plan.files["time/chrony.conf"].contains("server time.example.net iburst nts\n"));
    assert!(!plan.files["time/chrony.conf"].contains("nosystemcert"));
    assert_eq!(plan.files["time/ca-0.pem"], include_str!("ai_test_ca.pem"));
    c.time
        .trusted_ca_certificates_pem
        .push(include_str!("ai_test_ca.pem").into());
    assert!(validate(&c, &policy()).is_err());
    c.time.trusted_ca_certificates_pem.pop();
    c.time.require_nts = false;
    c.time.servers[0].nts = false;
    assert!(validate(&c, &policy()).is_err());
}

#[test]
fn retired_generation_collection_preserves_buffered_audit_records() {
    let temp = tempfile::tempdir().unwrap();
    let p = policy();
    let mut c = AdvancedConfig::default();
    preflight(&c, &p, temp.path(), false).unwrap();
    let first = fs::read_dir(temp.path().join("generations"))
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .unwrap()
        .path();
    fs::write(
        first.join("syslog-buffer/retained.audit"),
        b"undelivered-record",
    )
    .unwrap();
    for value in 1..32 {
        c.time.max_step_seconds = value;
        preflight(&c, &p, temp.path(), false).unwrap();
    }
    let result = prune_generations(temp.path()).unwrap();
    assert_eq!(
        fs::read(first.join("syslog-buffer/retained.audit")).unwrap(),
        b"undelivered-record"
    );
    assert!(result["preserved"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["generation"].as_str() == first.file_name().unwrap().to_str()));
    let count = fs::read_dir(temp.path().join("generations"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .count();
    assert!(
        count <= 9,
        "recent generations plus the retained durable queue: {count}"
    );
}

#[test]
#[cfg(unix)]
fn secret_symlinks_and_public_permissions_are_rejected() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let key = STANDARD.encode([2u8; 32]);
    store_secret(temp.path(), "site-key-v1", &key).unwrap();
    store_secret(temp.path(), "psk-v1", &key).unwrap();
    let mut c = AdvancedConfig::default();
    c.wireguard.push(wg());
    let path = temp.path().join("secrets/site-key-v1.key");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(preflight(&c, &policy(), temp.path(), false).is_err());
    fs::remove_file(&path).unwrap();
    symlink(temp.path().join("secrets/psk-v1.key"), &path).unwrap();
    assert!(preflight(&c, &policy(), temp.path(), false).is_err());
}

#[test]
fn routing_daemons_get_owned_syntax_and_deny_by_default_import_export() {
    let mut c = AdvancedConfig::default();
    c.routing = routing();
    let plan = compile(&c, &policy(), Path::new("/tmp/aegis-native")).unwrap();
    let bgp = &plan.files["routing/bgpd.conf"];
    assert!(bgp.contains("prefix-list p0_in seq 100000 deny 0.0.0.0/0 le 32"));
    assert!(bgp.contains("maximum-prefix 100"));
    assert!(bgp.contains("neighbor 192.0.2.2 prefix-list p0_out out"));
    assert!(!bgp.contains("router ospf"));
    assert!(!plan.files["routing/zebra.conf"].contains("router bgp"));
    assert!(plan.files["routing/ospf6d.conf"].contains("ipv6 ospf6 area 0.0.0.0"));
    assert!(plan.files["routing/ospfd.conf"].contains("ip ospf passive"));
    assert_eq!(plan.services[0].id, "zebra");
    for s in plan.services {
        assert!(s.arguments.windows(2).any(|a| a == ["-P", "0"]));
        assert!(s.check.contains(&"-C".into()));
    }
}

#[test]
fn ipv6_router_advertisement_and_pd_follow_explicit_prefix_ownership() {
    let p = policy();
    let mut c = AdvancedConfig::default();
    c.ipv6.push(Ipv6Lan {
        interface: "lan0".into(),
        mode: RaMode::Stateful,
        lease_seconds: 3600,
        ra_interval: 30,
        router_lifetime: 1800,
        dns_servers: vec!["2001:db8:50::1".into()],
        enabled: true,
    });
    assert!(validate(&c, &p).is_ok());
    c.dhcpv6_enabled = Some(true);
    c.router_advertisements_enabled = Some(true);
    let config = dnsmasq_ipv6(&c, &p.dns);
    assert!(config.contains("enable-ra"));
    assert!(config.contains("::100,::ffff,constructor:lan0,64"));
    let mut p = p;
    p.interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .addresses
        .retain(|a| !a.contains(':'));
    assert!(validate(&c, &p).is_err());
    c.prefix_delegation.push(PrefixDelegation {
        uplink: "wan0".into(),
        iaid: 42,
        downstream: vec![DelegatedPrefix {
            interface: "lan0".into(),
            subnet_id: 1,
            prefix_length: 64,
        }],
        enabled: true,
    });
    assert!(validate(&c, &p).is_ok());
    let plan = compile(&c, &p, Path::new("/tmp/aegis-native")).unwrap();
    assert!(plan.files["dhcpcd.conf"].contains("ia_pd 42 lan0/1/64"));
    assert!(plan.files["dhcpcd.conf"].contains("nohook resolv.conf,hostname,ntp.conf"));
    c.prefix_delegation[0].downstream[0].prefix_length = 63;
    assert!(validate(&c, &p).is_err());
}

#[test]
fn tunnels_have_endpoint_scoped_firewall_rules_and_real_native_commands() {
    let mut c = AdvancedConfig::default();
    c.tunnels.push(Tunnel {
        name: "gre0".into(),
        zone: "vpn".into(),
        kind: TunnelKind::Gre,
        local: "192.0.2.1".into(),
        remote: "192.0.2.2".into(),
        parent: "wan0".into(),
        mtu: 1420,
        key: 42,
        destination_port: 0,
        addresses: vec!["10.100.0.1/30".into()],
        enabled: true,
    });
    let p = policy();
    let plan = compile(&c, &p, Path::new("/tmp/aegis-native")).unwrap();
    assert!(plan.commands[0]
        .arguments
        .windows(2)
        .any(|a| a == ["type", "gre"]));
    assert!(plan.commands[0]
        .arguments
        .windows(2)
        .any(|a| a == ["alias", "aegis:advanced:v1:gre0"]));
    let rules = input_rules(&c);
    assert!(
        rules.contains("iifname \"wan0\" ip saddr 192.0.2.2 ip daddr 192.0.2.1 meta l4proto 47")
    );
    c.tunnels[0].kind = TunnelKind::Vxlan;
    c.tunnels[0].destination_port = 4789;
    assert!(input_rules(&c).contains("udp dport 4789"));
    c.tunnels[0].local = "192.0.2.9".into();
    assert!(validate(&c, &p).is_err());
}

#[test]
fn ha_starts_sync_before_election_and_commits_on_promotion() {
    let mut c = AdvancedConfig::default();
    c.ha = ha();
    let plan = compile(&c, &policy(), Path::new("/tmp/aegis-native")).unwrap();
    assert_eq!(plan.services[0].id, "conntrackd");
    assert_eq!(plan.services[1].id, "keepalived");
    let k = &plan.files["keepalived.conf"];
    assert!(k.contains(
        "notify_master \"/usr/bin/aegis advanced-ha-transition --config /tmp/aegis-native/conntrackd.conf --state master\""
    ));
    assert!(k.contains("nopreempt"));
    assert!(plan.files["conntrackd.conf"].contains("Mode FTFW"));
    c.ha.sync_local = "198.51.100.10".into();
    assert!(validate(&c, &policy()).is_err());
}

#[test]
fn tls_audit_export_checks_destination_name_and_queues_durably() {
    let mut c = AdvancedConfig::default();
    c.logging = RemoteLogging {
        enabled: true,
        host: "logs.example".into(),
        port: 6514,
        tls: true,
        server_name: "logs.example".into(),
        trusted_ca_certificates_pem: vec![],
    };
    let plan = compile(&c, &policy(), Path::new("/tmp/aegis-native")).unwrap();
    let config = &plan.files["syslog-ng.conf"];
    assert!(config.contains("peer-verify(required-trusted)"));
    assert!(config.contains("sni(yes)"));
    assert!(config.contains("disk-buf-size(67108864) reliable(yes)"));
    assert!(!config.contains("trusted-dn"));
    let service = plan
        .services
        .iter()
        .find(|service| service.id == "audit-export")
        .unwrap();
    assert!(service.arguments.iter().any(|argument| argument == "-e"));
    assert!(!service
        .arguments
        .iter()
        .any(|argument| matches!(argument.as_str(), "-d" | "--debug" | "-v" | "--verbose")));
    c.logging
        .trusted_ca_certificates_pem
        .push(include_str!("ai_test_ca.pem").into());
    let trusted = compile(&c, &policy(), Path::new("/tmp/aegis-native")).unwrap();
    assert!(trusted.files["syslog-ng.conf"].contains(
        "ca-dir(\"/etc/ssl/certs\") ca-file(\"/tmp/aegis-native/logging/trusted-ca.pem\")"
    ));
    assert!(trusted.files["syslog-ng.conf"].contains("persist-name(\"aegis-audit-export\")"));
    c.logging.server_name = "different.example".into();
    assert!(validate(&c, &policy()).is_err());
    c.logging.server_name = "logs.example".into();
    c.logging.tls = false;
    assert!(validate(&c, &policy()).is_err());
}

#[test]
fn audit_positions_and_queued_records_survive_unrelated_generation_rotation() {
    let temp = tempfile::tempdir().unwrap();
    let p = policy();
    let mut c = AdvancedConfig::default();
    c.logging = RemoteLogging {
        enabled: true,
        host: "logs.example".into(),
        port: 6514,
        tls: true,
        server_name: "logs.example".into(),
        trusted_ca_certificates_pem: vec![include_str!("ai_test_ca.pem").into()],
    };
    preflight(&c, &p, temp.path(), false).unwrap();
    let spool = temp.path().join("audit-export/spool");
    fs::write(spool.join("queued.audit"), b"preserve this record").unwrap();
    c.time.max_step_seconds = 2;
    preflight(&c, &p, temp.path(), false).unwrap();
    let generated = fs::read_dir(temp.path().join("generations"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .collect::<Vec<_>>();
    assert_eq!(generated.len(), 2);
    for generation in generated {
        let text = fs::read_to_string(generation.path().join("syslog-ng.conf")).unwrap();
        assert!(text.contains(spool.to_str().unwrap()));
        assert!(text.contains("persist-name(\"aegis-audit-export\")"));
    }
    assert_eq!(
        fs::read(spool.join("queued.audit")).unwrap(),
        b"preserve this record"
    );
}

#[test]
fn native_lifecycle_is_never_allowed_on_unmarked_hosts() {
    if aegis::maintenance::require_appliance().is_err() {
        let dir = tempfile::tempdir().unwrap();
        let c = AdvancedConfig::default();
        assert!(apply(&c, &policy(), dir.path()).is_err());
        assert!(native_preflight(&c, &policy(), dir.path()).is_err());
        assert!(recover(dir.path()).is_err());
        assert!(stop_owned(dir.path()).is_err());
    }
}

/// Exports exact compiler fixtures for version-pinned read-only native parser
/// checks. Traffic/route mutation tests run only in the dedicated guest suite.
#[test]
#[ignore = "requires explicit AEGIS_ADVANCED_FIXTURES destination for native syntax checks"]
fn export_native_parser_fixtures() {
    let destination = std::env::var("AEGIS_ADVANCED_FIXTURES").unwrap();
    let dir = Path::new(&destination);
    fs::create_dir_all(dir).unwrap();
    let mut c = AdvancedConfig::default();
    c.time = TimeConfig {
        enabled: true,
        servers: vec![TimeServer {
            host: "time.example".into(),
            nts: true,
            use_custom_trust: false,
        }],
        require_nts: true,
        serve_networks: vec!["192.168.50.0/24".into()],
        max_step_seconds: 1,
        trusted_ca_certificates_pem: vec![],
    };
    c.routing = routing();
    c.ha = ha();
    c.logging = RemoteLogging {
        enabled: true,
        host: "logs.example".into(),
        port: 6514,
        tls: true,
        server_name: "logs.example".into(),
        trusted_ca_certificates_pem: vec![],
    };
    c.prefix_delegation.push(PrefixDelegation {
        uplink: "wan0".into(),
        iaid: 42,
        downstream: vec![DelegatedPrefix {
            interface: "lan0".into(),
            subnet_id: 1,
            prefix_length: 64,
        }],
        enabled: true,
    });
    let plan = compile(&c, &policy(), dir).unwrap();
    for (name, contents) in &plan.files {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
    fs::write(
        dir.join("plan.json"),
        serde_json::to_vec_pretty(&plan).unwrap(),
    )
    .unwrap();
}

// Keep generation IO outside the library harness: its concurrent fork/pre-exec
// lifecycle tests can temporarily inherit another thread's open flock.
#[test]
fn ssh_generations_bind_permissions_and_listeners_without_restarting_on_unrelated_edits() {
    let directory = tempfile::tempdir().unwrap();
    let c = AdvancedConfig::default();
    let mut p = Policy::example();
    let disabled = preflight(&c, &p, directory.path(), false).unwrap()["fingerprint"].clone();
    // This is lab generation only. Actual password activation separately
    // requires the native rotated-account checks in SSH preparation.
    p.management.ssh_enabled = true;
    p.management.ssh.password_authentication = true;
    let first = preflight(&c, &p, directory.path(), false).unwrap()["fingerprint"].clone();
    assert_ne!(first, disabled);
    p.rules[0].log = true;
    p.management.https_port = 9443;
    assert_eq!(
        preflight(&c, &p, directory.path(), false).unwrap()["fingerprint"],
        first
    );
    p.management.networks = vec!["192.168.50.0/25".into()];
    let permissions = preflight(&c, &p, directory.path(), false).unwrap()["fingerprint"].clone();
    assert_ne!(permissions, first);
    p.interfaces[1].addresses = vec!["192.168.50.3/24".into()];
    let listener = preflight(&c, &p, directory.path(), false).unwrap()["fingerprint"].clone();
    assert_ne!(listener, permissions);
    let compiled = compile(&c, &p, Path::new("/tmp/ssh-plan")).unwrap();
    assert!(compiled.files["ssh/sshd_config"].contains("ListenAddress 192.168.50.3:22"));
    assert_eq!(
        compiled
            .services
            .iter()
            .filter(|s| s.id == "management-ssh")
            .count(),
        1
    );
    p.management.ssh_enabled = false;
    assert_eq!(
        preflight(&c, &p, directory.path(), false).unwrap()["fingerprint"],
        disabled
    );
    assert!(compile(&c, &p, Path::new("/tmp/ssh-plan"))
        .unwrap()
        .services
        .is_empty());
}
