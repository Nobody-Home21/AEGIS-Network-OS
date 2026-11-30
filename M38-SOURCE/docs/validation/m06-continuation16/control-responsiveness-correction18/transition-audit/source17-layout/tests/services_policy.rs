use aegis::{
    detection::{ActivateInput, CandidateInput, DetectionStore},
    policy::{
        self, DhcpClasslessRoute, DhcpReservation, DnsAlias, DnsForwardZone, DnsPtrRecord,
        DnsRecord, DnsSrvRecord, DnsTxtRecord, NatRule, Policy, PortRange,
    },
    runtime::Runtime,
    services,
};

fn reservation() -> DhcpReservation {
    DhcpReservation {
        interface: "lan0".into(),
        mac: "02:11:22:33:44:55".into(),
        address: "192.168.50.20".into(),
        hostname: "printer".into(),
    }
}

#[test]
fn legacy_policy_roundtrip_does_not_add_new_default_keys() {
    let legacy = include_str!("policy-fixtures/01-default.json");
    let parsed: Policy = serde_json::from_str(legacy).unwrap();
    assert_eq!(parsed.dns.cache_size, 1024);
    assert_eq!(parsed.dns.listen_mode, "automatic");
    assert_eq!(parsed.dns.upstream_mode, "dhcp");
    let value = serde_json::to_value(&parsed).unwrap();
    assert!(value.get("dhcp_reservations").is_none());
    for name in [
        "cache_size",
        "local_ttl",
        "listen_mode",
        "upstream_mode",
        "client_enabled",
        "aliases",
        "ptr_records",
        "srv_records",
        "txt_records",
        "forward_zones",
    ] {
        assert!(value["dns"].get(name).is_none(), "{name}");
    }
    for name in ["domain_name", "ntp_servers", "classless_routes"] {
        assert!(value["dhcp"][0].get(name).is_none(), "{name}");
    }
    for name in [
        "connection_states",
        "source_port_ranges",
        "destination_port_ranges",
    ] {
        assert!(value["rules"][0].get(name).is_none(), "{name}");
    }
    assert_eq!(
        policy::compile_dnsmasq(&parsed).unwrap(),
        include_str!("policy-fixtures/default-dnsmasq.conf")
    );
}

#[test]
fn router_dns_and_lan_dns_switches_are_independent_without_changing_legacy_intent() {
    for (lan, client, mode) in [
        (true, true, "shared"),
        (true, false, "disabled"),
        (false, true, "dedicated"),
        (false, false, "disabled"),
    ] {
        let mut policy = Policy::example();
        policy.dns.enabled = lan;
        policy.dns.client_enabled = Some(client);
        if !lan {
            policy.dns.listen_interfaces.clear();
        }
        let main = policy::compile_dnsmasq(&policy).unwrap();
        let system = policy::compile_system_dns(&policy).unwrap();
        assert_eq!(policy.dns.system_resolver_enabled(), client);
        assert_eq!(
            policy.dns.dedicated_system_resolver_enabled(),
            client && !lan
        );
        assert_eq!(main.contains("port=0\n"), !lan);
        assert_eq!(main.contains("except-interface=lo\n"), lan && !client);
        assert!(main.contains("dhcp-range=set:lan0,"));
        assert!(system.contains("interface=lo\n"));
        assert!(!system.contains("interface=lan0\n"));
        assert!(!system.contains("dhcp-"));
        assert_eq!(system.contains("port=0\n"), lan || !client);
        assert_eq!(system.contains("server=1.1.1.1\n"), client && !lan);
        let observed = services::status(&policy, false);
        assert_eq!(observed["system_dns"]["mode"], mode);
        assert_eq!(observed["system_dns"]["enabled"], client);
        assert_eq!(
            observed["system_dns"]["dhcp_lease_name_sharing"],
            lan && client
        );
        assert_eq!(observed["system_dns"]["available"], false);
        if mode == "dedicated" {
            assert!(observed["system_dns"]["limitation"]
                .as_str()
                .unwrap()
                .contains("not shared"));
        }
    }
    let mut legacy = Policy::example();
    legacy.dns.enabled = false;
    legacy.dns.upstream_servers.clear();
    legacy.validate().unwrap();
    assert_eq!(legacy.dns.client_enabled, None);
    assert!(!legacy.dns.system_resolver_enabled());
    legacy.dns.client_enabled = Some(true);
    assert!(legacy.validate().unwrap_err().contains("upstream"));
}

fn advanced_dns() -> Policy {
    serde_json::from_str(include_str!("policy-fixtures/dns-advanced.json")).unwrap()
}

#[test]
fn typed_dns_records_and_conditional_forwarding_compile_for_both_resolvers() {
    let policy = advanced_dns();
    let shared = policy::compile_dnsmasq(&policy).unwrap();
    let mut dedicated = policy.clone();
    dedicated.dns.enabled = false;
    let system = policy::compile_system_dns(&dedicated).unwrap();
    for config in [&shared, &system] {
        for line in [
            "cname=router.home.arpa,aegis.home.arpa\n",
            "cname=gateway.home.arpa,router.home.arpa\n",
            "ptr-record=9.50.168.192.in-addr.arpa,upstream.home.arpa\n",
            "ptr-record=9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa,upstream.home.arpa\n",
            "srv-host=_sip._tcp.home.arpa,aegis.home.arpa,5060,10,20\n",
            "txt-record=_dmarc.home.arpa,\"v=DMARC1; note=\\\"private, #1\\\"; path=C:\\\\dns\"\n",
            "server=/corp.example/192.168.50.9\n",
            "server=/corp.example/2001:db8::9\n",
            "server=/public.example/192.168.50.9\n",
            "rebind-domain-ok=/corp.example/\n",
        ] { assert!(config.contains(line), "Missing {line}"); }
        assert!(!config.contains("rebind-domain-ok=/public.example/"));
        assert_eq!(config.matches("rebind-domain-ok=").count(), 1);
    }
    let mut redundant = policy;
    redundant.dns.ptr_records.push(DnsPtrRecord {
        address: "192.168.50.1".into(),
        target: "AEGIS.home.arpa".into(),
    });
    assert!(!policy::compile_dnsmasq(&redundant)
        .unwrap()
        .contains("ptr-record=1.50.168.192.in-addr.arpa,"));
}

#[test]
fn dns_record_validation_rejects_injection_cycles_conflicts_and_upstream_aliases() {
    let invalid: Vec<Box<dyn Fn(&mut policy::DnsConfig)>> = vec![
        Box::new(|d| d.aliases[0].name = "x\ninterface=wan0".into()),
        Box::new(|d| d.aliases[0].target = "8.8.8.8#53".into()),
        Box::new(|d| d.aliases[0].target = "upstream-only.example".into()),
        Box::new(|d| d.aliases[0].target = "gateway.home.arpa".into()),
        Box::new(|d| {
            d.aliases.push(DnsAlias {
                name: "ROUTER.home.arpa".into(),
                target: "aegis.home.arpa".into(),
            })
        }),
        Box::new(|d| d.aliases[0].name = "aegis.home.arpa".into()),
        Box::new(|d| d.aliases[0].name = "9.50.168.192.in-addr.arpa".into()),
        Box::new(|d| {
            d.txt_records.push(DnsTxtRecord {
                name: "router.home.arpa".into(),
                text: "conflicts with CNAME".into(),
            })
        }),
        Box::new(|d| d.ptr_records[0].target = "host.home.arpa\nserver=8.8.8.8".into()),
        Box::new(|d| d.ptr_records.push(d.ptr_records[0].clone())),
        Box::new(|d| {
            d.ptr_records.push(DnsPtrRecord {
                address: "192.168.50.1".into(),
                target: "wrong.home.arpa".into(),
            })
        }),
        Box::new(|d| d.srv_records[0].name = "sip._tcp.home.arpa".into()),
        Box::new(|d| d.srv_records[0].target = "router.home.arpa".into()),
        Box::new(|d| d.srv_records[0].port = 0),
        Box::new(|d| d.srv_records.push(d.srv_records[0].clone())),
        Box::new(|d| d.txt_records[0].text = "injected\ninterface=wan0".into()),
        Box::new(|d| d.txt_records[0].text = "x".repeat(1025)),
        Box::new(|d| d.txt_records.push(d.txt_records[0].clone())),
        Box::new(|d| d.txt_records[0].name = "bad,owner.home.arpa".into()),
    ];
    for (index, edit) in invalid.into_iter().enumerate() {
        let mut policy = advanced_dns();
        edit(&mut policy.dns);
        assert!(policy.validate().is_err(), "mutation {index} accepted");
    }
    let mut policy = advanced_dns();
    policy.dhcp_reservations.push(DhcpReservation {
        hostname: "router".into(),
        ..reservation()
    });
    assert!(policy.validate().unwrap_err().contains("CNAME"));
    policy.dhcp_reservations.clear();
    policy.dns.aliases = (0..511)
        .map(|n| DnsAlias {
            name: format!("h{n}.home.arpa"),
            target: "aegis.home.arpa".into(),
        })
        .collect();
    assert!(policy.validate().unwrap_err().contains("512"));
}

#[test]
fn conditional_forwarding_rejects_resolver_loops_duplicate_zones_and_raw_config() {
    for domain in [
        "home.arpa",
        "HOME.ARPA",
        "corp.example\ninterface=wan0",
        "corp.example/8.8.8.8",
        "*.example",
    ] {
        let mut policy = advanced_dns();
        policy.dns.forward_zones[0].domain = domain.into();
        assert!(policy.validate().is_err(), "{domain}");
    }
    for address in [
        "192.168.50.1",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "fe80::1",
        "255.255.255.255",
        "8.8.8.8#5353",
        "8.8.8.8\ninterface=wan0",
    ] {
        let mut policy = advanced_dns();
        policy.dns.forward_zones[0].servers = vec![address.into()];
        assert!(policy.validate().is_err(), "{address}");
    }
    let mut policy = advanced_dns();
    policy.dns.forward_zones.push(DnsForwardZone {
        domain: "CORP.EXAMPLE".into(),
        servers: vec!["8.8.8.8".into()],
        allow_private_answers: false,
    });
    assert!(policy.validate().is_err());
    policy.dns.forward_zones.pop();
    policy.dns.forward_zones[0].servers =
        vec!["2001:db8::9".into(), "2001:0db8:0:0:0:0:0:9".into()];
    assert!(policy
        .validate()
        .unwrap_err()
        .contains("Duplicate conditional"));
    policy.dns.forward_zones[0].servers.clear();
    assert!(policy.validate().is_err());
    policy.dns.forward_zones = (0..33)
        .map(|n| DnsForwardZone {
            domain: format!("z{n}.example"),
            servers: vec!["8.8.8.8".into()],
            allow_private_answers: false,
        })
        .collect();
    assert!(policy.validate().unwrap_err().contains("32"));
}

#[test]
fn nested_forwarding_cannot_claim_protection_under_a_parent_rebind_exception() {
    let mut policy = advanced_dns();
    policy.dns.forward_zones.push(DnsForwardZone {
        domain: "secure.CORP.example".into(),
        servers: vec!["8.8.8.8".into()],
        allow_private_answers: false,
    });
    assert!(policy.validate().unwrap_err().contains("parent exception"));
    policy
        .dns
        .forward_zones
        .last_mut()
        .unwrap()
        .allow_private_answers = true;
    policy.validate().unwrap();
    policy.dns.forward_zones[0].allow_private_answers = false;
    let config = policy::compile_dnsmasq(&policy).unwrap();
    assert!(config.contains("rebind-domain-ok=/secure.CORP.example/\n"));
    assert!(!config.contains("rebind-domain-ok=/corp.example/\n"));
    policy.dns.forward_zones[0].allow_private_answers = true;
    let sibling = policy.dns.forward_zones.last_mut().unwrap();
    sibling.domain = "notcorp.example".into();
    sibling.allow_private_answers = false;
    policy.validate().unwrap();
}

#[test]
fn dns_owner_names_support_directory_service_labels_and_empty_txt_data() {
    let mut policy = advanced_dns();
    policy.dns.aliases[0].name = "selector._domainkey.home.arpa".into();
    policy.dns.aliases[1].target = "selector._domainkey.home.arpa".into();
    policy.dns.srv_records[0].name = "_ldap._tcp.dc._msdcs.corp.example".into();
    policy.dns.forward_zones[0].domain = "_msdcs.corp.example".into();
    policy.dns.txt_records[0].text.clear();
    let config = policy::compile_dnsmasq(&policy).unwrap();
    assert!(config.contains("cname=selector._domainkey.home.arpa,aegis.home.arpa\n"));
    assert!(config.contains("srv-host=_ldap._tcp.dc._msdcs.corp.example,"));
    assert!(config.contains("server=/_msdcs.corp.example/192.168.50.9\n"));
    assert!(config.contains("txt-record=_dmarc.home.arpa,\"\"\n"));
}

#[test]
fn dhcp_typed_options_preserve_the_default_route_when_option_121_is_used() {
    let mut policy = advanced_dns();
    let config = policy::compile_dnsmasq(&policy).unwrap();
    assert!(config.contains("dhcp-option=tag:lan0,option:domain-name,home.arpa\n"));
    assert!(config.contains("dhcp-option=tag:lan0,option:ntp-server,192.168.50.2\n"));
    assert!(config.contains("dhcp-option=tag:lan0,option:classless-static-route,10.20.0.0/16,192.168.50.2,0.0.0.0/0,192.168.50.1\n"));
    policy.dhcp[0].classless_routes.push(DhcpClasslessRoute {
        destination: "0.0.0.0/0".into(),
        gateway: "192.168.50.3".into(),
    });
    let config = policy::compile_dnsmasq(&policy).unwrap();
    assert!(config.contains("0.0.0.0/0,192.168.50.3\n"));
    assert!(!config.contains("0.0.0.0/0,192.168.50.1"));
    policy.dhcp[0].classless_routes.clear();
    assert!(!policy::compile_dnsmasq(&policy)
        .unwrap()
        .contains("option:classless-static-route"));
}

#[test]
fn dhcp_options_reject_injection_invalid_next_hops_and_ambiguous_routes() {
    let invalid: Vec<Box<dyn Fn(&mut policy::DhcpPool)>> = vec![
        Box::new(|p| p.domain_name = Some("home.arpa\ninterface=wan0".into())),
        Box::new(|p| p.ntp_servers = vec!["127.0.0.1".into()]),
        Box::new(|p| p.ntp_servers = vec!["::1".into()]),
        Box::new(|p| p.ntp_servers.push(p.ntp_servers[0].clone())),
        Box::new(|p| p.dns_servers.push(p.dns_servers[0].clone())),
        Box::new(|p| p.classless_routes[0].destination = "10.20.0.1/16".into()),
        Box::new(|p| p.classless_routes[0].destination = "::/0".into()),
        Box::new(|p| p.classless_routes[0].destination = "224.0.0.0/4".into()),
        Box::new(|p| p.classless_routes[0].destination = "127.0.0.0/8".into()),
        Box::new(|p| p.classless_routes[0].destination = "0.0.0.0/8".into()),
        Box::new(|p| p.classless_routes[0].destination = "255.255.255.255/32".into()),
        Box::new(|p| p.classless_routes[0].destination = "10.20.0.0/16\ninterface=wan0".into()),
        Box::new(|p| p.classless_routes[0].gateway = "192.168.99.2".into()),
        Box::new(|p| p.classless_routes[0].gateway = "192.168.50.0".into()),
        Box::new(|p| p.classless_routes[0].gateway = "192.168.50.255".into()),
        Box::new(|p| p.classless_routes[0].gateway = "0.0.0.0".into()),
        Box::new(|p| p.classless_routes.push(p.classless_routes[0].clone())),
    ];
    for (index, edit) in invalid.into_iter().enumerate() {
        let mut policy = advanced_dns();
        edit(&mut policy.dhcp[0]);
        assert!(policy.validate().is_err(), "mutation {index} accepted");
    }
}

#[test]
fn launcher_owned_lease_storage_matches_api_and_cannot_be_overridden_by_policy_output() {
    // This is an integration contract across compiler, supervised daemon
    // launch and API readback. A duplicate config-file option silently wins
    // over dnsmasq's command line and previously broke persistent lease reads.
    let startup = include_str!("../appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis");
    let data = startup
        .lines()
        .find_map(|line| line.strip_prefix("data="))
        .expect("launcher declares its persistent data directory");
    let launch = startup
        .lines()
        .find(|line| line.trim_start().starts_with("dnsmasq --conf-file="))
        .expect("supervised dnsmasq invocation");
    assert!(launch.contains("--user=nobody --group=nogroup"));
    let lease_argument = launch
        .split_ascii_whitespace()
        .find_map(|argument| argument.strip_prefix("--dhcp-leasefile=\"$data/"))
        .and_then(|argument| argument.strip_suffix('"'))
        .expect("launcher explicitly owns the DHCP lease path");
    assert_eq!(
        format!("{data}/{lease_argument}"),
        services::DHCP_LEASE_FILE
    );

    let normal = Policy::example();
    let mut dhcp_only = normal.clone();
    dhcp_only.dns.enabled = false;
    dhcp_only.dns.listen_interfaces.clear();
    let mut dns_only = normal.clone();
    dns_only.dhcp.clear();
    for policy in [normal, dhcp_only, dns_only] {
        let compiled = policy::compile_dnsmasq(&policy).unwrap();
        assert!(
            compiled.lines().all(|line| {
                !matches!(
                    line.trim().split('=').next(),
                    Some("dhcp-leasefile" | "leasefile-ro")
                )
            }),
            "policy output must not override the launcher's lease storage or disable writes"
        );
    }
}

#[test]
fn dns_cache_ttl_dualstack_records_and_reservations_compile_without_raw_options() {
    let mut policy = Policy::example();
    policy.dns.cache_size = 8192;
    policy.dns.local_ttl = 300;
    policy.dns.listen_mode = "manual".into();
    policy.dns.upstream_mode = "manual".into();
    policy.dns.local_records.extend([
        DnsRecord {
            name: "printer.home.arpa".into(),
            address: "192.168.50.20".into(),
        },
        DnsRecord {
            name: "printer.home.arpa".into(),
            address: "2001:db8::20".into(),
        },
    ]);
    policy.dhcp_reservations.push(reservation());
    let config = policy::compile_dnsmasq(&policy).unwrap();
    assert!(config.contains("cache-size=8192\n"));
    assert!(config.contains("local-ttl=300\n"));
    assert!(config.contains("host-record=printer.home.arpa,192.168.50.20\n"));
    assert!(config.contains("host-record=printer.home.arpa,2001:db8::20\n"));
    assert!(config.contains("dhcp-host=tag:lan0,02:11:22:33:44:55,192.168.50.20,printer\n"));
    assert!(!config.contains("interface=wan0\n"));
    policy
        .dns
        .local_records
        .push(policy.dns.local_records.last().unwrap().clone());
    assert!(policy.validate().is_err());
}

#[test]
fn service_boundaries_reject_wan_bindings_resolver_loops_and_unbounded_values() {
    let base = Policy::example();
    let invalid_dns: Vec<Box<dyn Fn(&mut policy::DnsConfig)>> = vec![
        Box::new(|d| d.listen_interfaces.push("wan0".into())),
        Box::new(|d| d.upstream_servers = vec!["192.168.50.1".into()]),
        Box::new(|d| d.upstream_servers = vec!["1.1.1.1".into(), "1.1.1.1".into()]),
        Box::new(|d| d.cache_size = 65537),
        Box::new(|d| {
            d.cache_size = 149;
            d.dnssec = true;
        }),
        Box::new(|d| d.local_ttl = 86401),
        Box::new(|d| d.local_domain = "home.arpa\ninterface=wan0".into()),
        Box::new(|d| d.listen_mode = "all".into()),
        Box::new(|d| d.upstream_mode = "shell".into()),
    ];
    for edit in invalid_dns {
        let mut policy = base.clone();
        edit(&mut policy.dns);
        assert!(policy.validate().is_err());
    }
    let mut policy = base.clone();
    policy.interfaces[1].zone = "wan".into();
    policy.ai.allowed_zones.clear();
    policy.dns.enabled = false;
    policy.dns.listen_interfaces.clear();
    assert!(policy.validate().unwrap_err().contains("DHCP server"));
    for dns in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"] {
        let mut policy = base.clone();
        policy.dhcp[0].dns_servers = vec![dns.into()];
        assert!(policy.validate().is_err(), "{dns}");
    }
}

#[test]
fn reservations_are_validated_per_scope_and_preserved_while_server_is_inactive() {
    let base = Policy::example();
    for mac in [
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
        "01:11:22:33:44:55",
        "02:11:22:33:44:zz",
        "02:11:22:33:44:55\n",
    ] {
        let mut policy = base.clone();
        let mut item = reservation();
        item.mac = mac.into();
        policy.dhcp_reservations.push(item);
        assert!(policy.validate().is_err(), "{mac}");
    }
    for address in [
        "192.168.50.1",
        "192.168.50.0",
        "192.168.50.255",
        "192.168.99.20",
        "127.0.0.2",
        "224.0.0.2",
        "::1",
    ] {
        let mut policy = base.clone();
        let mut item = reservation();
        item.address = address.into();
        policy.dhcp_reservations.push(item);
        assert!(policy.validate().is_err(), "{address}");
    }
    let mut policy = base;
    policy.dhcp_reservations.push(reservation());
    policy.validate().unwrap();
    let mut duplicate = reservation();
    duplicate.mac.make_ascii_uppercase();
    duplicate.address = "192.168.50.21".into();
    duplicate.hostname = "another-printer".into();
    policy.dhcp_reservations.push(duplicate);
    assert!(policy.validate().is_err());
    policy.dhcp_reservations.pop();
    policy.dhcp.clear();
    policy.interfaces[1].dhcp_client = true;
    policy.interfaces[1].addresses = vec!["192.168.7.45/24".into()];
    policy.validate().unwrap();
    assert!(!policy::compile_dnsmasq(&policy)
        .unwrap()
        .contains("dhcp-host="));
    assert_eq!(policy.dhcp_reservations.len(), 1);
}

#[test]
fn short_and_fully_qualified_reservation_names_cannot_duplicate_the_same_dns_name() {
    let mut policy = Policy::example();
    policy.dhcp_reservations.push(reservation());
    policy.dhcp_reservations.push(DhcpReservation {
        mac: "02:11:22:33:44:56".into(),
        address: "192.168.50.21".into(),
        hostname: "PRINTER.home.arpa".into(),
        ..reservation()
    });
    assert!(policy
        .validate()
        .unwrap_err()
        .contains("duplicate DHCP reservation hostname"));
}

#[test]
fn disabling_dns_keeps_explicit_dhcp_domain_and_reservations() {
    let mut policy = Policy::example();
    policy.dns.enabled = false;
    policy.dns.listen_interfaces.clear();
    policy.dhcp_reservations.push(reservation());
    let config = policy::compile_dnsmasq(&policy).unwrap();
    assert!(config.contains("port=0\ndomain=home.arpa\n"));
    assert!(!config.contains("server="));
    assert!(config.contains("dhcp-host=tag:lan0,"));
}

#[test]
fn ip_protocols_use_native_numeric_matches_and_correct_family_guards() {
    for (protocol, native) in [
        ("gre", "meta l4proto 47"),
        ("esp", "meta l4proto 50"),
        ("ah", "ip protocol 51"),
        ("igmp", "ip protocol 2"),
        ("sctp", "meta l4proto 132"),
        ("udplite", "meta l4proto 136"),
        ("ipip", "meta l4proto 4"),
        ("ipv6", "meta l4proto 41"),
        ("ospf", "meta l4proto 89"),
        ("pim", "meta l4proto 103"),
        ("vrrp", "meta l4proto 112"),
    ] {
        let mut policy = Policy::example();
        policy.rules[0].protocol = protocol.into();
        assert!(
            policy::compile_nft(&policy, &[], 1)
                .unwrap()
                .contains(native),
            "{protocol}"
        );
    }
    for protocol in ["icmp", "igmp", "ah"] {
        let mut policy = Policy::example();
        policy.rules[0].family = "ip6".into();
        policy.rules[0].source.clear();
        policy.rules[0].protocol = protocol.into();
        assert!(policy.validate().is_err());
    }
}

#[test]
fn stateful_port_ranges_compile_and_cannot_overlap_or_escape_protocol_constraints() {
    let mut policy = Policy::example();
    let rule = &mut policy.rules[0];
    rule.protocol = "sctp".into();
    rule.destination_ports = vec![3868];
    rule.destination_port_ranges = vec![PortRange {
        start: 5000,
        end: 5100,
    }];
    rule.source_port_ranges = vec![PortRange {
        start: 1024,
        end: 65535,
    }];
    rule.connection_states = vec!["new".into(), "established".into()];
    let compiled = policy::compile_nft(&policy, &[], 1).unwrap();
    assert!(compiled.contains(
        "ct state { new, established } sctp sport { 1024-65535 } sctp dport { 3868, 5000-5100 }"
    ));
    policy.rules[0].destination_ports.push(5001);
    assert!(policy.validate().is_err());
    policy.rules[0].destination_ports.pop();
    policy.rules[0].protocol = "gre".into();
    assert!(policy.validate().is_err());
    policy.rules[0].protocol = "tcp".into();
    policy.rules[0].connection_states.push("established".into());
    assert!(policy.validate().is_err());
}

#[test]
fn redirect_runs_in_prerouting_and_cannot_target_management_or_wan() {
    let mut policy = Policy::example();
    policy.nat.push(NatRule {
        id: "lan-dns-redirect".into(),
        kind: "redirect".into(),
        source: "192.168.50.0/24".into(),
        destination: String::new(),
        in_interface: "lan0".into(),
        out_interface: String::new(),
        protocol: "udp".into(),
        destination_port: Some(53),
        to_address: String::new(),
        to_port: Some(53),
        enabled: true,
    });
    let compiled = policy::compile_nft(&policy, &[], 1).unwrap();
    let nat = compiled.split("table ip aegis_nat {").nth(1).unwrap();
    assert!(nat.find("redirect to :53").unwrap() < nat.find("chain postrouting").unwrap());
    for port in [22, policy.management.https_port] {
        policy.nat[1].to_port = Some(port);
        assert!(policy.validate().is_err());
    }
    policy.nat[1].to_port = Some(53);
    policy.nat[1].in_interface = "wan0".into();
    assert!(policy.validate().is_err());
}

#[test]
fn lease_reader_is_bounded_and_distinguishes_observation_from_configuration() {
    let mut policy = Policy::example();
    policy.dhcp_reservations.push(reservation());
    let data = b"2000 02:11:22:33:44:55 192.168.50.20 printer *\n900 02:11:22:33:44:56 192.168.50.21 old-host *\n0 02:11:22:33:44:57 192.168.50.22 * *\nwrong line\n2000 ff:ff:ff:ff:ff:ff 192.168.50.25 bad *\n";
    let parsed = services::parse_leases(data, &policy, 1000);
    assert_eq!(parsed["entries"].as_array().unwrap().len(), 3);
    assert_eq!(parsed["skipped"], 2);
    assert_eq!(parsed["active"], 2);
    assert_eq!(parsed["entries"][0]["interface"], "lan0");
    assert_eq!(parsed["entries"][0]["reserved"], true);
    assert_eq!(parsed["entries"][0]["remaining_seconds"], 1000);
    assert_eq!(parsed["entries"][1]["active"], false);
    assert!(parsed["entries"][2]["expires_at"].is_null());
    let lab = services::status(&policy, false);
    assert_eq!(lab["dnsmasq"]["available"], false);
    assert_eq!(lab["dns_capabilities"]["build"]["available"], false);
    assert!(lab["dns_capabilities"]["dnssec"]["build_supported"].is_null());
    assert!(lab["dns_capabilities"]["dnssec"]["trust_anchors_present"].is_null());
    assert_eq!(
        lab["dns_capabilities"]["dnssec"]["ready_for_native_validation"],
        false
    );
    assert_eq!(
        lab["dns_capabilities"]["dnssec"]["cryptographic_validation_tested"],
        false
    );
    assert_eq!(lab["leases"]["available"], false);
    assert!(lab["leases"]["entries"].as_array().unwrap().is_empty());
}

#[test]
fn service_save_persists_uses_network_confirmation_and_restores_on_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns.clone();
    dns.cache_size = 2048;
    dns.upstream_mode = "manual".into();
    let staged = runtime
        .configure_services(
            dns.clone(),
            before.dhcp.clone(),
            vec![reservation()],
            before.revision,
        )
        .unwrap();
    assert_eq!(staged["changed"], true);
    assert_eq!(staged["confirmation_workspace"], "interfaces");
    let after = runtime.snapshot().unwrap();
    assert!(after.pending_policy.is_none());
    assert_eq!(after.policy.dns, dns);
    assert_eq!(after.policy.dhcp_reservations.len(), 1);
    assert!(!runtime.network_status().unwrap()["pending"].is_null());
    assert!(runtime
        .configure_services(
            dns.clone(),
            before.dhcp.clone(),
            vec![],
            after.policy.revision
        )
        .is_err());
    runtime.rollback_network().unwrap();
    let rolled_back = runtime.snapshot().unwrap().policy;
    assert_eq!(rolled_back.dns, before.dns);
    assert!(rolled_back.dhcp_reservations.is_empty());
    assert!(rolled_back.revision > after.policy.revision);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("generated/dnsmasq.conf")).unwrap(),
        policy::compile_dnsmasq(&rolled_back).unwrap()
    );
    assert!(runtime.network_status().unwrap()["pending"].is_null());
    let staged = runtime
        .configure_services(
            dns.clone(),
            before.dhcp,
            vec![reservation()],
            rolled_back.revision,
        )
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    drop(runtime);
    let reopened = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    assert_eq!(reopened.snapshot().unwrap().policy.dns, dns);
    assert_eq!(
        reopened.services_status().unwrap()["dhcp_reservations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn dedicated_resolver_configuration_is_persisted_confirmed_and_removed_on_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns.clone();
    dns.enabled = false;
    dns.client_enabled = Some(true);
    dns.listen_interfaces.clear();
    runtime
        .configure_services(dns.clone(), before.dhcp.clone(), vec![], before.revision)
        .unwrap();
    assert_eq!(
        runtime.services_status().unwrap()["system_dns"]["mode"],
        "dedicated"
    );
    let generated = dir.path().join("generated/system-dns.conf");
    assert!(std::fs::read_to_string(&generated)
        .unwrap()
        .contains("server=1.1.1.1\n"));
    runtime.rollback_network().unwrap();
    let rollback = runtime.snapshot().unwrap().policy;
    assert_eq!(rollback.dns, before.dns);
    assert_eq!(
        std::fs::read_to_string(&generated).unwrap(),
        policy::compile_system_dns(&rollback).unwrap()
    );
    assert!(std::fs::read_to_string(&generated)
        .unwrap()
        .contains("port=0\n"));
    let staged = runtime
        .configure_services(dns.clone(), rollback.dhcp, vec![], rollback.revision)
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    drop(runtime);
    let reopened = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    assert_eq!(reopened.snapshot().unwrap().policy.dns, dns);
    assert_eq!(
        reopened.services_status().unwrap()["system_dns"]["mode"],
        "dedicated"
    );
}

#[test]
fn disabling_server_updates_network_preference_and_preserves_inactive_reservations() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let staged = runtime
        .configure_services(before.dns, vec![], vec![reservation()], before.revision)
        .unwrap();
    let view = runtime.network_status().unwrap();
    let lan = view["config"]["interfaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "lan0")
        .unwrap();
    assert_eq!(lan["dhcp_server"], false);
    assert_eq!(
        runtime.snapshot().unwrap().policy.dhcp_reservations.len(),
        1
    );
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
}

#[test]
fn invalid_or_stale_service_candidate_never_creates_a_restart_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns.clone();
    dns.listen_interfaces = vec!["wan0".into()];
    assert!(runtime
        .configure_services(dns, before.dhcp.clone(), vec![], before.revision)
        .is_err());
    assert!(!aegis::network::has_pending(dir.path()).unwrap());
    assert_eq!(runtime.snapshot().unwrap().policy, before);
    assert!(runtime
        .configure_services(
            before.dns.clone(),
            before.dhcp.clone(),
            vec![],
            before.revision + 1
        )
        .is_err());
    assert!(!aegis::network::has_pending(dir.path()).unwrap());
    assert_eq!(
        runtime
            .configure_services(before.dns, before.dhcp, vec![], before.revision)
            .unwrap()["changed"],
        false
    );
}

#[test]
fn service_scope_follows_a_confirmed_lab_interface_rename_without_losing_custom_pool() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let config: aegis::network::NetworkConfig =
        serde_json::from_value(runtime.network_status().unwrap()["config"].clone()).unwrap();
    let staged = runtime
        .stage_network(config.clone(), config.revision)
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns.clone();
    dns.listen_mode = "manual".into();
    dns.upstream_mode = "manual".into();
    let mut pools = before.dhcp.clone();
    pools[0].start = "192.168.0.110".into();
    pools[0].end = "192.168.0.125".into();
    pools[0].lease_seconds = 3600;
    let mut reservation = reservation();
    reservation.address = "192.168.0.20".into();
    let staged = runtime
        .configure_services(dns, pools, vec![reservation], before.revision)
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let mut config: aegis::network::NetworkConfig =
        serde_json::from_value(runtime.network_status().unwrap()["config"].clone()).unwrap();
    config
        .interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .name = "office0".into();
    let staged = runtime
        .stage_network(config.clone(), config.revision)
        .unwrap();
    let after = runtime.snapshot().unwrap().policy;
    assert!(after.interfaces.iter().any(|i| i.name == "office0"));
    assert_eq!(after.dns.listen_interfaces, vec!["office0"]);
    assert_eq!(after.dhcp[0].interface, "office0");
    assert_eq!(after.dhcp[0].start, "192.168.0.110");
    assert_eq!(after.dhcp[0].end, "192.168.0.125");
    assert_eq!(after.dhcp[0].lease_seconds, 3600);
    assert_eq!(after.dhcp_reservations[0].interface, "office0");
    assert_eq!(after.ips.interfaces, vec!["office0"]);
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let mut dns = after.dns;
    dns.local_ttl = 120;
    let staged = runtime
        .configure_services(dns, after.dhcp, after.dhcp_reservations, after.revision)
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(runtime.services_status().unwrap()["dns"]["local_ttl"], 120);
}

#[test]
fn domain_edit_moves_only_the_managed_appliance_record() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns;
    dns.local_domain = "office.example".into();
    dns.local_records.push(DnsRecord {
        name: "custom.home.arpa".into(),
        address: "192.168.50.20".into(),
    });
    let staged = runtime
        .configure_services(dns, before.dhcp, vec![], before.revision)
        .unwrap();
    let after = runtime.snapshot().unwrap().policy;
    assert!(!after
        .dns
        .local_records
        .iter()
        .any(|r| r.name == "aegis.home.arpa"));
    assert!(after
        .dns
        .local_records
        .iter()
        .any(|r| r.name == "aegis.office.example" && r.address == "192.168.50.1"));
    assert!(after
        .dns
        .local_records
        .iter()
        .any(|r| r.name == "custom.home.arpa"));
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
}

#[test]
fn domain_edit_preserves_operator_names_and_moves_references_to_the_managed_host() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns.clone();
    dns.aliases.push(DnsAlias {
        name: "console.home.arpa".into(),
        target: "aegis.home.arpa".into(),
    });
    dns.ptr_records.push(DnsPtrRecord {
        address: "192.168.50.1".into(),
        target: "aegis.home.arpa".into(),
    });
    dns.srv_records.push(DnsSrvRecord {
        name: "_https._tcp.home.arpa".into(),
        target: "aegis.home.arpa".into(),
        port: 8443,
        priority: 0,
        weight: 0,
    });
    let staged = runtime
        .configure_services(dns, before.dhcp, vec![], before.revision)
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns;
    dns.local_domain = "office.example".into();
    let staged = runtime
        .configure_services(dns, before.dhcp, vec![], before.revision)
        .unwrap();
    let after = runtime.snapshot().unwrap().policy;
    assert_eq!(after.dns.aliases[0].name, "console.home.arpa");
    assert_eq!(after.dns.aliases[0].target, "aegis.office.example");
    assert_eq!(after.dns.ptr_records[0].target, "aegis.office.example");
    assert_eq!(after.dns.srv_records[0].name, "_https._tcp.home.arpa");
    assert_eq!(after.dns.srv_records[0].target, "aegis.office.example");
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
}

#[test]
fn domain_edit_retains_all_managed_addresses_and_deduplicates_equivalent_ipv6() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let mut prepared = runtime.snapshot().unwrap().policy;
    prepared.interfaces[1]
        .addresses
        .push("2001:db8::1/64".into());
    prepared.dns.local_records.extend([
        DnsRecord {
            name: "aegis.home.arpa".into(),
            address: "2001:0db8:0:0:0:0:0:1".into(),
        },
        DnsRecord {
            name: "AEGIS.office.example".into(),
            address: "2001:db8::1".into(),
        },
    ]);
    prepared.dns.ptr_records.push(DnsPtrRecord {
        address: "2001:db8::1".into(),
        target: "aegis.home.arpa".into(),
    });
    let revision = prepared.revision;
    let staged = runtime.replace_policy(prepared, revision).unwrap();
    runtime
        .confirm(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns;
    dns.local_domain = "office.example".into();
    let staged = runtime
        .configure_services(dns, before.dhcp, vec![], before.revision)
        .unwrap();
    let after = runtime.snapshot().unwrap().policy;
    let records = after
        .dns
        .local_records
        .iter()
        .filter(|r| r.name.eq_ignore_ascii_case("aegis.office.example"))
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert!(records.iter().any(|r| r.address == "192.168.50.1"));
    assert!(records
        .iter()
        .any(|r| r.name == "AEGIS.office.example" && r.address == "2001:db8::1"));
    assert!(!after
        .dns
        .local_records
        .iter()
        .any(|r| r.name.eq_ignore_ascii_case("aegis.home.arpa")));
    assert_eq!(after.dns.ptr_records[0].target, "aegis.office.example");
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
}

#[test]
fn domain_edit_preserves_still_valid_operator_targets_but_updates_moved_address_ptrs() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut dns = before.dns;
    dns.local_records.push(DnsRecord {
        name: "aegis.home.arpa".into(),
        address: "192.168.50.20".into(),
    });
    dns.aliases.push(DnsAlias {
        name: "console.home.arpa".into(),
        target: "aegis.home.arpa".into(),
    });
    dns.srv_records.push(DnsSrvRecord {
        name: "_https._tcp.home.arpa".into(),
        target: "aegis.home.arpa".into(),
        port: 8443,
        priority: 0,
        weight: 0,
    });
    dns.ptr_records.push(DnsPtrRecord {
        address: "192.168.50.1".into(),
        target: "aegis.home.arpa".into(),
    });
    dns.local_domain = "office.example".into();
    let staged = runtime
        .configure_services(dns, before.dhcp, vec![], before.revision)
        .unwrap();
    let after = runtime.snapshot().unwrap().policy;
    assert!(after
        .dns
        .local_records
        .iter()
        .any(|r| r.name == "aegis.home.arpa" && r.address == "192.168.50.20"));
    assert_eq!(after.dns.aliases[0].target, "aegis.home.arpa");
    assert_eq!(after.dns.srv_records[0].target, "aegis.home.arpa");
    assert_eq!(after.dns.ptr_records[0].target, "aegis.office.example");
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
}

#[test]
fn inspection_requires_managed_intact_rules_then_persists_full_queue_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/unused/nft".into()).unwrap();
    let before = runtime.snapshot().unwrap().policy;
    let mut ips = before.ips.clone();
    ips.enabled = true;
    ips.interfaces = vec!["lan0".into(), "wan0".into()];
    ips.queue_num = 42;
    ips.fail_open = true;
    assert!(runtime
        .configure_inspection(ips.clone(), before.revision)
        .is_err());
    assert!(!aegis::network::has_pending(dir.path()).unwrap());
    let store = DetectionStore::new(dir.path(), false);
    let candidate = store.stage(CandidateInput {
        expected_revision: 1, source_id: "manual".into(), label: "Inspection lifecycle test".into(),
        rules: "alert dns any any -> any any (msg:\"Benign marker fixture\"; dns.query; content:\"test.invalid\"; sid:910001; rev:1;)\n".into(),
        disabled_sids: vec![], disabled_categories: vec![],
    }).unwrap();
    store
        .activate(ActivateInput {
            expected_revision: candidate["revision"].as_u64().unwrap(),
            candidate_id: candidate["candidate"]["id"].as_str().unwrap().into(),
        })
        .unwrap();
    let rules_path = dir.path().join("sensor/local.rules");
    let original = std::fs::read(&rules_path).unwrap();
    std::fs::write(&rules_path, b"alert tcp any any -> any any (sid:9999;)\n").unwrap();
    assert!(runtime
        .configure_inspection(ips.clone(), before.revision)
        .is_err());
    std::fs::write(&rules_path, original).unwrap();
    let staged = runtime
        .configure_inspection(ips.clone(), before.revision)
        .unwrap();
    assert_eq!(runtime.snapshot().unwrap().policy.ips, ips);
    assert!(runtime
        .export_nft()
        .unwrap()
        .contains("queue num 42 bypass"));
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let revision = runtime.snapshot().unwrap().policy.revision;
    assert!(runtime.configure_sensor(false, revision).unwrap()["commit_id"].is_string());
    runtime.rollback_network().unwrap();
    assert_eq!(runtime.snapshot().unwrap().policy.ips, ips);
}
