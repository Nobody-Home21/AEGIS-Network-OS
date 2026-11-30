use aegis::policy::*;

#[test]
fn atomic_owned_tables_do_not_flush_foreign_firewalls() {
    let nft = compile_nft(&Policy::example(), &[], 1000).unwrap();
    assert!(nft.contains("add table inet aegis\ndelete table inet aegis\ntable inet aegis"));
    assert!(nft.contains("add table ip aegis_nat\ndelete table ip aegis_nat\ntable ip aegis_nat"));
    assert!(!nft.contains("flush ruleset"));
    assert!(!nft.contains("flow add"));
    assert!(nft.contains("policy drop"));
    assert!(nft.contains("oifname \"wan0\" ip saddr 192.168.50.0/24 counter masquerade"));
    assert!(!nft
        .split("table ip aegis_nat {")
        .nth(1)
        .unwrap()
        .contains("meta nfproto"));
}

#[test]
fn logging_limit_does_not_change_rule_verdict() {
    let mut p = Policy::example();
    p.rules[0].log = true;
    p.rules[0].action = "drop".into();
    let nft = compile_nft(&p, &[], 1000).unwrap();
    let lines: Vec<_> = nft
        .lines()
        .filter(|l| l.contains("aegis:lan-internet") || l.contains("manual:lan-internet"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("limit rate") && !lines[0].contains("counter drop"));
    assert!(lines[1].contains("counter drop") && !lines[1].contains("limit rate"));
}

#[test]
fn empty_and_dual_stack_address_lists_are_compilable() {
    let mut p = Policy::example();
    p.address_lists = vec![
        AddressList {
            name: "empty".into(),
            family: "ip".into(),
            entries: vec![],
        },
        AddressList {
            name: "v6".into(),
            family: "ip6".into(),
            entries: vec!["2001:db8::/32".into()],
        },
    ];
    let nft = compile_nft(&p, &[], 1000).unwrap();
    assert!(nft.contains("set list_empty"));
    assert!(nft.contains("set list_v6"));
    assert!(!nft.contains("elements = {  }"));
    p.rules[0].source = "@v6".into();
    assert!(p.validate().is_err());
}

#[test]
fn automatic_containment_precedes_manual_and_established_allow() {
    let p = Policy::example();
    let a = ActiveAction {
        proposal: Proposal {
            id: "a-1".into(),
            policy_revision: 1,
            action: "block_host".into(),
            target: "192.168.50.101".into(),
            duration_seconds: 100,
            reason: "validated".into(),
            evidence_ids: vec!["e-1".into(), "e-2".into()],
            zone: "lan".into(),
        },
        created_at: 1000,
        expires_at: 1100,
    };
    let nft = compile_nft(&p, &[a], 1000).unwrap();
    let f = nft.split("  chain forward {").nth(1).unwrap();
    assert!(f.find("autonomous:containment").unwrap() < f.find("manual:lan-internet").unwrap());
    assert!(
        f.find("manual:lan-internet").unwrap() < f.find("ct state established accept").unwrap()
    );
}

#[test]
fn ips_uses_a_later_chain_and_explicit_bypass_choice() {
    let mut p = Policy::example();
    p.ips.enabled = true;
    p.ips.interfaces = vec!["wan0".into(), "lan0".into()];
    let nft = compile_nft(&p, &[], 1000).unwrap();
    assert!(nft.contains("hook forward priority 10"));
    assert!(nft.contains("iifname != { \"wan0\", \"lan0\" }"));
    assert!(!nft.contains("queue num 0 bypass"));
    p.ips.fail_open = true;
    assert!(compile_nft(&p, &[], 1000)
        .unwrap()
        .contains("queue num 0 bypass"));
}

#[test]
fn invalid_filter_and_nat_combinations_are_rejected() {
    let mut p = Policy::example();
    p.rules[0].destination_ports = vec![443];
    assert!(p.validate().is_err());
    let mut p = Policy::example();
    p.nat[0].kind = "dnat".into();
    p.nat[0].to_address = "192.168.50.2".into();
    assert!(p.validate().is_err());
    let mut p = Policy::example();
    p.rules[0].source = "2001:db8::/32".into();
    assert!(p.validate().is_err());
}

#[test]
fn raw_and_mangle_are_typed_scoped_operations() {
    let mut p = Policy::example();
    p.raw.push(RawRule {
        id: "early-drop".into(),
        family: "ip".into(),
        interface: "wan0".into(),
        source: "198.51.100.0/24".into(),
        destination: "".into(),
        protocol: "any".into(),
        action: "drop".into(),
        enabled: true,
    });
    p.mangle.push(MangleRule {
        id: "clamp".into(),
        family: "ip".into(),
        chain: "forward".into(),
        interface: "lan0".into(),
        source: "".into(),
        destination: "".into(),
        protocol: "tcp".into(),
        action: "mss".into(),
        value: 1380,
        enabled: true,
    });
    let nft = compile_nft(&p, &[], 1000).unwrap();
    assert!(nft.contains("hook prerouting priority raw"));
    assert!(nft.contains("tcp option maxseg size set 1380"));
    p.raw[0].action = "notrack".into();
    assert!(p.validate().is_err());
}

#[test]
fn dns_dhcp_output_has_explicit_bounds_and_no_shell_inputs() {
    let p = Policy::example();
    let conf = compile_dnsmasq(&p).unwrap();
    assert!(conf.contains("interface=lan0"));
    assert!(!conf.contains("interface=wan0"));
    assert!(conf.contains("no-resolv"));
    assert!(conf.contains("dhcp-range=set:lan0,192.168.50.100,192.168.50.199,43200s"));
    let mut p = p;
    p.dns.local_domain = "test\nserver=8.8.8.8".into();
    assert!(compile_dnsmasq(&p).is_err());
}

#[test]
fn overlapping_pools_and_gateway_leases_are_rejected() {
    let mut p = Policy::example();
    p.dhcp[0].start = "192.168.50.1".into();
    assert!(p.validate().is_err());
    let mut p = Policy::example();
    p.dhcp[0].end = "192.168.50.255".into();
    assert!(p.validate().is_err());
    let mut p = Policy::example();
    p.dhcp[0].end = "192.168.51.1".into();
    assert!(p.validate().is_err());
    let mut p = Policy::example();
    p.interfaces.push(Interface {
        name: "lan1".into(),
        zone: "other".into(),
        addresses: vec!["192.168.50.2/24".into()],
        dhcp_client: false,
    });
    assert!(p.validate().is_err());
}

#[test]
fn enabled_dns_cannot_bind_a_dynamic_wan_interface() {
    let mut p = Policy::example();
    p.dns.listen_interfaces.push("wan0".into());
    assert!(p.validate().is_err());
}

#[test]
fn defaults_round_trip_without_loss() {
    let p = Policy::example();
    let json = serde_json::to_string(&p).unwrap();
    let parsed: Policy = serde_json::from_str(&json).unwrap();
    assert_eq!(p, parsed);
}

#[test]
fn helper_assignment_and_related_flows_are_narrowly_scoped() {
    let mut p = Policy::example();
    assert!(p.service_ports.is_empty());
    p.service_ports.push(ServicePort {
        name: "ftp-server".into(),
        helper: "ftp".into(),
        family: "ip".into(),
        protocol: "tcp".into(),
        in_interface: "lan0".into(),
        source: "192.168.50.0/24".into(),
        destination: "203.0.113.10".into(),
        port: 21,
        enabled: true,
    });
    let nft = compile_nft(&p, &[], 1000).unwrap();
    assert!(nft.contains("ct helper helper_ftp-server"));
    assert!(nft.contains("l3proto ip"));
    assert!(nft.contains("ip saddr 203.0.113.10/32 ip daddr 192.168.50.0/24 counter accept comment \"helper:ftp-server\""));
    assert!(!nft.contains("ct state established,related accept"));
    p.service_ports[0].source = "0.0.0.0/0".into();
    assert!(p.validate().is_err());
    p.service_ports[0].source = "192.168.50.0/24".into();
    p.service_ports[0].protocol = "udp".into();
    assert!(p.validate().is_err());
    p.service_ports[0].protocol = "tcp".into();
    p.service_ports[0].destination = "203.0.113.0/24".into();
    assert!(p.validate().is_err());
}

#[test]
fn dns_upstream_cannot_loop_back_into_the_same_resolver() {
    for server in ["192.168.50.1", "127.0.0.1", "::1", "224.0.0.1"] {
        let mut p = Policy::example();
        p.dns.upstream_servers = vec![server.into()];
        assert!(p.validate().is_err());
    }
}

#[test]
fn guest_fixtures_match_the_current_compiler() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file!());
    let root = source.parent().unwrap().join("policy-fixtures");
    for name in [
        "01-default",
        "02-containment-dualstack",
        "03-features-ips-closed",
        "04-features-ips-bypass",
        "05-notrack",
        "06-helpers",
        "07-services-protocols",
    ] {
        let policy: Policy =
            serde_json::from_slice(&std::fs::read(root.join(format!("{name}.json"))).unwrap())
                .unwrap();
        let actions: Vec<ActiveAction> = serde_json::from_slice(
            &std::fs::read(root.join(format!("{name}.actions.json"))).unwrap(),
        )
        .unwrap();
        let expected = std::fs::read_to_string(root.join(format!("{name}.nft"))).unwrap();
        assert_eq!(
            compile_nft(&policy, &actions, 1_800_000_000).unwrap(),
            expected,
            "Guest validation fixture drift: {name}"
        );
        if name == "07-services-protocols" {
            assert_eq!(
                compile_dnsmasq(&policy).unwrap(),
                std::fs::read_to_string(root.join("07-services-protocols.dnsmasq.conf")).unwrap()
            );
        }
    }
}
