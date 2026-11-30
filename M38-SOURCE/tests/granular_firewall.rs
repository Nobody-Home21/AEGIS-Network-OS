use aegis::{
    granular_firewall::*,
    policy::{AddressList, Policy, PortRange},
};

fn basic(id: &str) -> Rule {
    Rule {
        id: id.into(),
        family: Family::Ipv4,
        protocol: Protocol::Tcp,
        ..Default::default()
    }
}

#[test]
fn empty_defaults_and_closed_schema() {
    let policy = Policy::example();
    assert!(validate(&[], &policy).is_ok());
    assert!(emit_objects(&[], &policy).unwrap().is_empty());
    assert!(emit("input", &[], &policy).unwrap().is_empty());
    assert!(serde_json::from_str::<Rule>(r#"{"id":"safe","shell":"drop all"}"#).is_err());
    assert!(serde_json::from_str::<Rule>(r#"{"id":"safe","protocol":"tcp; drop"}"#).is_err());
}

#[test]
fn identifier_and_interface_input_cannot_inject_nft() {
    let policy = Policy::example();
    for id in ["", "bad\" drop", "bad\nrule", "path/name"] {
        assert!(validate(&[basic(id)], &policy).is_err());
    }
    let mut rule = basic("safe");
    rule.in_interfaces = vec!["unknown0".into()];
    assert!(validate(&[rule.clone()], &policy).is_err());
    rule.in_interfaces = vec![policy.interfaces[0].name.clone()];
    assert!(validate(&[rule.clone()], &policy).is_ok());
    rule.chain = Chain::Output;
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn address_lists_and_negation_preserve_family() {
    let mut policy = Policy::example();
    policy.address_lists.push(AddressList {
        name: "restricted".into(),
        family: "ip".into(),
        entries: vec!["192.0.2.0/24".into()],
    });
    let mut rule = basic("negation");
    rule.source = Some(AddressMatch {
        value: "@restricted".into(),
        negate: true,
    });
    rule.destination = Some(AddressMatch {
        value: "198.51.100.9".into(),
        negate: false,
    });
    let text = emit("forward", &[rule.clone()], &policy).unwrap();
    assert!(text.contains("ip saddr != @list_restricted"));
    assert!(text.contains("ip daddr 198.51.100.9/32"));
    rule.destination = Some(AddressMatch {
        value: "2001:db8::1".into(),
        negate: false,
    });
    assert!(validate(&[rule.clone()], &policy).is_err());
    rule.destination = Some(AddressMatch {
        value: "192.0.2.7/24".into(),
        negate: false,
    });
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn port_ranges_include_port_zero_but_reject_overlap() {
    let policy = Policy::example();
    let mut rule = basic("ports");
    rule.destination_ports = vec![
        PortRange { start: 0, end: 0 },
        PortRange { start: 80, end: 90 },
    ];
    rule.negate_destination_ports = true;
    assert!(emit("forward", &[rule.clone()], &policy)
        .unwrap()
        .contains("tcp dport != { 0, 80-90 }"));
    rule.destination_ports.push(PortRange {
        start: 90,
        end: 100,
    });
    assert!(validate(&[rule.clone()], &policy).is_err());
    rule.destination_ports = vec![PortRange {
        start: 443,
        end: 443,
    }];
    rule.negate_protocol = true;
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn exact_tcp_flag_masks_do_not_mean_any_flag() {
    let policy = Policy::example();
    let mut rule = basic("syn_only");
    rule.tcp_flags = Some(TcpFlags {
        mask: vec![TcpFlag::Syn, TcpFlag::Ack, TcpFlag::Rst],
        value: vec![TcpFlag::Syn],
        negate: false,
    });
    let text = emit("forward", &[rule.clone()], &policy).unwrap();
    assert!(text.contains("tcp flags & 0x16 == 0x02"));
    rule.tcp_flags.as_mut().unwrap().value.push(TcpFlag::Fin);
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn conntrack_status_masks_and_direction_are_explicit() {
    let policy = Policy::example();
    let mut rule = basic("conn");
    rule.connection_states = vec![ConnectionState::New, ConnectionState::Established];
    rule.connection_status = Some(StatusMatch {
        mask: vec![
            ConnectionStatus::SeenReply,
            ConnectionStatus::Assured,
            ConnectionStatus::Dnat,
        ],
        value: vec![ConnectionStatus::Dnat],
        negate: true,
    });
    rule.connection_direction = Some(DirectionMatch {
        value: ConnectionDirection::Reply,
        negate: false,
    });
    rule.connection_zone = Some(17);
    let text = emit("forward", &[rule], &policy).unwrap();
    assert!(text.contains("ct status & 0x00000026 != 0x00000020"));
    assert!(text.contains("ct direction reply ct zone 17"));
}

#[test]
fn icmp_and_ip_header_fields_require_appropriate_family() {
    let policy = Policy::example();
    let mut rule = basic("icmp");
    rule.family = Family::Ipv6;
    rule.protocol = Protocol::Icmpv6;
    rule.icmp_types = vec![128, 129];
    rule.icmp_codes = vec![0];
    rule.dscp = Some(ByteMatch {
        value: 46,
        negate: false,
    });
    rule.ecn = Some(ByteMatch {
        value: 3,
        negate: true,
    });
    rule.hop_limit = Some(ByteMatch {
        value: 255,
        negate: false,
    });
    let text = emit("forward", &[rule.clone()], &policy).unwrap();
    assert!(text.contains("icmpv6 type { 128, 129 } icmpv6 code { 0 }"));
    assert!(text.contains("ip6 dscp 46 ip6 ecn != 3 ip6 hoplimit 255"));
    rule.protocol = Protocol::Tcp;
    assert!(validate(&[rule.clone()], &policy).is_err());
    rule.icmp_types.clear();
    rule.icmp_codes.clear();
    rule.family = Family::Any;
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn bounded_logging_is_after_a_single_stateful_match() {
    let policy = Policy::example();
    let mut rule = basic("rate");
    rule.logging = Some(Logging::default());
    rule.tracing = Some(Tracing::default());
    rule.rate_limit = Some(RateLimit {
        amount: 100,
        unit: TimeUnit::Second,
        burst: 200,
        bytes: false,
        over: true,
        scope: Scope::Rule,
        source_capacity: 4096,
    });
    let main = emit("forward", &[rule.clone()], &policy).unwrap();
    let objects = emit_objects(&[rule], &policy).unwrap();
    assert_eq!(
        main.matches("limit rate over 100/second burst 200 packets")
            .count(),
        1
    );
    assert!(!objects.contains("limit rate over 100/second"));
    assert!(objects.contains("limit rate 5/second burst 10 packets log"));
    assert!(objects.contains("limit rate 1/second burst 2 packets meta nftrace set 1"));
    let verdict = objects
        .lines()
        .find(|l| l.contains("counter drop"))
        .unwrap();
    assert!(!verdict.contains("limit "));
}

#[test]
fn per_source_guard_exhaustion_reaches_blocking_verdict() {
    let policy = Policy::example();
    let mut rule = basic("source_rate");
    rule.rate_limit = Some(RateLimit {
        amount: 1,
        unit: TimeUnit::Second,
        burst: 1000,
        bytes: false,
        over: true,
        scope: Scope::Source,
        source_capacity: 32,
    });
    let text = emit_objects(&[rule.clone()], &policy).unwrap();
    assert!(text.contains("timeout 1002s; size 32"));
    assert!(text.contains(
        "update @gf_rate_source_rate { ip saddr limit rate 1/second burst 1000 packets } return"
    ));
    assert!(text.find("} return").unwrap() < text.find("counter drop").unwrap());
    rule.action = Action::Accept;
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn per_source_connection_guard_has_no_incompatible_timeout() {
    let policy = Policy::example();
    let mut rule = basic("source_conn");
    rule.connection_limit = Some(ConnectionLimit {
        maximum: 8,
        over: true,
        scope: Scope::Source,
        source_capacity: 32,
    });
    let objects = emit_objects(&[rule.clone()], &policy).unwrap();
    assert!(objects.contains("set gf_conn_source_conn { type ipv4_addr; flags dynamic; size 32; }"));
    assert!(!objects.contains("timeout"));
    assert!(objects.contains("add @gf_conn_source_conn { ip saddr ct count 8 } return"));
    assert!(emit("forward", &[rule.clone()], &policy)
        .unwrap()
        .contains("ct state new"));
    rule.connection_states = vec![ConnectionState::Established];
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn source_admission_state_has_an_aggregate_budget() {
    let policy = Policy::example();
    let rules: Vec<_> = (0..33)
        .map(|i| {
            let mut rule = basic(&format!("r{i}"));
            rule.connection_limit = Some(ConnectionLimit {
                maximum: 8,
                over: true,
                scope: Scope::Source,
                source_capacity: 4096,
            });
            rule
        })
        .collect();
    assert!(validate(&rules[..32], &policy).is_ok());
    assert!(validate(&rules, &policy).is_err());
}

#[test]
fn mark_assignments_preserve_unselected_bits_and_protect_active_qos() {
    let mut policy = Policy::example();
    let mut rule = basic("mark");
    rule.action = Action::Continue;
    rule.set_packet_mark = Some(MarkAssignment {
        value: 0x42,
        mask: 0xff,
    });
    rule.copy_mark = Some(MarkCopy {
        direction: MarkCopyDirection::PacketToConnection,
        mask: 0xff,
    });
    let text = emit_objects(&[rule.clone()], &policy).unwrap();
    assert!(text.contains("meta mark set (meta mark & 0xffffff00) | 0x00000042"));
    assert!(text.contains("ct mark set ct mark & 0xffffff00"));
    assert!(text.contains("meta mark & 0x00000080 != 0 ct mark set ct mark | 0x00000080"));
    assert!(!text.contains("| (meta mark"));
    assert!(text.contains("counter return"));
    policy.qos.enabled = true;
    rule.set_packet_mark = Some(MarkAssignment {
        value: 0x10000,
        mask: 0xffff0000,
    });
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn full_mark_copy_uses_one_register_and_masked_copy_supports_both_directions() {
    let policy = Policy::example();
    let mut rule = basic("copy");
    rule.action = Action::Continue;
    rule.copy_mark = Some(MarkCopy {
        direction: MarkCopyDirection::ConnectionToPacket,
        mask: u32::MAX,
    });
    let full = emit_objects(&[rule.clone()], &policy).unwrap();
    assert!(full.contains("meta mark set ct mark counter return"));
    rule.copy_mark.as_mut().unwrap().mask = 0x80000001;
    let masked = emit_objects(&[rule], &policy).unwrap();
    assert!(masked.contains("meta mark set meta mark & 0x7ffffffe"));
    assert!(masked.contains("ct mark & 0x80000000 != 0 meta mark set meta mark | 0x80000000"));
    assert!(masked.contains("ct mark & 0x00000001 != 0 meta mark set meta mark | 0x00000001"));
    assert_eq!(masked.matches("!= 0 meta mark set").count(), 2);
}

#[test]
fn masked_matches_reject_unreachable_values() {
    let policy = Policy::example();
    let mut rule = basic("mask");
    rule.packet_mark = Some(MaskedValue {
        value: 0x1234,
        mask: 0xff,
        negate: false,
    });
    assert!(validate(&[rule.clone()], &policy).is_err());
    rule.packet_mark = Some(MaskedValue {
        value: 0x34,
        mask: 0xff,
        negate: true,
    });
    assert!(emit("forward", &[rule], &policy)
        .unwrap()
        .contains("meta mark & 0x000000ff != 0x00000034"));
}

#[test]
fn nflog_and_trace_resource_bounds_are_enforced() {
    let policy = Policy::example();
    let mut rule = basic("nflog");
    rule.logging = Some(Logging {
        nflog: Some(Nflog {
            group: 20,
            snaplen: 128,
            queue_threshold: 4,
        }),
        ..Default::default()
    });
    assert!(emit_objects(&[rule.clone()], &policy)
        .unwrap()
        .contains("log group 20 prefix \"aegis:gf:nflog \" queue-threshold 4 snaplen 128"));
    rule.logging
        .as_mut()
        .unwrap()
        .nflog
        .as_mut()
        .unwrap()
        .snaplen = 65535;
    assert!(validate(&[rule.clone()], &policy).is_err());
    rule.logging = None;
    rule.tracing = Some(Tracing {
        rate_per_second: 1000,
        burst: 1000,
    });
    assert!(validate(&[rule], &policy).is_err());
}

#[test]
fn reject_reset_requires_tcp_and_rule_order_is_stable() {
    let policy = Policy::example();
    let mut first = basic("first");
    first.action = Action::Reject;
    first.reject_with = RejectWith::TcpReset;
    let second = basic("second");
    let text = emit("forward", &[first.clone(), second], &policy).unwrap();
    assert!(text.find("gf_action_first").unwrap() < text.find("gf_action_second").unwrap());
    assert!(emit("input", &[first.clone()], &policy).unwrap().is_empty());
    first.protocol = Protocol::Udp;
    assert!(validate(&[first], &policy).is_err());
}

fn native_rules() -> Vec<Rule> {
    let mut complex = basic("complex");
    complex.source = Some(AddressMatch {
        value: "192.0.2.0/24".into(),
        negate: false,
    });
    complex.destination = Some(AddressMatch {
        value: "198.51.100.0/24".into(),
        negate: true,
    });
    complex.destination_ports = vec![
        PortRange { start: 0, end: 0 },
        PortRange {
            start: 443,
            end: 445,
        },
    ];
    complex.negate_destination_ports = true;
    complex.packet_mark = Some(MaskedValue {
        value: 0x42,
        mask: 0xff,
        negate: false,
    });
    complex.connection_mark = Some(MaskedValue {
        value: 0,
        mask: 0xff00,
        negate: true,
    });
    complex.connection_status = Some(StatusMatch {
        mask: vec![ConnectionStatus::SeenReply, ConnectionStatus::Assured],
        value: vec![ConnectionStatus::SeenReply],
        negate: false,
    });
    complex.connection_direction = Some(DirectionMatch {
        value: ConnectionDirection::Original,
        negate: false,
    });
    complex.connection_zone = Some(10);
    complex.tcp_flags = Some(TcpFlags {
        mask: vec![TcpFlag::Syn, TcpFlag::Ack, TcpFlag::Rst],
        value: vec![TcpFlag::Syn],
        negate: false,
    });
    complex.connection_bytes = Some(ConnectionCounter {
        direction: Some(ConnectionDirection::Original),
        range: NumberRange {
            min: 0,
            max: 1_000_000,
            negate: false,
        },
    });
    complex.connection_packets = Some(ConnectionCounter {
        direction: None,
        range: NumberRange {
            min: 0,
            max: 1000,
            negate: false,
        },
    });
    complex.rate_limit = Some(RateLimit {
        amount: 100,
        unit: TimeUnit::Second,
        burst: 200,
        bytes: false,
        over: true,
        scope: Scope::Rule,
        source_capacity: 4096,
    });
    complex.logging = Some(Logging::default());
    complex.tracing = Some(Tracing::default());
    let mut ipv6 = basic("ipv6");
    ipv6.family = Family::Ipv6;
    ipv6.protocol = Protocol::Icmpv6;
    ipv6.action = Action::Continue;
    ipv6.icmp_types = vec![128, 129];
    ipv6.icmp_codes = vec![0];
    ipv6.dscp = Some(ByteMatch {
        value: 46,
        negate: false,
    });
    ipv6.ecn = Some(ByteMatch {
        value: 3,
        negate: true,
    });
    ipv6.hop_limit = Some(ByteMatch {
        value: 255,
        negate: false,
    });
    ipv6.packet_length = Some(NumberRange {
        min: 0,
        max: 1500,
        negate: false,
    });
    ipv6.set_dscp = Some(34);
    ipv6.set_ecn = Some(1);
    ipv6.set_packet_priority = Some(0x10002);
    ipv6.set_packet_mark = Some(MarkAssignment {
        value: 0x42,
        mask: 0xff,
    });
    ipv6.set_connection_mark = Some(MarkAssignment {
        value: 0x4200,
        mask: 0xff00,
    });
    ipv6.copy_mark = Some(MarkCopy {
        direction: MarkCopyDirection::PacketToConnection,
        mask: 0xff,
    });
    let mut source_rate = basic("source_rate");
    source_rate.action = Action::Reject;
    source_rate.reject_with = RejectWith::TcpReset;
    source_rate.rate_limit = Some(RateLimit {
        amount: 10,
        unit: TimeUnit::Minute,
        burst: 20,
        bytes: false,
        over: true,
        scope: Scope::Source,
        source_capacity: 32,
    });
    let mut source_conn = basic("source_conn");
    source_conn.family = Family::Ipv6;
    source_conn.connection_limit = Some(ConnectionLimit {
        maximum: 8,
        over: true,
        scope: Scope::Source,
        source_capacity: 32,
    });
    let mut global_conn = basic("global_conn");
    global_conn.family = Family::Any;
    global_conn.connection_limit = Some(ConnectionLimit {
        maximum: 100,
        over: true,
        scope: Scope::Rule,
        source_capacity: 4096,
    });
    let mut bytes = basic("byte_rate");
    bytes.chain = Chain::Output;
    bytes.protocol = Protocol::Udp;
    bytes.rate_limit = Some(RateLimit {
        amount: 65536,
        unit: TimeUnit::Minute,
        burst: 8192,
        bytes: true,
        over: true,
        scope: Scope::Rule,
        source_capacity: 4096,
    });
    bytes.logging = Some(Logging {
        nflog: Some(Nflog {
            group: 20,
            snaplen: 128,
            queue_threshold: 4,
        }),
        ..Default::default()
    });
    let mut rules = vec![complex, ipv6, source_rate, source_conn, global_conn, bytes];
    for (i, mode) in [
        RejectWith::NoRoute,
        RejectWith::HostUnreachable,
        RejectWith::PortUnreachable,
        RejectWith::AdminProhibited,
    ]
    .into_iter()
    .enumerate()
    {
        let mut rule = basic(&format!("reject{i}"));
        rule.family = Family::Any;
        rule.protocol = Protocol::Any;
        rule.action = Action::Reject;
        rule.reject_with = mode;
        rules.push(rule);
    }
    rules
}

#[test]
fn complete_native_fixture_compiles_deterministically() {
    let policy = Policy::example();
    let rules = native_rules();
    let first = emit_objects(&rules, &policy).unwrap();
    let second = emit_objects(&rules, &policy).unwrap();
    assert_eq!(first, second);
    assert!(!first.contains("bypass"));
    for chain in ["input", "forward", "output"] {
        assert!(emit(chain, &rules, &policy).is_ok());
    }
}

#[test]
#[ignore = "exports actual compiler output; set AEGIS_GRANULAR_QA_DIR"]
fn export_native_fixture() {
    let dir = std::path::PathBuf::from(std::env::var("AEGIS_GRANULAR_QA_DIR").unwrap());
    assert!(dir.is_absolute());
    std::fs::create_dir_all(&dir).unwrap();
    let policy = Policy::example();
    let rules = native_rules();
    let mut text = String::from("table inet aegis_granular_qa {\n");
    text.push_str(&emit_objects(&rules, &policy).unwrap());
    for chain in ["input", "forward", "output"] {
        text.push_str(&format!("  chain {chain} {{\n"));
        text.push_str(&emit(chain, &rules, &policy).unwrap());
        text.push_str("  }\n");
    }
    text.push_str("}\n");
    std::fs::write(dir.join("granular.nft"), text).unwrap();
    std::fs::write(
        dir.join("granular-rules.json"),
        serde_json::to_vec_pretty(&rules).unwrap(),
    )
    .unwrap();
}
