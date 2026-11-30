use aegis::policy::*;

const NOW: u64 = 1_800_000_000;

fn enabled() -> Policy {
    let mut p = Policy::example();
    p.ai.mode = "autonomous".into();
    p
}

fn evidence() -> Vec<Evidence> {
    vec![
        Evidence {
            id: "event-1".into(),
            timestamp: NOW - 2,
            source: "suricata".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.101".into(),
            dst_ip: "203.0.113.8".into(),
            severity: 9,
            summary: "Lab exploit signature matched".into(),
        },
        Evidence {
            id: "event-2".into(),
            timestamp: NOW - 1,
            source: "flow-correlator".into(),
            kind: "beacon".into(),
            src_ip: "192.168.50.101".into(),
            dst_ip: "203.0.113.8".into(),
            severity: 8,
            summary: "Lab repeated suspicious outbound flow".into(),
        },
    ]
}

fn proposal() -> Proposal {
    Proposal {
        id: "action-1".into(),
        policy_revision: 1,
        action: "block_host".into(),
        target: "192.168.50.101".into(),
        duration_seconds: 120,
        reason: "Two corroborating lab observations".into(),
        evidence_ids: vec!["event-1".into(), "event-2".into()],
        zone: "lan".into(),
    }
}

fn active() -> ActiveAction {
    ActiveAction {
        proposal: proposal(),
        created_at: NOW,
        expires_at: NOW + 120,
    }
}

#[test]
fn default_policy_is_valid_but_autonomy_is_disabled() {
    let p = Policy::example();
    assert!(p.validate().is_ok());
    assert!(validate_proposal(&p, &proposal(), &evidence(), &[], NOW)
        .unwrap_err()
        .contains("disabled"));
}

#[test]
fn qualifying_scoped_action_is_accepted() {
    assert!(validate_proposal(&enabled(), &proposal(), &evidence(), &[], NOW).is_ok());
}

#[test]
fn all_nonexecuting_modes_reject_execution() {
    for mode in ["observe", "assist"] {
        let mut p = enabled();
        p.ai.mode = mode.into();
        assert!(validate_proposal(&p, &proposal(), &evidence(), &[], NOW).is_err());
    }
    let mut p = enabled();
    p.ai.mode = "defend".into();
    assert!(validate_proposal(&p, &proposal(), &evidence(), &[], NOW).is_ok());
}

#[test]
fn unknown_fields_in_policy_and_nested_models_are_rejected() {
    let mut p = serde_json::to_value(Policy::example()).unwrap();
    p["ai"]["ignore_protected_assets"] = true.into();
    assert!(serde_json::from_value::<Policy>(p).is_err());
    let mut proposal = serde_json::to_value(proposal()).unwrap();
    proposal["shell_command"] = "nft flush ruleset".into();
    assert!(serde_json::from_value::<Proposal>(proposal).is_err());
}

#[test]
fn address_and_command_injection_cannot_reach_compiler() {
    for target in [
        "192.168.50.0/24",
        "192.168.50.101; flush ruleset",
        "192.168.50.101\naccept",
        "::ffff:192.168.50.101",
    ] {
        let mut a = proposal();
        a.target = target.into();
        assert!(
            validate_proposal(&enabled(), &a, &evidence(), &[], NOW).is_err(),
            "{target}"
        );
    }
    let mut p = enabled();
    p.interfaces[0].name = "wan0\"; accept".into();
    assert!(compile_nft(&p, &[], NOW).is_err());
}

#[test]
fn action_cannot_expand_authority_or_duration() {
    for action in ["accept", "run_shell", "disable_ips", "block_subnet"] {
        let mut a = proposal();
        a.action = action.into();
        assert!(validate_proposal(&enabled(), &a, &evidence(), &[], NOW).is_err());
    }
    for duration in [0, 901, u64::MAX] {
        let mut a = proposal();
        a.duration_seconds = duration;
        assert!(validate_proposal(&enabled(), &a, &evidence(), &[], NOW).is_err());
    }
    let mut a = proposal();
    a.zone = "wan".into();
    assert!(validate_proposal(&enabled(), &a, &evidence(), &[], NOW).is_err());
}

#[test]
fn stale_policy_and_future_policy_are_rejected() {
    let mut p = enabled();
    p.revision = 2;
    assert!(validate_proposal(&p, &proposal(), &evidence(), &[], NOW).is_err());
    let mut a = proposal();
    a.policy_revision = 3;
    assert!(validate_proposal(&p, &a, &evidence(), &[], NOW).is_err());
}

#[test]
fn fresh_unambiguous_evidence_is_required() {
    for t in [NOW - 301, NOW + 1] {
        let mut e = evidence();
        e[0].timestamp = t;
        assert!(validate_proposal(&enabled(), &proposal(), &e, &[], NOW).is_err());
    }
    let mut e = evidence();
    e.push(e[0].clone());
    assert!(validate_proposal(&enabled(), &proposal(), &e, &[], NOW).is_err());
    assert!(validate_proposal(&enabled(), &proposal(), &[], &[], NOW).is_err());
}

#[test]
fn duplicate_observations_do_not_manufacture_corroboration() {
    let mut e = evidence();
    e[1] = e[0].clone();
    e[1].id = "event-2".into();
    assert!(validate_proposal(&enabled(), &proposal(), &e, &[], NOW)
        .unwrap_err()
        .contains("distinct"));
    let mut a = proposal();
    a.evidence_ids = vec!["event-1".into(), "event-1".into()];
    assert!(validate_proposal(&enabled(), &a, &evidence(), &[], NOW).is_err());
}

#[test]
fn evidence_must_support_exact_host_and_zone() {
    let mut e = evidence();
    e[0].src_ip = "192.168.50.102".into();
    assert!(validate_proposal(&enabled(), &proposal(), &e, &[], NOW).is_err());
    let mut e = evidence();
    e[0].src_ip = "10.5.5.5".into();
    assert!(validate_proposal(&enabled(), &proposal(), &e, &[], NOW).is_err());
    let mut e = evidence();
    e[0].severity = 6;
    assert!(validate_proposal(&enabled(), &proposal(), &e, &[], NOW).is_err());
}

#[test]
fn destination_block_accepts_external_target_but_stays_in_origin_zone() {
    let mut a = proposal();
    a.action = "block_destination".into();
    a.target = "203.0.113.8".into();
    assert!(validate_proposal(&enabled(), &a, &evidence(), &[], NOW).is_ok());
    a.target = "203.0.113.9".into();
    assert!(validate_proposal(&enabled(), &a, &evidence(), &[], NOW).is_err());
}

#[test]
fn protected_targets_and_router_addresses_are_rejected() {
    let mut p = enabled();
    p.ai.protected_networks.push("192.168.50.100/30".into());
    assert!(validate_proposal(&p, &proposal(), &evidence(), &[], NOW).is_err());
    let mut p = enabled();
    p.ai.protected_networks.clear();
    let mut a = proposal();
    a.target = "192.168.50.1".into();
    assert!(validate_proposal(&p, &a, &evidence(), &[], NOW).is_err());
    for target in [
        "192.168.50.0",
        "192.168.50.255",
        "127.0.0.1",
        "169.254.1.2",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "fe80::1",
        "ff02::1",
    ] {
        let mut a = proposal();
        a.action = "block_destination".into();
        a.target = target.into();
        assert!(
            validate_proposal(&p, &a, &evidence(), &[], NOW).is_err(),
            "{target}"
        );
    }
}

#[test]
fn active_budgets_and_duplicate_targets_are_enforced() {
    let mut a = proposal();
    a.id = "different-id".into();
    assert!(validate_proposal(&enabled(), &a, &evidence(), &[active()], NOW).is_err());
    let mut p = enabled();
    p.ai.max_active_actions = 1;
    a.action = "block_destination".into();
    a.target = "203.0.113.8".into();
    assert!(validate_proposal(&p, &a, &evidence(), &[active()], NOW)
        .unwrap_err()
        .contains("budget"));
    let mut expired = active();
    expired.created_at = NOW - 120;
    expired.expires_at = NOW;
    assert!(validate_proposal(&p, &a, &evidence(), &[expired], NOW).is_ok());
}

#[test]
fn compiler_rechecks_active_action_authority_and_expiry() {
    let mut a = active();
    a.proposal.target = "192.168.50.1".into();
    assert!(compile_nft(&enabled(), &[a], NOW).is_err());
    let mut a = active();
    a.expires_at += 1;
    assert!(compile_nft(&enabled(), &[a], NOW).is_err());
    let mut a = active();
    a.created_at = NOW + 1;
    a.expires_at = NOW + 121;
    assert!(compile_nft(&enabled(), &[a], NOW).is_err());
}

#[test]
fn authorized_active_actions_survive_freeze_and_revision_changes() {
    let mut p = enabled();
    p.ai.mode = "observe".into();
    p.revision = 2;
    let nft = compile_nft(&p, &[active()], NOW + 10).unwrap();
    assert!(nft.contains("192.168.50.101 timeout 110s"));
    assert!(nft.contains("@ai_block_host_lan_4"));
    assert!(!compile_nft(&p, &[active()], NOW + 120)
        .unwrap()
        .contains("ai_block_host"));
}

#[test]
fn evidence_fields_have_hard_limits() {
    let mut e = evidence().remove(0);
    e.severity = 11;
    assert!(e.validate().is_err());
    e.severity = 9;
    e.summary = "x".repeat(4097);
    assert!(e.validate().is_err());
    e.summary = "log\ncommand".into();
    assert!(e.validate().is_err());
}

#[test]
fn ipv6_host_containment_uses_the_ipv6_zone_and_timeout_set() {
    let mut p = enabled();
    p.interfaces[1].addresses.push("fd42:50::1/64".into());
    let mut a = proposal();
    a.target = "fd42:50::101".into();
    let mut e = evidence();
    for item in &mut e {
        item.src_ip = a.target.clone();
        item.dst_ip = "2001:db8::8".into();
    }
    assert!(validate_proposal(&p, &a, &e, &[], NOW).is_ok());
    let nft = compile_nft(
        &p,
        &[ActiveAction {
            proposal: a,
            created_at: NOW,
            expires_at: NOW + 120,
        }],
        NOW,
    )
    .unwrap();
    assert!(nft.contains("type ipv6_addr"));
    assert!(nft.contains("ip6 saddr @ai_block_host_lan_6"));
}

#[test]
fn management_survives_early_rules_and_output_denial_without_trusting_transit_ports() {
    for raw_action in ["drop", "notrack"] {
        let mut p = Policy::example();
        p.nat.clear();
        p.utm.enabled = true;
        p.raw.push(
            serde_json::from_value(serde_json::json!({
                "id":"broad-raw","family":"inet","interface":"lan0",
                "protocol":"any","action":raw_action,"enabled":true,
            }))
            .unwrap(),
        );
        if raw_action == "drop" {
            p.nat.push(
                serde_json::from_value(serde_json::json!({
                    "id":"broad-local-redirect","kind":"redirect","in_interface":"lan0",
                    "protocol":"tcp","to_port":8080,"enabled":true,
                }))
                .unwrap(),
            );
        }
        p.granular_rules.push(
            serde_json::from_value(serde_json::json!({
                "id":"deny-output","name":"Default output denial","enabled":true,
                "chain":"output","action":"drop",
            }))
            .unwrap(),
        );
        let rules = compile_nft(&p, &[], NOW).unwrap();
        let raw_guard = "iifname \"lan0\" fib daddr type local ip saddr 192.168.50.0/24 tcp dport 8443 counter return comment \"protected:management-raw\"";
        assert!(rules.find(raw_guard).unwrap() < rules.find("raw:broad-raw").unwrap());
        if raw_action == "drop" {
            assert!(
                rules.find("protected:management-dnat").unwrap()
                    < rules.find("nat:broad-local-redirect").unwrap()
            );
        }
        let reply = "oifname \"lan0\" ip daddr 192.168.50.0/24 ct direction reply tcp sport 8443 counter accept comment \"protected:management-reply\"";
        let position = rules.find(reply).unwrap();
        assert!(rules.find("protected:proxy-management-boundary").unwrap() < position);
        assert!(position < rules.rfind("deny-output").unwrap());
        assert!(
            rules.contains("tcp dport 8443 counter drop comment \"protected:management-source\"")
        );
        assert!(!rules.contains("management-nd-raw"));
        p.management.networks.push("2001:db8:50::/64".into());
        p.interfaces
            .iter_mut()
            .find(|i| i.name == "lan0")
            .unwrap()
            .addresses
            .push("2001:db8:50::1/64".into());
        let dual = compile_nft(&p, &[], NOW).unwrap();
        assert!(dual.contains("ip6 saddr 2001:db8:50::/64 tcp dport 8443 counter return"));
        assert!(dual.contains("ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } icmpv6 code 0 counter return"));
    }
}
