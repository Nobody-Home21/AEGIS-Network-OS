//! Offline response and boot/recovery regressions. Every runtime is a temporary
//! lab instance with live apply disabled; these tests never alter host networking.
use aegis::{
    ai::ProviderConfig,
    policy::{Evidence, Interface, Policy},
    runtime::{self, Runtime, Snapshot},
    storage,
};
use std::{collections::BTreeMap, fs, path::Path};
use tempfile::TempDir;

fn setup_with(policy: Policy) -> (TempDir, Runtime) {
    policy.validate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    runtime::initialize(dir.path()).unwrap();
    storage::atomic_json(&dir.path().join("state.json"), &Snapshot::new(policy)).unwrap();
    let rt = Runtime::open(dir.path(), false, "/not-used-in-lab/nft".into()).unwrap();
    (dir, rt)
}

fn setup(mode: &str) -> (TempDir, Runtime) {
    let mut policy = Policy::example();
    policy.ai.mode = mode.into();
    setup_with(policy)
}

fn alert(id: &str) -> Evidence {
    Evidence {
        id: id.into(),
        timestamp: runtime::now(),
        source: "suricata".into(),
        kind: "alert".into(),
        src_ip: "192.168.50.20".into(),
        dst_ip: "203.0.113.66".into(),
        severity: 9,
        summary: format!("Distinct test observation {id}"),
    }
}

fn corroborating_alerts() -> Vec<Evidence> {
    vec![alert("alert-one"), alert("alert-two")]
}

fn ingest_many(rt: &Runtime, events: Vec<Evidence>) {
    for batch in events.chunks(64) {
        rt.ingest(batch.to_vec()).unwrap();
    }
}

fn history(dir: &Path, revision: u64) -> Policy {
    serde_json::from_slice(
        &storage::read_bounded(
            &dir.join(format!("policy-history/revision-{revision}.json")),
            storage::MAX_STATE,
        )
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn offline_reflex_needs_no_provider_and_is_scoped_bounded_and_idempotent() {
    for mode in ["defend", "autonomous"] {
        let mut policy = Policy::example();
        policy.ai.mode = mode.into();
        policy.ai.max_duration_seconds = 120;
        let (_dir, rt) = setup_with(policy);
        rt.ingest(corroborating_alerts()).unwrap();
        assert_eq!(rt.local_defense().unwrap(), 1, "mode {mode}");
        let state = rt.snapshot().unwrap();
        assert!(state.providers.is_empty());
        assert!(state.inference_requests.is_empty());
        assert!(!rt.is_live());
        assert_eq!(state.active_actions.len(), 1);
        let action = &state.active_actions[0];
        assert_eq!(action.proposal.action, "block_destination");
        assert_eq!(action.proposal.target, "203.0.113.66");
        assert_eq!(action.proposal.zone, "lan");
        assert_eq!(action.proposal.policy_revision, state.policy.revision);
        assert_eq!(action.proposal.duration_seconds, 120);
        assert_eq!(action.expires_at - action.created_at, 120);
        assert_eq!(action.proposal.evidence_ids.len(), 2);
        assert_eq!(state.proposals[0].status, "active");
        assert!(state.proposals[0].provider_id.is_none());
        assert_eq!(rt.local_defense().unwrap(), 0);
        assert_eq!(rt.snapshot().unwrap().proposals.len(), 1);
        let rules = rt.export_nft().unwrap();
        assert!(rules.contains("203.0.113.66 timeout"));
        assert!(rules.contains("iifname \"lan0\" ip daddr @ai_block_destination_lan_4"));
    }
}

#[test]
fn offline_reflex_has_a_two_observation_floor_even_if_policy_allows_one() {
    let mut policy = Policy::example();
    policy.ai.mode = "defend".into();
    policy.ai.required_evidence_count = 1;
    let (_dir, rt) = setup_with(policy);
    rt.ingest(vec![alert("single")]).unwrap();
    assert_eq!(rt.local_defense().unwrap(), 0);
    assert!(rt.snapshot().unwrap().active_actions.is_empty());
    rt.ingest(vec![alert("corroboration")]).unwrap();
    assert_eq!(rt.local_defense().unwrap(), 1);
}

#[test]
fn alternate_ids_cannot_manufacture_offline_corroboration() {
    let mut policy = Policy::example();
    policy.ai.mode = "defend".into();
    policy.ai.required_evidence_count = 1;
    let (_dir, rt) = setup_with(policy);
    let original = alert("original");
    let mut duplicate = original.clone();
    duplicate.id = "same-observation-new-id".into();
    rt.ingest(vec![original, duplicate]).unwrap();
    assert_eq!(rt.local_defense().unwrap(), 0);
    assert!(rt.snapshot().unwrap().active_actions.is_empty());
}

#[test]
fn offline_reflex_honors_a_stricter_operator_evidence_threshold() {
    let mut policy = Policy::example();
    policy.ai.mode = "defend".into();
    policy.ai.required_evidence_count = 3;
    let (_dir, rt) = setup_with(policy);
    rt.ingest(corroborating_alerts()).unwrap();
    assert_eq!(rt.local_defense().unwrap(), 0);
    rt.ingest(vec![alert("third-distinct-alert")]).unwrap();
    assert_eq!(rt.local_defense().unwrap(), 1);
    assert_eq!(
        rt.snapshot().unwrap().active_actions[0]
            .proposal
            .evidence_ids
            .len(),
        3
    );
}

#[test]
fn offline_reflex_rejects_wrong_provenance_kind_time_severity_and_scope() {
    for case in [
        "lab_source",
        "manual_source",
        "flow_kind",
        "low_severity",
        "stale",
        "future",
        "outside_zone",
        "different_sources",
        "different_destinations",
        "protected_destination",
        "one_non_suricata",
    ] {
        let (_dir, rt) = setup("defend");
        let mut events = corroborating_alerts();
        match case {
            "lab_source" => events
                .iter_mut()
                .for_each(|e| e.source = "lab_fixture".into()),
            "manual_source" => events
                .iter_mut()
                .for_each(|e| e.source = "operator_import".into()),
            "flow_kind" => events.iter_mut().for_each(|e| e.kind = "flow".into()),
            "low_severity" => events.iter_mut().for_each(|e| e.severity = 6),
            "stale" => events
                .iter_mut()
                .for_each(|e| e.timestamp = runtime::now() - 3601),
            "future" => events
                .iter_mut()
                .for_each(|e| e.timestamp = runtime::now() + 10),
            "outside_zone" => events
                .iter_mut()
                .for_each(|e| e.src_ip = "10.99.0.20".into()),
            "different_sources" => events[1].src_ip = "192.168.50.21".into(),
            "different_destinations" => events[1].dst_ip = "203.0.113.67".into(),
            "protected_destination" => events
                .iter_mut()
                .for_each(|e| e.dst_ip = "192.168.50.1".into()),
            "one_non_suricata" => events[1].source = "manual".into(),
            _ => unreachable!(),
        }
        rt.ingest(events).unwrap();
        assert_eq!(rt.local_defense().unwrap(), 0, "case {case}");
        assert!(
            rt.snapshot().unwrap().active_actions.is_empty(),
            "case {case}"
        );
    }
}

#[test]
fn offline_reflex_stops_during_observe_assist_freeze_and_pending_policy() {
    for guard in ["observe", "assist", "freeze", "pending"] {
        let mode = if ["observe", "assist"].contains(&guard) {
            guard
        } else {
            "defend"
        };
        let (_dir, rt) = setup(mode);
        rt.ingest(corroborating_alerts()).unwrap();
        if guard == "freeze" {
            rt.set_frozen(true).unwrap();
        } else if guard == "pending" {
            let mut policy = rt.snapshot().unwrap().policy;
            policy.hostname = "confirmation-pending".into();
            rt.replace_policy(policy.clone(), policy.revision).unwrap();
        }
        let before = rt.snapshot().unwrap();
        assert_eq!(rt.local_defense().unwrap(), 0, "guard {guard}");
        let after = rt.snapshot().unwrap();
        assert_eq!(before.generation, after.generation, "guard {guard}");
        assert!(after.active_actions.is_empty());
        assert!(after.proposals.is_empty());
    }
}

#[test]
fn offline_reflex_respects_verified_false_positive_on_new_alerts() {
    let (_dir, rt) = setup("defend");
    rt.ingest(corroborating_alerts()).unwrap();
    assert_eq!(rt.local_defense().unwrap(), 1);
    let active = rt.snapshot().unwrap().active_actions;
    assert_eq!(active[0].proposal.duration_seconds, 300);
    let id = active[0].proposal.id.clone();
    rt.feedback(&id, "false_positive", "Verified internal exercise")
        .unwrap();
    rt.ingest(vec![alert("later-one"), alert("later-two")])
        .unwrap();
    assert_eq!(rt.local_defense().unwrap(), 0);
    let state = rt.snapshot().unwrap();
    assert!(state.active_actions.is_empty());
    assert_eq!(state.proposals.last().unwrap().status, "rejected");
    assert!(state
        .proposals
        .last()
        .unwrap()
        .explanation
        .contains("false-positive"));
}

#[test]
fn severe_evidence_survives_routine_flood_for_offline_and_model_analysis() {
    let (_dir, rt) = setup("defend");
    rt.ingest(corroborating_alerts()).unwrap();
    ingest_many(
        &rt,
        (0..800)
            .map(|index| {
                let mut event = alert(&format!("flow-{index}"));
                event.kind = "flow".into();
                event.severity = 1;
                event.dst_ip = "203.0.113.99".into();
                event
            })
            .collect(),
    );
    let state = rt.snapshot().unwrap();
    assert_eq!(state.evidence.len(), 512);
    for id in ["alert-one", "alert-two", "flow-799"] {
        assert!(state.evidence.iter().any(|e| e.id == id), "retained {id}");
    }
    assert!(!state.evidence.iter().any(|e| e.id == "flow-0"));
    assert_eq!(rt.local_defense().unwrap(), 1);
    let mut provider = ProviderConfig::example();
    provider.max_evidence_items = 2;
    rt.set_providers(vec![provider.clone()], rt.snapshot().unwrap().generation)
        .unwrap();
    let (_, _, selected) = rt.reserve_inference(&provider.id, false).unwrap();
    assert_eq!(selected.len(), 2);
    assert!(selected
        .iter()
        .all(|e| e.severity == 9 && e.kind == "alert"));
}

#[test]
fn severe_reserve_remains_bounded_and_keeps_recent_alerts() {
    let (_dir, rt) = setup("observe");
    ingest_many(
        &rt,
        (0..300).map(|i| alert(&format!("severe-{i}"))).collect(),
    );
    ingest_many(
        &rt,
        (0..600)
            .map(|i| {
                let mut event = alert(&format!("routine-{i}"));
                event.kind = "dns".into();
                event.severity = 1;
                event
            })
            .collect(),
    );
    let state = rt.snapshot().unwrap();
    assert_eq!(state.evidence.len(), 512);
    assert_eq!(
        state.evidence.iter().filter(|e| e.severity >= 7).count(),
        256
    );
    assert!(!state.evidence.iter().any(|e| e.id == "severe-43"));
    assert!(state.evidence.iter().any(|e| e.id == "severe-44"));
    assert!(state.evidence.iter().any(|e| e.id == "severe-299"));
    assert!(state.evidence.iter().any(|e| e.id == "routine-599"));
}

#[test]
fn network_plan_emits_the_boot_protocol_without_shell_evaluation() {
    let plan = runtime::network_plan(&Policy::example()).unwrap();
    assert_eq!(
        plan.lines().collect::<Vec<_>>(),
        [
            "interface wan0",
            "dhcp_client wan0",
            "interface lan0",
            "address lan0 192.168.50.1/24",
            "management lan0 8443",
            "hostname aegis",
            "ipv6_forwarding 0",
            "dnsmasq 1",
            "dhcpv6 0",
            "system_dns 0",
            "ips 0 0",
        ]
    );
    assert!(!plan.contains("ip addr"));
    assert!(!plan.contains("eval"));
}

#[test]
fn network_plan_preserves_host_addresses_and_explicit_service_flags() {
    let mut policy = Policy::example();
    let wan = policy
        .interfaces
        .iter_mut()
        .find(|i| i.name == "wan0")
        .unwrap();
    wan.dhcp_client = false;
    wan.addresses = vec!["198.51.100.7/24".into()];
    policy
        .interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .addresses
        .push("fd42:50::1/64".into());
    policy.dns.enabled = false;
    policy.dhcp.clear();
    policy.ips.enabled = true;
    policy.ips.queue_num = 42;
    let plan = runtime::network_plan(&policy).unwrap();
    assert!(plan
        .lines()
        .any(|line| line == "address wan0 198.51.100.7/24"));
    assert!(plan
        .lines()
        .any(|line| line == "address lan0 fd42:50::1/64"));
    assert!(!plan.contains("dhcp_client"));
    assert!(plan.lines().any(|line| line == "ipv6_forwarding 1"));
    assert!(plan.lines().any(|line| line == "dnsmasq 0"));
    assert!(plan.lines().any(|line| line == "ips 1 42"));
}

#[test]
fn network_plan_handles_additional_and_renamed_interfaces_but_requires_ipv4_management() {
    let mut extra = Policy::example();
    extra.interfaces.push(Interface {
        name: "lan1".into(),
        zone: "guest".into(),
        addresses: vec!["10.20.0.1/24".into()],
        dhcp_client: false,
    });
    extra.validate().unwrap();
    assert!(runtime::network_plan(&extra)
        .unwrap()
        .contains("interface lan1\naddress lan1 10.20.0.1/24"));

    let mut renamed = Policy::example();
    renamed
        .interfaces
        .iter_mut()
        .find(|i| i.name == "wan0")
        .unwrap()
        .name = "eth0".into();
    renamed.rules[0].out_interface = "eth0".into();
    renamed.nat[0].out_interface = "eth0".into();
    renamed.validate().unwrap();
    assert!(runtime::network_plan(&renamed)
        .unwrap()
        .contains("interface eth0"));

    let mut management_on_wan = Policy::example();
    let wan = management_on_wan
        .interfaces
        .iter_mut()
        .find(|i| i.name == "wan0")
        .unwrap();
    wan.dhcp_client = false;
    wan.addresses = vec!["198.51.100.7/24".into()];
    management_on_wan.management.interface = "wan0".into();
    management_on_wan.management.networks = vec!["198.51.100.0/24".into()];
    management_on_wan.validate().unwrap();
    assert!(runtime::network_plan(&management_on_wan)
        .unwrap()
        .contains("management wan0 8443"));

    let mut ipv6_only = Policy::example();
    ipv6_only
        .interfaces
        .iter_mut()
        .find(|i| i.name == "lan0")
        .unwrap()
        .addresses = vec!["fd42:50::1/64".into()];
    ipv6_only.management.networks = vec!["fd42:50::/64".into()];
    ipv6_only.ai.protected_networks = vec!["fd42:50::1/128".into()];
    ipv6_only.rules.clear();
    ipv6_only.nat.clear();
    ipv6_only.dhcp.clear();
    ipv6_only.dns.local_records.clear();
    ipv6_only.validate().unwrap();
    assert!(runtime::network_plan(&ipv6_only)
        .unwrap_err()
        .to_string()
        .contains("IPv4 LAN management address"));
}

#[test]
fn network_plan_refuses_injected_record_separators() {
    let mut policy = Policy::example();
    policy.hostname = "aegis\nips 1 0".into();
    assert!(runtime::network_plan(&policy).is_err());
}

#[test]
fn policy_history_contains_exact_prior_revisions_and_survives_restart() {
    let (dir, rt) = setup("observe");
    let initial = rt.snapshot().unwrap().policy;
    let mut previous = initial.clone();
    for name in ["confirmed-one", "confirmed-two"] {
        let mut next = previous.clone();
        next.hostname = name.into();
        let staged = rt.replace_policy(next, previous.revision).unwrap();
        assert_eq!(history(dir.path(), previous.revision), previous);
        rt.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
        previous = rt.snapshot().unwrap().policy;
    }
    drop(rt);
    let restarted = Runtime::open(dir.path(), false, "/not-used-in-lab/nft".into()).unwrap();
    assert_eq!(restarted.snapshot().unwrap().policy, previous);
    assert_eq!(history(dir.path(), 1), initial);
    assert_eq!(history(dir.path(), 2).hostname, "confirmed-one");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join("policy-history"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(dir.path().join("policy-history/revision-1.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn deadline_rollback_archives_the_rejected_candidate_for_recovery() {
    let (dir, rt) = setup("observe");
    let original = rt.snapshot().unwrap().policy;
    let mut next = original.clone();
    next.hostname = "unconfirmed-candidate".into();
    rt.replace_policy(next, original.revision).unwrap();
    let staged = rt.snapshot().unwrap();
    rt.tick(staged.pending_policy.unwrap().deadline).unwrap();
    assert_eq!(history(dir.path(), 1), original);
    assert_eq!(history(dir.path(), 2), staged.policy);
    let recovered = rt.snapshot().unwrap();
    assert_eq!(recovered.policy.revision, 3);
    assert_eq!(recovered.policy.hostname, original.hostname);
    assert!(recovered.pending_policy.is_none());
}

#[test]
fn restart_rollback_preserves_the_unconfirmed_candidate_in_history() {
    let (dir, rt) = setup("observe");
    let original = rt.snapshot().unwrap().policy;
    let mut candidate = original.clone();
    candidate.hostname = "interrupted-candidate".into();
    rt.replace_policy(candidate, original.revision).unwrap();
    let staged = rt.snapshot().unwrap().policy;
    drop(rt);
    let rt = Runtime::open(dir.path(), false, "/not-used-in-lab/nft".into()).unwrap();
    assert_eq!(rt.snapshot().unwrap().policy.revision, 3);
    assert_eq!(rt.snapshot().unwrap().policy.hostname, original.hostname);
    assert_eq!(history(dir.path(), 1), original);
    assert_eq!(history(dir.path(), 2), staged);
}

#[test]
fn policy_history_retains_only_the_latest_sixteen_prior_revisions() {
    let (dir, rt) = setup("observe");
    let mut expected = BTreeMap::new();
    for index in 0..20 {
        let previous = rt.snapshot().unwrap().policy;
        expected.insert(previous.revision, previous.clone());
        let mut next = previous.clone();
        next.hostname = format!("history-{index}");
        let staged = rt.replace_policy(next, previous.revision).unwrap();
        rt.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
    }
    let archived = fs::read_dir(dir.path().join("policy-history"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(archived.len(), 16);
    for revision in 1..=20 {
        let file = dir
            .path()
            .join(format!("policy-history/revision-{revision}.json"));
        if revision < 5 {
            assert!(!file.exists());
        } else {
            assert_eq!(&history(dir.path(), revision), &expected[&revision]);
        }
    }
    assert_eq!(rt.snapshot().unwrap().policy.revision, 21);
}
