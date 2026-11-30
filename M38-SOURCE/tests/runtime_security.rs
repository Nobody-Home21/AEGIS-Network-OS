use aegis::{
    policy::{Evidence, Policy, Proposal},
    runtime::{self, Runtime, Snapshot},
    storage,
};
use tempfile::TempDir;

fn setup(mode: &str) -> (TempDir, Runtime) {
    let d = tempfile::tempdir().unwrap();
    runtime::initialize(d.path()).unwrap();
    let mut p = Policy::example();
    p.ai.mode = mode.into();
    p.ai.required_evidence_count = 2;
    storage::atomic_json(&d.path().join("state.json"), &Snapshot::new(p)).unwrap();
    let r = Runtime::open(d.path(), false, "/usr/sbin/nft".into()).unwrap();
    (d, r)
}
fn observations() -> Vec<Evidence> {
    (0..2)
        .map(|i| Evidence {
            id: format!("ev-{i}"),
            timestamp: runtime::now(),
            source: "suricata".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.10".into(),
            dst_ip: "203.0.113.55".into(),
            severity: 9,
            summary: format!("Corroborating observation {i}"),
        })
        .collect()
}
fn proposal(r: &Runtime, id: &str) -> Proposal {
    Proposal {
        id: id.into(),
        policy_revision: r.snapshot().unwrap().policy.revision,
        action: "block_host".into(),
        target: "192.168.50.10".into(),
        duration_seconds: 120,
        reason: "Scoped mitigation for corroborated alerts".into(),
        evidence_ids: vec!["ev-0".into(), "ev-1".into()],
        zone: "lan".into(),
    }
}

#[test]
fn only_one_broker_can_write_the_state() {
    let (d, _r) = setup("defend");
    assert!(Runtime::open(d.path(), false, "/usr/sbin/nft".into()).is_err());
    assert!(runtime::initialize(d.path()).is_err());
}
#[test]
fn live_mode_requires_dedicated_appliance() {
    let d = tempfile::tempdir().unwrap();
    assert!(Runtime::open(d.path(), true, "/usr/sbin/nft".into()).is_err());
}
#[test]
fn scoped_action_persists_without_changing_host_network() {
    let (d, r) = setup("defend");
    r.ingest(observations()).unwrap();
    let v = r
        .record_proposal(proposal(&r, "action1"), None, true)
        .unwrap();
    assert_eq!(v["status"], "active");
    assert_eq!(v["live_enforcement"], false);
    drop(r);
    let r = Runtime::open(d.path(), false, "/usr/sbin/nft".into()).unwrap();
    assert_eq!(r.snapshot().unwrap().active_actions.len(), 1);
}
#[test]
fn rejected_action_is_audited_without_enforcement() {
    let (_d, r) = setup("defend");
    r.ingest(observations()).unwrap();
    let mut p = proposal(&r, "action1");
    p.target = "192.168.50.1".into();
    let v = r.record_proposal(p, None, true).unwrap();
    assert_eq!(v["status"], "rejected");
    assert!(r.snapshot().unwrap().active_actions.is_empty());
    assert!(r.audit_tail().unwrap().len() >= 3);
}
#[test]
fn expiration_removes_only_the_scoped_action() {
    let (_d, r) = setup("defend");
    r.ingest(observations()).unwrap();
    r.record_proposal(proposal(&r, "action1"), None, true)
        .unwrap();
    let p = r.snapshot().unwrap().policy;
    r.tick(runtime::now() + 121).unwrap();
    let s = r.snapshot().unwrap();
    assert!(s.active_actions.is_empty());
    assert_eq!(s.policy, p);
    assert_eq!(s.proposals[0].status, "expired");
}
#[test]
fn freeze_blocks_mutations_but_keeps_existing_defense() {
    let (_d, r) = setup("defend");
    r.ingest(observations()).unwrap();
    r.record_proposal(proposal(&r, "action1"), None, true)
        .unwrap();
    r.set_frozen(true).unwrap();
    assert_eq!(r.snapshot().unwrap().active_actions.len(), 1);
    assert!(r.export_nft().unwrap().contains("192.168.50.10"));
    let v = r
        .record_proposal(proposal(&r, "action2"), None, true)
        .unwrap();
    assert_eq!(v["status"], "rejected");
}
#[test]
fn false_positive_feedback_withdraws_and_prevents_repeat() {
    let (_d, r) = setup("defend");
    r.ingest(observations()).unwrap();
    r.record_proposal(proposal(&r, "action1"), None, true)
        .unwrap();
    r.feedback("action1", "false_positive", "Verified authorized scanner")
        .unwrap();
    assert!(r.snapshot().unwrap().active_actions.is_empty());
    let v = r
        .record_proposal(proposal(&r, "action2"), None, true)
        .unwrap();
    assert_eq!(v["status"], "rejected");
    assert!(v["explanation"]
        .as_str()
        .unwrap()
        .contains("false-positive"));
}
#[test]
fn assist_proposes_but_requires_explicit_operator_activation() {
    let (_d, r) = setup("assist");
    r.ingest(observations()).unwrap();
    let v = r
        .record_proposal(proposal(&r, "assisted"), None, false)
        .unwrap();
    assert_eq!(v["status"], "proposed");
    assert!(r.snapshot().unwrap().active_actions.is_empty());
    r.activate("assisted").unwrap();
    assert_eq!(r.snapshot().unwrap().active_actions.len(), 1);
}
#[test]
fn assist_cannot_automatically_apply() {
    let (_d, r) = setup("assist");
    r.ingest(observations()).unwrap();
    let v = r
        .record_proposal(proposal(&r, "assisted"), None, true)
        .unwrap();
    assert_eq!(v["status"], "rejected");
}
#[test]
fn observe_never_activates_actions() {
    let (_d, r) = setup("observe");
    r.ingest(observations()).unwrap();
    assert_eq!(
        r.record_proposal(proposal(&r, "observed"), None, true)
            .unwrap()["status"],
        "rejected"
    );
}
#[test]
fn stale_candidate_cannot_overwrite_manual_revision() {
    let (_d, r) = setup("defend");
    r.ingest(observations()).unwrap();
    let old = proposal(&r, "stale");
    let mut p = r.snapshot().unwrap().policy;
    p.hostname = "new-hostname".into();
    let c = r.replace_policy(p, 1).unwrap();
    r.confirm(c["commit_id"].as_str().unwrap()).unwrap();
    assert_eq!(
        r.record_proposal(old, None, true).unwrap()["status"],
        "rejected"
    );
    assert_eq!(r.snapshot().unwrap().policy.hostname, "new-hostname");
}
#[test]
fn unconfirmed_manual_changes_roll_back_with_new_revision() {
    let (_d, r) = setup("observe");
    let mut p = r.snapshot().unwrap().policy;
    p.hostname = "candidate".into();
    r.replace_policy(p, 1).unwrap();
    assert_eq!(r.snapshot().unwrap().policy.revision, 2);
    r.tick(runtime::now() + 100).unwrap();
    let s = r.snapshot().unwrap();
    assert_eq!(s.policy.revision, 3);
    assert_ne!(s.policy.hostname, "candidate");
}
#[test]
fn restart_never_confirms_pending_policy_or_reuses_revision() {
    let (d, r) = setup("observe");
    let mut p = r.snapshot().unwrap().policy;
    p.hostname = "candidate".into();
    r.replace_policy(p, 1).unwrap();
    drop(r);
    let r = Runtime::open(d.path(), false, "/usr/sbin/nft".into()).unwrap();
    assert_eq!(r.snapshot().unwrap().policy.revision, 3);
    assert_ne!(r.snapshot().unwrap().policy.hostname, "candidate");
}
#[test]
fn confirmed_manual_policy_survives_restart() {
    let (d, r) = setup("observe");
    let mut p = r.snapshot().unwrap().policy;
    p.hostname = "retained".into();
    let c = r.replace_policy(p, 1).unwrap();
    r.confirm(c["commit_id"].as_str().unwrap()).unwrap();
    drop(r);
    let r = Runtime::open(d.path(), false, "/usr/sbin/nft".into()).unwrap();
    assert_eq!(r.snapshot().unwrap().policy.hostname, "retained");
    assert_eq!(r.snapshot().unwrap().policy.revision, 2);
}
#[test]
fn repeated_evidence_id_is_idempotent() {
    let (_d, r) = setup("defend");
    r.ingest(observations()).unwrap();
    r.ingest(observations()).unwrap();
    assert_eq!(r.snapshot().unwrap().evidence.len(), 2);
    assert_eq!(r.snapshot().unwrap().baselines[0].event_count, 2);
}
#[test]
fn future_evidence_is_not_accepted() {
    let (_d, r) = setup("defend");
    let mut e = observations();
    e[0].timestamp += 100;
    assert!(r.ingest(e).is_err());
    assert!(r.snapshot().unwrap().evidence.is_empty());
}
#[test]
fn provider_revocation_invalidates_completed_response() {
    let (_d, r) = setup("autonomous");
    r.ingest(observations()).unwrap();
    let provider = aegis::ai::ProviderConfig::example();
    let hash = storage::digest(&serde_json::to_vec(&provider).unwrap());
    r.set_providers(vec![provider.clone()], r.snapshot().unwrap().generation)
        .unwrap();
    r.set_providers(vec![], r.snapshot().unwrap().generation)
        .unwrap();
    assert!(r
        .record_proposal_bound(proposal(&r, "late"), Some(provider.id), true, Some(&hash))
        .is_err());
    assert!(r.snapshot().unwrap().active_actions.is_empty());
}
#[test]
fn inference_budget_and_context_bound_are_enforced() {
    let (_d, r) = setup("assist");
    r.ingest(observations()).unwrap();
    let mut p = aegis::ai::ProviderConfig::example();
    p.max_evidence_items = 1;
    r.set_providers(vec![p.clone()], r.snapshot().unwrap().generation)
        .unwrap();
    for _ in 0..60 {
        let (_, _, e) = r.reserve_inference(&p.id, false).unwrap();
        assert_eq!(e.len(), 1);
    }
    assert!(r.reserve_inference(&p.id, false).is_err());
}
