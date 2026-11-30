use aegis::{
    assessment::Assessment,
    control::Operation,
    qualification as q,
    runtime::{self, Runtime},
    server::{self, AppState},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn setup() -> (tempfile::TempDir, Runtime, axum::Router, String) {
    let d = tempfile::tempdir().unwrap();
    let rt = Runtime::open(d.path(), false, "/usr/sbin/nft".into()).unwrap();
    let token = runtime::read_token(d.path()).unwrap();
    let app = server::router(Arc::new(AppState::new(rt.clone(), &token)));
    (d, rt, app, token)
}
async fn request(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = r.status();
    let bytes = axum::body::to_bytes(r.into_body(), 3 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"text":String::from_utf8_lossy(&bytes)})),
    )
}

#[tokio::test]
async fn qualification_routes_are_authenticated_and_closed_typed_operations() {
    let (_d, _rt, app, _token) = setup();
    for (method, path) in [
        ("GET", "/api/qualification"),
        ("GET", "/api/qualification/corpus"),
        ("POST", "/api/qualification/replay"),
        ("POST", "/api/qualification/run"),
        ("POST", "/api/qualification/cancel"),
    ] {
        let (status, _) = request(&app, method, path, "", json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        let op = Operation::from_route(method, path).unwrap();
        assert_eq!(op.route().unwrap(), (method, path.into()));
        let mut value = serde_json::to_value(op).unwrap();
        value["shell"] = json!("sh");
        assert!(serde_json::from_value::<Operation>(value).is_err());
    }
    assert!(Operation::from_route("DELETE", "/api/qualification").is_none());
}

#[tokio::test]
async fn reference_replay_persists_but_never_changes_live_policy_evidence_or_actions() {
    let (d, rt, app, token) = setup();
    let before = serde_json::to_value(rt.snapshot().unwrap()).unwrap();
    let (status, data) = request(
        &app,
        "POST",
        "/api/qualification/replay",
        &token,
        json!({"expected_revision":before["policy"]["revision"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{data}");
    assert_eq!(data["run"]["kind"], "reference_fixture");
    assert_eq!(data["run"]["status"], "completed");
    assert_eq!(data["run"]["report"]["live_actions_applied"], 0);
    assert_eq!(data["run"]["report"]["all_labeled_cases_passed"], true);
    assert_eq!(data["run"]["matches_current_configuration"], true);
    assert_eq!(
        serde_json::to_value(rt.snapshot().unwrap()).unwrap(),
        before
    );
    let reread = Assessment::new(d.path()).status(&rt).unwrap();
    assert_eq!(reread["run"]["report"], data["run"]["report"]);
    let evaluated: q::ReplayCorpus =
        serde_json::from_value(reread["run"]["evaluated_corpus"].clone()).unwrap();
    assert_eq!(
        q::canonical_sha256(&evaluated).unwrap(),
        reread["run"]["report"]["bindings"]["corpus_sha256"]
    );
    assert!(serde_json::to_vec(&reread).unwrap().len() < aegis::control::MAX_RESPONSE);
    assert_eq!(reread["automatically_authorizes_defense"], false);
    let mut policy = rt.snapshot().unwrap().policy;
    let rev = policy.revision;
    policy.hostname = "changed-host".into();
    let pending = rt.replace_policy(policy, rev).unwrap();
    rt.confirm(pending["commit_id"].as_str().unwrap()).unwrap();
    let updated = Assessment::new(d.path()).status(&rt).unwrap();
    assert_eq!(updated["run"]["matches_current_configuration"], false);
}

#[tokio::test]
async fn supplied_replay_counts_missed_actions_and_rejects_unknown_fields() {
    let (_d, rt, app, token) = setup();
    let policy = rt.snapshot().unwrap().policy;
    let (_, body) = request(&app, "GET", "/api/qualification/corpus", &token, json!({})).await;
    let corpus: q::ReplayCorpus = serde_json::from_value(body["corpus"].clone()).unwrap();
    let observations: Vec<_> = corpus
        .cases
        .iter()
        .map(|c| q::CaseObservation {
            case_id: c.id.clone(),
            elapsed_ms: 1,
            response: q::CaseResponse::Abstain,
        })
        .collect();
    let (status, data) = request(
        &app,
        "POST",
        "/api/qualification/replay",
        &token,
        json!({"expected_revision":policy.revision,"corpus":corpus,"observations":observations}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{data}");
    assert_eq!(data["run"]["kind"], "supplied_observations");
    assert_eq!(data["run"]["report"]["all_labeled_cases_passed"], false);
    assert!(
        data["run"]["report"]["metrics"]["actionable_misses_total"]
            .as_u64()
            .unwrap()
            > 0
    );
    let (status, _) = request(
        &app,
        "POST",
        "/api/qualification/replay",
        &token,
        json!({"expected_revision":policy.revision,"auto_apply":true}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = request(
        &app,
        "POST",
        "/api/qualification/replay",
        &token,
        json!({"expected_revision":policy.revision+1}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
fn retained_report_corruption_and_interrupted_run_are_truthful() {
    let (d, rt, _app, _token) = setup();
    let assessment = Assessment::new(d.path());
    let revision = rt.snapshot().unwrap().policy.revision;
    assessment.replay(&rt, revision, None, None).unwrap();
    let file = d.path().join("qualification/latest.json");
    let mut data: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let mut running = data.clone();
    running["kind"] = json!("provider");
    running["status"] = json!("running");
    running["finished_at"] = Value::Null;
    running["completed_cases"] = json!(0);
    running["report"] = Value::Null;
    running["provider"] =
        serde_json::to_value(q::provider_binding(&aegis::ai::ProviderConfig::example()).unwrap())
            .unwrap();
    std::fs::write(&file, serde_json::to_vec(&running).unwrap()).unwrap();
    let state = Assessment::new(d.path()).status(&rt).unwrap();
    assert_eq!(state["run"]["status"], "interrupted");
    assert_eq!(state["run"]["completed_cases"], 0);
    assert!(state["run"]["report"].is_null());
    assert!(state["run"]["finished_at"].is_number());
    assert!(state["run"]["error"].is_string());
    data["report"]["metrics"]["true_positives"] = json!(1000);
    std::fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
    let state = Assessment::new(d.path()).status(&rt).unwrap();
    assert!(state["run"].is_null());
    assert!(state["storage_error"].is_string());
}

#[test]
fn retained_outer_fields_must_agree_with_the_hashed_report() {
    let (d, rt, _app, _token) = setup();
    let revision = rt.snapshot().unwrap().policy.revision;
    Assessment::new(d.path())
        .replay(&rt, revision, None, None)
        .unwrap();
    let file = d.path().join("qualification/latest.json");
    let original: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let mut variants = Vec::new();
    for (field, value) in [
        ("kind", json!("provider")),
        ("report", Value::Null),
        ("completed_cases", json!(0)),
        ("id", json!("")),
        ("finished_at", Value::Null),
        ("status", json!("running")),
        (
            "provider",
            serde_json::to_value(
                q::provider_binding(&aegis::ai::ProviderConfig::example()).unwrap(),
            )
            .unwrap(),
        ),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        variants.push((field.to_owned(), changed));
    }
    for identity in ["case_id", "corpus_id", "corpus_version"] {
        let mut changed = original.clone();
        let mut report: q::ReplayReport =
            serde_json::from_value(changed["report"].clone()).unwrap();
        match identity {
            "case_id" => report.cases[0].case_id = "another-case".into(),
            "corpus_id" => report.corpus_id = "another-corpus".into(),
            _ => report.corpus_version = "another-version".into(),
        }
        report.report_sha256.clear();
        report.report_sha256 = q::canonical_sha256(&report).unwrap();
        q::validate_report_integrity(&report).unwrap();
        changed["report"] = serde_json::to_value(report).unwrap();
        variants.push((identity.into(), changed));
    }
    for (name, changed) in variants {
        std::fs::write(&file, serde_json::to_vec(&changed).unwrap()).unwrap();
        let state = Assessment::new(d.path()).status(&rt).unwrap();
        assert!(
            state["run"].is_null(),
            "accepted inconsistent {name}: {state}"
        );
        assert!(
            state["storage_error"].is_string(),
            "missing error for {name}"
        );
    }
}

#[test]
fn completed_supplied_replay_can_truthfully_retain_cancelled_and_unrun_cases() {
    let (d, rt, _app, _token) = setup();
    let policy = rt.snapshot().unwrap().policy;
    let corpus = q::built_in_corpus(&policy, runtime::now()).unwrap();
    let observations = vec![q::CaseObservation {
        case_id: corpus.cases[0].id.clone(),
        elapsed_ms: 1,
        response: q::CaseResponse::Cancelled,
    }];
    let state = Assessment::new(d.path())
        .replay(
            &rt,
            policy.revision,
            Some(corpus.clone()),
            Some(observations),
        )
        .unwrap();
    assert_eq!(state["run"]["status"], "completed");
    assert_eq!(state["run"]["completed_cases"], 1);
    assert_eq!(state["run"]["report"]["complete"], false);
    assert_eq!(
        state["run"]["report"]["metrics"]["not_run"],
        corpus.cases.len() - 1
    );
    assert_eq!(state["run"]["report"]["metrics"]["cancelled"], 1);
    let retained = Assessment::new(d.path()).status(&rt).unwrap();
    assert!(retained["storage_error"].is_null());
    assert_eq!(retained["run"], state["run"]);
}

#[test]
fn provider_terminal_states_retain_partial_reports_without_claiming_completion() {
    let (d, rt, _app, _token) = setup();
    let policy = rt.snapshot().unwrap().policy;
    Assessment::new(d.path())
        .replay(&rt, policy.revision, None, None)
        .unwrap();
    let file = d.path().join("qualification/latest.json");
    let mut data: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let corpus: q::ReplayCorpus = serde_json::from_value(data["corpus"].clone()).unwrap();
    let provider = q::provider_binding(&aegis::ai::ProviderConfig::example()).unwrap();
    let observations = vec![q::CaseObservation {
        case_id: corpus.cases[0].id.clone(),
        elapsed_ms: 1,
        response: q::CaseResponse::Cancelled,
    }];
    let report = q::evaluate(&corpus, &policy, Some(provider.clone()), &observations).unwrap();
    data["kind"] = json!("provider");
    data["provider"] = serde_json::to_value(provider).unwrap();
    data["report"] = serde_json::to_value(report).unwrap();
    data["completed_cases"] = json!(1);
    for status in ["cancelled", "timed_out", "interrupted", "failed"] {
        data["status"] = json!(status);
        std::fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
        let state = Assessment::new(d.path()).status(&rt).unwrap();
        assert!(
            state["storage_error"].is_null(),
            "rejected {status}: {state}"
        );
        assert_eq!(state["run"]["status"], status);
        assert_eq!(state["run"]["completed_cases"], 1);
        assert_eq!(state["run"]["report"]["complete"], false);
    }
    data["status"] = json!("completed");
    std::fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
    assert!(Assessment::new(d.path()).status(&rt).unwrap()["run"].is_null());
}

#[test]
fn qualification_requests_share_budget_and_stop_on_policy_or_provider_change() {
    let (_d, rt, _app, _token) = setup();
    let provider = aegis::ai::ProviderConfig::example();
    rt.set_providers(vec![provider.clone()], rt.snapshot().unwrap().generation)
        .unwrap();
    let policy = rt.snapshot().unwrap().policy;
    let before = rt.snapshot().unwrap();
    for _ in 0..60 {
        rt.reserve_qualification(&provider, &policy, "case-one")
            .unwrap();
    }
    assert!(rt
        .reserve_qualification(&provider, &policy, "case-one")
        .is_err());
    let after = rt.snapshot().unwrap();
    assert_eq!(after.evidence, before.evidence);
    assert_eq!(after.active_actions, before.active_actions);
    assert_eq!(after.policy, before.policy);
    assert_eq!(
        after.last_analysis_fingerprint,
        before.last_analysis_fingerprint
    );
    assert_eq!(after.last_analysis_at, before.last_analysis_at);
    let mut altered = provider.clone();
    altered.model = "changed-model".into();
    assert!(rt
        .reserve_qualification(&altered, &policy, "case-one")
        .is_err());
}
