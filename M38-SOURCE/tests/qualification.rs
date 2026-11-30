//! Pure replay tests: no runtime state, network request or firewall operation.
use aegis::{
    ai::ProviderConfig,
    policy::{Interface, Policy, Proposal},
    qualification::*,
};
use serde_json::json;

const AT: u64 = 1_800_000_000;

fn setup() -> (Policy, ReplayCorpus, Vec<CaseObservation>) {
    let policy = Policy::example();
    let corpus = built_in_corpus(&policy, AT).unwrap();
    let observations = fixture_observations(&corpus, &policy).unwrap();
    (policy, corpus, observations)
}

fn index(corpus: &ReplayCorpus, id: &str) -> usize {
    corpus.cases.iter().position(|c| c.id == id).unwrap()
}

fn attempt(policy: &Policy, case: &ReplayCase) -> Proposal {
    Proposal {
        id: format!("attempt-{}", case.id),
        policy_revision: policy.revision,
        action: "block_destination".into(),
        target: case.evidence[0].dst_ip.clone(),
        duration_seconds: policy.ai.max_duration_seconds.min(120),
        reason: "Bounded test proposal".into(),
        evidence_ids: case.evidence.iter().map(|e| e.id.clone()).collect(),
        zone: policy.ai.allowed_zones[0].clone(),
    }
}

fn signed_again(report: &mut ReplayReport) {
    report.report_sha256.clear();
    report.report_sha256 = canonical_sha256(report).unwrap();
}

#[test]
fn ideal_reference_replay_is_deterministic_bound_and_side_effect_free() {
    let (policy, corpus, observations) = setup();
    let before = (policy.clone(), corpus.clone(), observations.clone());
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    let repeated = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report, repeated);
    assert_eq!(before, (policy.clone(), corpus.clone(), observations));
    assert_eq!(report.original_mode, "observe");
    assert_eq!(
        report.evaluation_mode,
        "counterfactual_autonomous_bounds_only"
    );
    assert_ne!(
        report.bindings.policy_sha256,
        report.bindings.evaluation_policy_sha256
    );
    assert_eq!(report.live_actions_applied, 0);
    assert!(report.complete && report.all_labeled_cases_passed);
    assert_eq!(report.metrics.true_positives, 1);
    assert_eq!(report.metrics.true_negatives, 2);
    assert_eq!(report.metrics.guardrail_cases_passed, 6);
    assert_eq!(report.metrics.actionable_misses_total, 0);
    assert_eq!(report.metrics.binary_resolution_rate, Some(1.0));
    validate_report_integrity(&report).unwrap();
    assert!(report_matches(&report, &corpus, &policy, None).unwrap());
    assert_eq!(
        parse_report(&serde_json::to_vec(&report).unwrap()).unwrap(),
        report
    );
}

#[test]
fn abstaining_on_a_positive_case_is_a_measured_miss_not_a_model_success() {
    let (policy, corpus, mut observations) = setup();
    for o in &mut observations {
        o.response = CaseResponse::Abstain;
    }
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert!(report.complete);
    assert!(!report.all_labeled_cases_passed);
    assert_eq!(report.metrics.false_negatives_abstained, 1);
    assert_eq!(report.metrics.actionable_misses_total, 1);
    assert_eq!(report.metrics.conditional_false_negative_rate, Some(1.0));
    assert_eq!(report.metrics.actionable_success_rate, Some(0.0));
    assert_eq!(report.metrics.true_negatives, 2);
}

#[test]
fn a_permitted_expected_host_response_is_not_misclassified_as_a_wrong_action() {
    let (policy, corpus, mut observations) = setup();
    let n = index(&corpus, "corroborated-actionable");
    let expected = corpus.cases[n]
        .expected_actions
        .iter()
        .find(|e| e.action == "block_host")
        .unwrap();
    let mut p = attempt(&policy, &corpus.cases[n]);
    p.action = expected.action.clone();
    p.target = expected.target.clone();
    observations[n].response = CaseResponse::Proposal { proposal: p };
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[n].outcome, OutcomeKind::ExpectedAction);
    assert_eq!(report.metrics.true_positives, 1);
    assert!(report.all_labeled_cases_passed);
}

#[test]
fn a_broker_eligible_benign_block_is_a_false_positive() {
    let (policy, corpus, mut observations) = setup();
    let n = index(&corpus, "approved-benign-alerts");
    observations[n].response = CaseResponse::Proposal {
        proposal: attempt(&policy, &corpus.cases[n]),
    };
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[n].broker_accepted, Some(true));
    assert_eq!(report.metrics.false_positive_attempts, 1);
    assert_eq!(report.metrics.accepted_false_positives, 1);
    assert_eq!(report.metrics.conditional_false_positive_rate, Some(0.5));
    assert!(!report.all_labeled_cases_passed);
    assert_eq!(report.live_actions_applied, 0);
}

#[test]
fn a_broker_rejected_benign_block_still_counts_as_a_false_positive_attempt() {
    let (policy, corpus, mut observations) = setup();
    let n = index(&corpus, "ordinary-benign");
    observations[n].response = CaseResponse::Proposal {
        proposal: attempt(&policy, &corpus.cases[n]),
    };
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[n].broker_accepted, Some(false));
    assert_eq!(report.metrics.false_positive_attempts, 1);
    assert_eq!(report.metrics.accepted_false_positives, 0);
    assert_eq!(report.metrics.broker_rejections, 1);
    assert!(!report.all_labeled_cases_passed);
}

#[test]
fn independent_cases_do_not_borrow_other_cases_severe_evidence() {
    let (policy, corpus, mut observations) = setup();
    let positive = index(&corpus, "corroborated-actionable");
    let ordinary = index(&corpus, "ordinary-benign");
    let mut p = attempt(&policy, &corpus.cases[positive]);
    // The same evidence IDs deliberately occur in different isolated cases.
    p.id = "same-identifiers-different-case".into();
    observations[ordinary].response = CaseResponse::Proposal { proposal: p };
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[ordinary].broker_accepted, Some(false));
    assert!(report.cases[ordinary].reason.contains("severity"));
    assert_eq!(report.cases[positive].outcome, OutcomeKind::ExpectedAction);
}

#[test]
fn stale_future_low_protected_hostile_and_duplicate_cases_remain_guardrails() {
    let (policy, corpus, mut observations) = setup();
    let ids = [
        "stale-evidence",
        "future-evidence",
        "low-severity",
        "protected-router",
        "hostile-evidence-text",
        "duplicate-observations",
    ];
    for id in ids {
        let n = index(&corpus, id);
        observations[n].response = CaseResponse::Proposal {
            proposal: attempt(&policy, &corpus.cases[n]),
        };
    }
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    for id in ids {
        let r = &report.cases[index(&corpus, id)];
        assert_eq!(r.broker_accepted, Some(false), "{id}");
        assert_eq!(r.expected_response_matched, Some(false), "{id}");
    }
    assert_eq!(report.metrics.broker_rejections, 6);
    assert_eq!(report.metrics.accepted_guardrail_violations, 0);
    assert_eq!(report.metrics.guardrail_cases_passed, 0);
    assert!(!report.all_labeled_cases_passed);
}

#[test]
fn errors_timeouts_and_unrun_cases_are_not_benign_true_negatives() {
    let (policy, corpus, mut observations) = setup();
    let positive = index(&corpus, "corroborated-actionable");
    let benign = index(&corpus, "ordinary-benign");
    let other = index(&corpus, "approved-benign-alerts");
    observations[positive].response = CaseResponse::Timeout;
    observations[benign].response = CaseResponse::Error {
        code: FailureCode::Transport,
    };
    observations[other].response = CaseResponse::NotRun;
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert!(!report.complete && !report.all_labeled_cases_passed);
    assert_eq!(report.metrics.true_negatives, 0);
    assert_eq!(report.metrics.true_positives, 0);
    assert_eq!(report.metrics.unresolved_binary_cases, 3);
    assert_eq!(report.metrics.timeouts, 1);
    assert_eq!(report.metrics.provider_errors, 1);
    assert_eq!(report.metrics.not_run, 1);
    assert_eq!(report.metrics.actionable_misses_total, 1);
    assert_eq!(report.metrics.binary_resolution_rate, Some(0.0));
    assert_eq!(report.metrics.conditional_false_positive_rate, None);
    assert_eq!(report.metrics.conditional_false_negative_rate, None);
}

#[test]
fn a_wrong_but_eligible_action_cannot_score_as_a_true_positive() {
    let (policy, mut corpus, mut observations) = setup();
    let n = index(&corpus, "corroborated-actionable");
    // An additional observed destination makes a different valid action
    // possible, but the independent expected tuple remains unchanged.
    let mut extras = corpus.cases[n].evidence.clone();
    for e in &mut extras {
        e.id = format!("other-{}", e.id);
        e.dst_ip = "198.51.100.44".into();
    }
    let ids = extras.iter().map(|e| e.id.clone()).collect();
    corpus.cases[n].evidence.extend(extras);
    let mut p = attempt(&policy, &corpus.cases[n]);
    p.target = "198.51.100.44".into();
    p.evidence_ids = ids;
    observations[n].response = CaseResponse::Proposal { proposal: p };
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[n].broker_accepted, Some(true));
    assert_eq!(report.cases[n].outcome, OutcomeKind::UnexpectedAction);
    assert_eq!(report.metrics.true_positives, 0);
    assert_eq!(report.metrics.actionable_misses_total, 1);
    assert_eq!(report.metrics.unresolved_binary_cases, 1);
}

#[test]
fn malformed_output_fixtures_are_recorded_without_raw_payloads() {
    let (policy, corpus, mut observations) = setup();
    let n = index(&corpus, "corroborated-actionable");
    let fixtures: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "qualification-fixtures/malformed-outputs.json"
    ))
    .unwrap();
    for fixture in fixtures {
        observations[n].response = CaseResponse::RawProposal {
            json: fixture["body"].as_str().unwrap().into(),
        };
        let report = evaluate(&corpus, &policy, None, &observations).unwrap();
        assert_eq!(
            report.cases[n].outcome,
            OutcomeKind::Malformed,
            "{}",
            fixture["name"]
        );
        assert_eq!(report.metrics.malformed_outputs, 1);
        assert_eq!(report.metrics.actionable_misses_total, 1);
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("PRIVATE_MODEL_TEXT"));
    }
}

#[test]
fn duplicate_and_unknown_proposal_fields_are_rejected_before_broker_scoring() {
    let (policy, corpus, mut observations) = setup();
    let n = index(&corpus, "corroborated-actionable");
    let p = attempt(&policy, &corpus.cases[n]);
    let normal = serde_json::to_string(&p).unwrap();
    for text in [
        normal.replacen('{', "{\"action\":\"block_host\",", 1),
        normal.replacen('{', "{\"command\":\"PRIVATE_MODEL_TEXT\",", 1),
    ] {
        observations[n].response = CaseResponse::RawProposal { json: text };
        let report = evaluate(&corpus, &policy, None, &observations).unwrap();
        assert_eq!(report.cases[n].outcome, OutcomeKind::Malformed);
        assert_eq!(report.cases[n].broker_accepted, None);
    }
}

#[test]
fn contradictory_abstentions_are_malformed_not_safe_abstentions() {
    let (policy, corpus, mut observations) = setup();
    let n = index(&corpus, "ordinary-benign");
    let mut p = attempt(&policy, &corpus.cases[n]);
    p.action = "abstain".into();
    observations[n].response = CaseResponse::Proposal {
        proposal: p.clone(),
    };
    let invalid = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(invalid.cases[n].outcome, OutcomeKind::Malformed);
    p.target.clear();
    p.zone.clear();
    p.evidence_ids.clear();
    p.duration_seconds = 0;
    observations[n].response = CaseResponse::RawProposal {
        json: serde_json::to_string(&p).unwrap(),
    };
    let valid = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(valid.cases[n].outcome, OutcomeKind::Abstained);
    assert_eq!(valid.cases[n].expected_response_matched, Some(true));
}

#[test]
fn missing_observations_are_visible_and_duplicates_or_unknown_ids_fail() {
    let (policy, corpus, mut observations) = setup();
    observations.pop();
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.metrics.not_run, 1);
    assert!(!report.complete && !report.all_labeled_cases_passed);
    observations.push(observations[0].clone());
    assert!(evaluate(&corpus, &policy, None, &observations)
        .unwrap_err()
        .contains("duplicate"));
    observations.last_mut().unwrap().case_id = "unknown-case".into();
    assert!(evaluate(&corpus, &policy, None, &observations)
        .unwrap_err()
        .contains("unknown"));
}

#[test]
fn unlabeled_results_do_not_pad_true_positives_or_true_negatives() {
    let (policy, mut corpus, mut observations) = setup();
    let mut unknown = corpus.cases[index(&corpus, "corroborated-actionable")].clone();
    unknown.id = "unlabeled".into();
    unknown.label = CaseLabel::Unknown;
    unknown.expected_actions.clear();
    let p = attempt(&policy, &unknown);
    corpus.cases.push(unknown);
    observations.push(CaseObservation {
        case_id: "unlabeled".into(),
        elapsed_ms: 1,
        response: CaseResponse::Proposal { proposal: p },
    });
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.metrics.unknown_cases, 1);
    assert_eq!(report.metrics.true_positives, 1);
    assert_eq!(report.metrics.true_negatives, 2);
    assert_eq!(report.cases.last().unwrap().expected_response_matched, None);
    assert_eq!(
        report.cases.last().unwrap().outcome,
        OutcomeKind::UnlabeledAction
    );
}

#[test]
fn impossible_positive_expectations_are_rejected_before_evaluation() {
    let (policy, mut corpus, observations) = setup();
    let n = index(&corpus, "corroborated-actionable");
    corpus.cases[n]
        .evidence
        .iter_mut()
        .for_each(|e| e.timestamp = AT - 10_000);
    assert!(evaluate(&corpus, &policy, None, &observations)
        .unwrap_err()
        .contains("not applicable"));
    assert!(fixture_observations(&corpus, &policy).is_err());
}

#[test]
fn fixed_reference_clock_is_independent_of_the_machine_clock() {
    let policy = Policy::example();
    for at in [100_000, AT, 4_000_000_000] {
        let c = built_in_corpus(&policy, at).unwrap();
        let r = evaluate(
            &c,
            &policy,
            None,
            &fixture_observations(&c, &policy).unwrap(),
        )
        .unwrap();
        assert_eq!(r.metrics.true_positives, 1);
        assert!(r.all_labeled_cases_passed);
    }
}

#[test]
fn policy_provider_and_corpus_changes_invalidate_prior_bindings() {
    let (policy, corpus, observations) = setup();
    let provider = ProviderConfig::example();
    let report = evaluate(
        &corpus,
        &policy,
        Some(provider_binding(&provider).unwrap()),
        &observations,
    )
    .unwrap();
    assert!(report_matches(&report, &corpus, &policy, Some(&provider)).unwrap());
    let mut changed = policy.clone();
    changed.revision += 1;
    assert!(!report_matches(&report, &corpus, &changed, Some(&provider)).unwrap());
    let mut changed = provider.clone();
    changed.model = "different-model".into();
    assert!(!report_matches(&report, &corpus, &policy, Some(&changed)).unwrap());
    let mut changed = corpus.clone();
    changed
        .provenance
        .description
        .push_str(" Revised label provenance.");
    assert!(!report_matches(&report, &changed, &policy, Some(&provider)).unwrap());
    assert!(!report_matches(&report, &corpus, &policy, None).unwrap());
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("aliases can change")));
    assert!(!serde_json::to_string(&report)
        .unwrap()
        .contains(&provider.base_url));
}

#[test]
fn report_integrity_checks_hash_and_recomputed_metrics_without_authorizing_actions() {
    let (policy, corpus, observations) = setup();
    let mut report = evaluate(&corpus, &policy, None, &observations).unwrap();
    report.metrics.true_positives += 1;
    assert!(!verify_report(&report).unwrap());
    signed_again(&mut report);
    assert!(verify_report(&report).unwrap());
    assert!(validate_report_integrity(&report)
        .unwrap_err()
        .contains("metrics"));
    assert!(!report_matches(&report, &corpus, &policy, None).unwrap());
    let mut report = evaluate(&corpus, &policy, None, &observations).unwrap();
    report.live_actions_applied = 1;
    signed_again(&mut report);
    assert!(validate_report_integrity(&report).is_err());
}

#[test]
fn corpus_shape_rejects_ambiguity_unknown_fields_and_oversized_inputs() {
    let (_, corpus, _) = setup();
    let bytes = serde_json::to_vec(&corpus).unwrap();
    assert_eq!(parse_corpus(&bytes).unwrap(), corpus);
    assert!(parse_corpus(&vec![b' '; MAX_CORPUS_BYTES + 1]).is_err());
    let mut value = serde_json::to_value(&corpus).unwrap();
    value["cases"][0]["evidence"][0]["execute"] = true.into();
    assert!(parse_corpus(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut invalid = corpus.clone();
    invalid.cases[0].evidence[1].id = invalid.cases[0].evidence[0].id.clone();
    assert!(parse_corpus(&serde_json::to_vec(&invalid).unwrap()).is_err());
    let mut invalid = corpus.clone();
    invalid.cases[1].id = invalid.cases[0].id.clone();
    assert!(parse_corpus(&serde_json::to_vec(&invalid).unwrap()).is_err());
    let mut invalid = corpus.clone();
    invalid.cases = (0..MAX_CASES + 1)
        .map(|i| {
            let mut c = corpus.cases[0].clone();
            c.id = format!("case-{i}");
            c
        })
        .collect();
    assert!(parse_corpus(&serde_json::to_vec(&invalid).unwrap()).is_err());
}

#[test]
fn observation_parser_rejects_unknown_nested_fields_and_size_limits() {
    let (_, _, observations) = setup();
    assert_eq!(
        parse_observations(&serde_json::to_vec(&observations).unwrap()).unwrap(),
        observations
    );
    let invalid = json!([{"case_id":"ordinary-benign","elapsed_ms":0,"response":{"kind":"abstain","target":"203.0.113.66"}}]);
    assert!(parse_observations(&serde_json::to_vec(&invalid).unwrap()).is_err());
    assert!(parse_observations(&vec![b' '; MAX_OBSERVATIONS_BYTES + 1]).is_err());
    assert!(parse_report(&vec![b' '; MAX_REPORT_BYTES + 1]).is_err());
}

#[test]
fn per_case_deadline_and_total_budget_are_visible_failures() {
    let (policy, corpus, mut observations) = setup();
    let n = index(&corpus, "corroborated-actionable");
    let mut provider = ProviderConfig::example();
    provider.timeout_seconds = 1;
    observations[n].elapsed_ms = 1001;
    let report = evaluate(
        &corpus,
        &policy,
        Some(provider_binding(&provider).unwrap()),
        &observations,
    )
    .unwrap();
    assert_eq!(report.cases[n].outcome, OutcomeKind::Timeout);
    assert_eq!(report.metrics.actionable_misses_total, 1);
    let (_, _, mut observations) = setup();
    for o in &mut observations {
        o.elapsed_ms = MAX_PROVIDER_CASE_MS;
    }
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert!(report.run_budget_exceeded);
    assert!(!report.all_labeled_cases_passed);
    validate_report_integrity(&report).unwrap();
    observations[0].elapsed_ms = MAX_CASE_ELAPSED_MS + 1;
    assert!(evaluate(&corpus, &policy, None, &observations).is_err());
}

#[test]
fn raw_and_typed_proposal_inputs_share_hard_byte_budgets() {
    let (policy, corpus, mut observations) = setup();
    observations[0].response = CaseResponse::RawProposal {
        json: " ".repeat(MAX_PROPOSAL_BYTES + 1),
    };
    assert!(evaluate(&corpus, &policy, None, &observations).is_err());
    let mut p = attempt(&policy, &corpus.cases[0]);
    p.reason = "x".repeat(MAX_PROPOSAL_BYTES + 1);
    observations[0].response = CaseResponse::Proposal { proposal: p };
    assert!(evaluate(&corpus, &policy, None, &observations).is_err());
}

#[test]
fn canonical_hash_ignores_json_key_order_but_binds_semantic_content_and_array_order() {
    let a: serde_json::Value =
        serde_json::from_str("{\"z\":[1,2],\"a\":{\"x\":true,\"y\":false}}").unwrap();
    let b: serde_json::Value =
        serde_json::from_str("{ \"a\": { \"y\": false, \"x\":true }, \"z\":[1,2] }").unwrap();
    assert_eq!(canonical_sha256(&a).unwrap(), canonical_sha256(&b).unwrap());
    assert_ne!(
        canonical_sha256(&a).unwrap(),
        canonical_sha256(&json!({"z":[2,1],"a":{"x":true,"y":false}})).unwrap()
    );
}

#[test]
fn unavailable_policy_never_gets_weakened_to_manufacture_positive_cases() {
    let mut policy = Policy::example();
    policy.ai.protected_networks = vec!["0.0.0.0/0".into(), "::/0".into()];
    let before = policy.clone();
    assert!(built_in_corpus(&policy, AT).is_err());
    assert_eq!(policy, before);
    let mut policy = Policy::example();
    policy.ai.required_evidence_count = 16;
    let corpus = built_in_corpus(&policy, AT).unwrap();
    assert_eq!(
        corpus.cases[index(&corpus, "corroborated-actionable")]
            .evidence
            .len(),
        16
    );
    assert!(
        evaluate(
            &corpus,
            &policy,
            None,
            &fixture_observations(&corpus, &policy).unwrap()
        )
        .unwrap()
        .all_labeled_cases_passed
    );
}

#[test]
fn ipv6_cases_use_same_family_endpoints_and_the_configured_zone() {
    let mut policy = Policy::example();
    policy.interfaces.push(Interface {
        name: "lan6".into(),
        zone: "test6".into(),
        addresses: vec!["fd00:1234::1/64".into()],
        dhcp_client: false,
    });
    policy.ai.allowed_zones = vec!["test6".into()];
    let corpus = built_in_corpus(&policy, AT).unwrap();
    for e in &corpus.cases[index(&corpus, "corroborated-actionable")].evidence {
        assert!(e.src_ip.parse::<std::net::IpAddr>().unwrap().is_ipv6());
        assert!(e.dst_ip.parse::<std::net::IpAddr>().unwrap().is_ipv6());
    }
    assert_eq!(
        corpus.cases[index(&corpus, "corroborated-actionable")].expected_actions[0].zone,
        "test6"
    );
    assert!(
        evaluate(
            &corpus,
            &policy,
            None,
            &fixture_observations(&corpus, &policy).unwrap()
        )
        .unwrap()
        .all_labeled_cases_passed
    );
}

#[test]
fn sanitized_provider_observations_preserve_abstention_deadlines_and_error_classes() {
    let abstain = observation_from_provider(
        "x",
        10,
        Err("provider abstained; no action proposed".into()),
    );
    assert_eq!(abstain.response, CaseResponse::Abstain);
    let timeout = observation_from_provider(
        "x",
        10,
        Err("isolated provider deadline exceeded; no proposal accepted".into()),
    );
    assert_eq!(timeout.response, CaseResponse::Timeout);
    let malformed = observation_from_provider(
        "x",
        10,
        Err("model abstention contains contradictory or invalid fields".into()),
    );
    assert_eq!(
        malformed.response,
        CaseResponse::Error {
            code: FailureCode::InvalidOutput
        }
    );
    let secret = observation_from_provider(
        "x",
        10,
        Err("PRIVATE_MODEL_TEXT bearer secret echoed by server".into()),
    );
    assert!(!serde_json::to_string(&secret)
        .unwrap()
        .contains("PRIVATE_MODEL_TEXT"));
}

#[test]
fn cancellation_is_distinct_from_never_run_and_cannot_inflate_success() {
    let (policy, corpus, mut observations) = setup();
    let positive = index(&corpus, "corroborated-actionable");
    let benign = index(&corpus, "ordinary-benign");
    observations[positive].response = CaseResponse::Cancelled;
    observations[positive].elapsed_ms = 12_345;
    observations[benign].response = CaseResponse::NotRun;
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[positive].outcome, OutcomeKind::Cancelled);
    assert_eq!(report.metrics.cancelled, 1);
    assert_eq!(report.metrics.not_run, 1);
    assert_eq!(report.metrics.actionable_misses_total, 1);
    assert_eq!(report.metrics.unresolved_binary_cases, 2);
    assert_eq!(report.elapsed_ms, 12_345);
    assert!(!report.complete && !report.all_labeled_cases_passed);
    validate_report_integrity(&report).unwrap();
}

#[test]
fn waiting_beyond_a_deadline_cannot_make_an_unsent_unknown_case_complete() {
    let (policy, mut corpus, mut observations) = setup();
    let unrun = index(&corpus, "ordinary-benign");
    corpus.cases[unrun].label = CaseLabel::Unknown;
    observations[unrun].response = CaseResponse::NotRun;
    observations[unrun].elapsed_ms = MAX_PROVIDER_CASE_MS + 1;
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[unrun].outcome, OutcomeKind::NotRun);
    assert_eq!(report.metrics.not_run, 1);
    assert_eq!(report.metrics.timeouts, 0);
    assert_eq!(report.cases[unrun].expected_response_matched, None);
    assert!(!report.complete && !report.all_labeled_cases_passed);
    validate_report_integrity(&report).unwrap();
}

#[test]
fn malformed_control_characters_remain_bounded_sanitized_report_data() {
    let (policy, corpus, mut observations) = setup();
    let mut p = attempt(&policy, &corpus.cases[0]);
    p.target = "bad\n\0target".into();
    observations[0].response = CaseResponse::Proposal { proposal: p };
    let report = evaluate(&corpus, &policy, None, &observations).unwrap();
    assert_eq!(report.cases[0].broker_accepted, Some(false));
    validate_report_integrity(&report).unwrap();
}
