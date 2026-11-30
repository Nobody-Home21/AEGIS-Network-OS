use aegis::{
    detection::{
        self, ActivateInput, CandidateInput, DetectionStore, RevisionInput, RuleSource,
        RuleValidator, SourcesInput, ValidationReport,
    },
    storage,
};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::{fs, path::Path, sync::Arc};

fn rule(sid: u32) -> String {
    format!("alert http any any -> any any (msg:\"AEGIS explicit harmless test\"; content:\"AEGIS_LAB_ONLY_{sid}\"; sid:{sid}; rev:1;)\n")
}
fn candidate(revision: u64, sid: u32) -> CandidateInput {
    CandidateInput {
        expected_revision: revision,
        source_id: "manual".into(),
        label: format!("Test {sid}"),
        rules: rule(sid),
        disabled_sids: vec![],
        disabled_categories: vec![],
    }
}
fn revision(store: &DetectionStore) -> u64 {
    store.status().unwrap()["revision"].as_u64().unwrap()
}
fn stage_activate(store: &DetectionStore, sid: u32) -> Value {
    let c = store.stage(candidate(revision(store), sid)).unwrap();
    store
        .activate(ActivateInput {
            expected_revision: c["revision"].as_u64().unwrap(),
            candidate_id: c["candidate"]["id"].as_str().unwrap().into(),
        })
        .unwrap()
}

#[test]
fn stage_does_not_change_installed_rules_and_activation_can_roll_back() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    let c = s.stage(candidate(1, 1001)).unwrap();
    assert!(!d.path().join("sensor/local.rules").exists());
    assert_eq!(
        c["candidate"]["validation"]["engine"],
        "structural_lab_only"
    );
    s.activate(ActivateInput {
        expected_revision: 2,
        candidate_id: c["candidate"]["id"].as_str().unwrap().into(),
    })
    .unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("sensor/local.rules")).unwrap(),
        rule(1001)
    );
    stage_activate(&s, 1002);
    s.rollback(RevisionInput {
        expected_revision: revision(&s),
    })
    .unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("sensor/local.rules")).unwrap(),
        rule(1001)
    );
    assert_eq!(s.status().unwrap()["running_current_rules"], false);
}
#[test]
fn stale_generation_and_changed_candidate_are_rejected_without_rule_write() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    let first = s.stage(candidate(1, 1001)).unwrap();
    assert!(s.stage(candidate(1, 1002)).is_err());
    s.stage(candidate(2, 1002)).unwrap();
    assert!(s
        .activate(ActivateInput {
            expected_revision: 3,
            candidate_id: first["candidate"]["id"].as_str().unwrap().into()
        })
        .is_err());
    assert!(!d.path().join("sensor/local.rules").exists());
}
#[test]
fn rejects_tampered_candidate_before_activation() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    let c = s.stage(candidate(1, 1001)).unwrap();
    let id = c["candidate"]["id"].as_str().unwrap();
    fs::write(
        d.path().join(format!("detection/versions/{id}.rules")),
        rule(9999),
    )
    .unwrap();
    assert!(s
        .activate(ActivateInput {
            expected_revision: 2,
            candidate_id: id.into()
        })
        .unwrap_err()
        .to_string()
        .contains("integrity"));
    assert!(!d.path().join("sensor/local.rules").exists());
}
#[test]
fn disables_only_known_unique_sids_and_preserves_other_rules() {
    let raw = rule(1001) + &rule(1002);
    let (out, count, disabled) = detection::prepare_rules(&raw, &[1001]).unwrap();
    assert_eq!(count, 1);
    assert_eq!(disabled, vec![1001]);
    assert_eq!(String::from_utf8(out).unwrap(), rule(1002));
    for ids in [vec![1003], vec![1001, 1001], vec![1001, 1002], vec![0]] {
        assert!(detection::prepare_rules(&raw, &ids).is_err());
    }
}
#[test]
fn structural_parser_rejects_executable_file_backed_and_ambiguous_rules() {
    for text in [
        "alert tcp any any -> any any (lua:evil.lua; sid:1;)",
        "alert tcp any any -> any any (luajit:evil.lua; sid:1;)",
        "alert tcp any any -> any any (dataset:secret,type string,load /etc/shadow; sid:1;)",
        "alert tcp any any -> any any (datarep:secret,>,1; sid:1;)",
        "include /etc/shadow",
        "alert tcp any any -> any any (sid:1;sid:2;)",
        "alert tcp any any -> any any (msg:\"unterminated; sid:1;)",
        "alert tcp any any -> any any (sid:1)",
        "alert tcp any any -> any any (sid:0;)",
    ] {
        assert!(
            detection::prepare_rules(text, &[]).is_err(),
            "accepted {text}"
        );
    }
    assert!(detection::prepare_rules(&(rule(1) + &rule(1)), &[]).is_err());
    let quoted =
        "alert tcp any any -> any any (msg:\"literal lua:dataset;sid:99; \\\"quote\\\"\"; sid:1;)";
    assert!(detection::prepare_rules(quoted, &[]).is_ok());
}
struct Reject;
impl RuleValidator for Reject {
    fn validate(&self, _: &Path) -> Result<ValidationReport> {
        bail!("explicit validator rejection")
    }
}
#[test]
fn native_validator_failure_does_not_create_accepted_candidate() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::with_validator(d.path(), Arc::new(Reject));
    assert!(s.stage(candidate(1, 1001)).is_err());
    assert_eq!(s.status().unwrap()["candidate_id"], Value::Null);
    assert_eq!(revision(&s), 1);
}
#[test]
fn retains_bounded_history_and_preserves_the_actual_previous_version() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    for id in 1000..1012 {
        stage_activate(&s, id);
    }
    assert_eq!(
        s.status().unwrap()["versions"].as_array().unwrap().len(),
        detection::MAX_VERSIONS
    );
    let files = fs::read_dir(d.path().join("detection/versions"))
        .unwrap()
        .count();
    assert_eq!(files, detection::MAX_VERSIONS * 2);
    s.rollback(RevisionInput {
        expected_revision: revision(&s),
    })
    .unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("sensor/local.rules")).unwrap(),
        rule(1010)
    );
}
#[test]
fn first_managed_activation_preserves_existing_operator_rules() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("sensor")).unwrap();
    fs::write(d.path().join("sensor/local.rules"), rule(900)).unwrap();
    let s = DetectionStore::new(d.path(), false);
    assert_eq!(s.status().unwrap()["unmanaged_rules_present"], true);
    stage_activate(&s, 1001);
    s.rollback(RevisionInput {
        expected_revision: revision(&s),
    })
    .unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("sensor/local.rules")).unwrap(),
        rule(900)
    );
}
#[test]
fn interrupted_activation_recovers_previous_file_and_revision() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    stage_activate(&s, 1001);
    let c = s.stage(candidate(revision(&s), 1002)).unwrap();
    let target = c["candidate"]["id"].clone();
    let p = d.path().join("detection/index.json");
    let mut index: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    let old = index["active"].clone();
    index["pending"] = json!({"target":target,"previous":old,"previous_previous":null});
    storage::atomic_json(&p, &index).unwrap();
    fs::write(d.path().join("sensor/local.rules"), rule(1002)).unwrap();
    assert!(s.stage(candidate(revision(&s), 1003)).is_err());
    assert!(s.recover().unwrap());
    assert_eq!(s.status().unwrap()["active_id"], old);
    assert_eq!(
        fs::read_to_string(d.path().join("sensor/local.rules")).unwrap(),
        rule(1001)
    );
    assert!(!s.recover().unwrap());
}
#[test]
fn invalid_or_unregistered_sources_cannot_label_uploaded_rules_as_downloaded() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    let mut input = candidate(1, 1001);
    input.source_id = "unapproved".into();
    assert!(s.stage(input).is_err());
    let manual = RuleSource {
        id: "manual".into(),
        label: "Administrator upload".into(),
        url: None,
        enabled: true,
        allow_private: false,
        ca_pem: None,
    };
    for url in [
        "http://rules.example.org/rules",
        "https://user:pass@rules.example.org/rules",
        "https://169.254.169.254/rules",
        "https://127.0.0.1/rules",
        "https://rules.example.org/rules?token=secret",
    ] {
        let bad = RuleSource {
            id: "bad".into(),
            label: "Bad source".into(),
            url: Some(url.into()),
            enabled: true,
            allow_private: false,
            ca_pem: None,
        };
        assert!(s
            .save_sources(SourcesInput {
                expected_revision: 1,
                sources: vec![manual.clone(), bad]
            })
            .is_err());
    }
    let source = RuleSource {
        id: "reviewed".into(),
        label: "Reviewed source".into(),
        url: Some("https://rules.example.org/rules".into()),
        enabled: true,
        allow_private: false,
        ca_pem: None,
    };
    s.save_sources(SourcesInput {
        expected_revision: 1,
        sources: vec![manual, source],
    })
    .unwrap();
    let mut input = candidate(2, 1001);
    input.source_id = "reviewed".into();
    assert!(s
        .stage(input)
        .unwrap_err()
        .to_string()
        .contains("checked fetch"));
}
#[test]
fn audit_intent_failure_prevents_activation() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    let c = s.stage(candidate(1, 1001)).unwrap();
    fs::remove_file(d.path().join("detection/audit.jsonl")).unwrap();
    fs::create_dir(d.path().join("detection/audit.jsonl")).unwrap();
    assert!(s
        .activate(ActivateInput {
            expected_revision: 2,
            candidate_id: c["candidate"]["id"].as_str().unwrap().into()
        })
        .is_err());
    assert!(!d.path().join("sensor/local.rules").exists());
}
#[cfg(unix)]
#[test]
fn rejects_symlink_candidate_and_path_injection() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    let c = s.stage(candidate(1, 1001)).unwrap();
    let id = c["candidate"]["id"].as_str().unwrap();
    let p = d.path().join(format!("detection/versions/{id}.rules"));
    fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", &p).unwrap();
    assert!(s
        .activate(ActivateInput {
            expected_revision: 2,
            candidate_id: id.into()
        })
        .is_err());
    assert!(s
        .activate(ActivateInput {
            expected_revision: 2,
            candidate_id: "../../shadow".into()
        })
        .is_err());
}

#[test]
fn classification_exceptions_are_scoped_and_validated() {
    let d = tempfile::tempdir().unwrap();
    let s = DetectionStore::new(d.path(), false);
    let raw = rule(1001).replace("sid:1001;", "classtype:policy-violation; sid:1001;")
        + &rule(1002).replace("sid:1002;", "classtype:trojan-activity; sid:1002;");
    let mut c = candidate(1, 1001);
    c.rules = raw.clone();
    c.disabled_categories = vec!["policy-violation".into()];
    let r = s.stage(c).unwrap();
    assert_eq!(r["candidate"]["enabled_rules"], 1);
    assert_eq!(
        r["candidate"]["categories"],
        json!(["policy-violation", "trojan-activity"])
    );
    let mut bad = candidate(2, 1002);
    bad.rules = raw;
    bad.disabled_categories = vec!["nonexistent".into()];
    assert!(s.stage(bad).is_err());
}

#[test]
fn backup_preserves_selected_rules_and_rejects_missing_or_changed_history() {
    let dir = tempfile::tempdir().unwrap();
    let store = DetectionStore::new(dir.path(), false);
    stage_activate(&store, 1001);
    stage_activate(&store, 1002);
    let files = store.export_backup_files().unwrap();
    detection::validate_backup_files(&files, true).unwrap();
    assert_eq!(files.len(), 6);
    assert!(!files
        .keys()
        .any(|k| k.contains("audit") || k.contains("lock")));
    let source = files
        .keys()
        .find(|k| k.ends_with(".source"))
        .unwrap()
        .clone();
    let mut missing = files.clone();
    missing.remove(&source);
    assert!(detection::validate_backup_files(&missing, true).is_err());
    let mut changed = files.clone();
    changed.insert("sensor/local.rules".into(), rule(9999).into_bytes());
    assert!(detection::validate_backup_files(&changed, true).is_err());
    let mut extra = files.clone();
    extra.insert("sensor/untrusted.rules".into(), rule(7777).into_bytes());
    assert!(detection::validate_backup_files(&extra, true).is_err());
    assert!(detection::backup_file_bound("detection/versions/../../token.rules").is_none());
}

#[test]
fn backup_requires_rules_when_inspection_is_enabled_and_supports_legacy_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = DetectionStore::new(dir.path(), false);
    let empty = store.export_backup_files().unwrap();
    assert!(detection::validate_backup_files(&empty, true).is_err());
    fs::create_dir(dir.path().join("sensor")).unwrap();
    fs::write(
        dir.path().join("sensor/local.rules"),
        format!("# Original operator comment\n {}", rule(900)),
    )
    .unwrap();
    detection::validate_backup_files(&store.export_backup_files().unwrap(), true).unwrap();
    stage_activate(&store, 1001);
    let preserved = store.export_backup_files().unwrap();
    detection::validate_backup_files(&preserved, true).unwrap();
}

#[test]
fn backup_rejects_in_progress_activation_and_inconsistent_selection_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = DetectionStore::new(dir.path(), false);
    stage_activate(&store, 1001);
    let mut files = store.export_backup_files().unwrap();
    let mut index: Value = serde_json::from_slice(&files["detection/index.json"]).unwrap();
    index["versions"][0]["enabled_rules"] = json!(2);
    files.insert(
        "detection/index.json".into(),
        serde_json::to_vec(&index).unwrap(),
    );
    assert!(detection::validate_backup_files(&files, true).is_err());
    index["versions"][0]["enabled_rules"] = json!(1);
    index["pending"] =
        json!({"target":index["active"],"previous":index["active"],"previous_previous":null});
    storage::atomic_json(&dir.path().join("detection/index.json"), &index).unwrap();
    assert!(store.export_backup_files().is_err());
}
