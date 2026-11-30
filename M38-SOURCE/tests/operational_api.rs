//! Operational telemetry and service editors must retain both management
//! boundaries. Lab observations never establish an installed appliance.
use aegis::{
    control::{self, ControlRequest, Operation},
    runtime::{self, Runtime},
    server::{self, AppState},
};
use axum::{
    body::Body,
    http::{Request, StatusCode, Version},
    Router,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use tower::ServiceExt;

const ROUTES: [(&str, &str); 7] = [
    ("GET", "/api/dashboard"),
    ("GET", "/api/system/installation"),
    ("GET", "/api/services"),
    ("PUT", "/api/services"),
    ("PUT", "/api/inspection"),
    ("GET", "/api/ssh"),
    ("PUT", "/api/ssh"),
];

fn setup(https: bool) -> (tempfile::TempDir, Runtime, Router, String) {
    let directory = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(directory.path(), false, "/usr/sbin/nft".into()).unwrap();
    let token = runtime::read_token(directory.path()).unwrap();
    let app = server::router(Arc::new(
        AppState::new(runtime.clone(), &token).with_https(https),
    ));
    (directory, runtime, app, token)
}

async fn value(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"text":String::from_utf8_lossy(&bytes)})),
    )
}

fn control_request(operation: Operation, credential: &str) -> ControlRequest {
    ControlRequest {
        version: control::PROTOCOL_VERSION,
        credential: credential.to_owned(),
        client_ip: "127.0.0.1".parse().unwrap(),
        operation,
        body: json!({}),
    }
}

fn files(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &path, result);
            } else if entry.file_type().unwrap().is_file() {
                result.insert(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    std::fs::read(path).unwrap(),
                );
            }
        }
    }
    let mut result = BTreeMap::new();
    visit(directory, directory, &mut result);
    result
}

#[tokio::test]
async fn every_new_operation_requires_authentication_on_http_and_privileged_dispatch() {
    let (_directory, _runtime, app, _token) = setup(false);
    for (method, path) in ROUTES {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        let operation = Operation::from_route(method, path).unwrap();
        assert_eq!(operation.route().unwrap(), (method, path.to_owned()));
        let result = control::dispatch(app.clone(), control_request(operation, ""))
            .await
            .unwrap();
        assert_eq!(result.status, 401, "{method} {path}");
    }
}

#[test]
fn telemetry_operations_cannot_be_extended_into_disk_or_command_writers() {
    for kind in [
        "dashboard",
        "installation",
        "services",
        "set_services",
        "set_inspection",
        "ssh",
        "set_ssh",
    ] {
        let valid = json!({"kind":kind});
        assert!(serde_json::from_value::<Operation>(valid.clone()).is_ok());
        for (field, value) in [
            ("path", "/dev/vda"),
            ("command", "install"),
            ("shell", "sh"),
        ] {
            let mut injected = valid.clone();
            injected[field] = json!(value);
            assert!(serde_json::from_value::<Operation>(injected).is_err());
        }
    }
    for (method, path) in [
        ("POST", "/api/system/installation"),
        ("PUT", "/api/system/installation"),
        ("DELETE", "/api/system/installation"),
        ("POST", "/api/system/installation/erase"),
        ("PUT", "/api/dashboard"),
    ] {
        assert!(
            Operation::from_route(method, path).is_none(),
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn lab_observations_are_read_only_and_do_not_claim_durable_appliance_storage() {
    let (directory, runtime, app, token) = setup(false);
    let state_before = serde_json::to_value(runtime.snapshot().unwrap()).unwrap();
    let files_before = files(directory.path());
    for path in [
        "/api/dashboard",
        "/api/system/installation",
        "/api/services",
        "/api/ssh",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let (status, data) = value(response).await;
        assert_eq!(status, StatusCode::OK, "{path}: {data}");
        assert!(!data.to_string().contains(&token));
        let installation = if path == "/api/dashboard" {
            assert_eq!(data["scope"], "controller_host_lab");
            assert!(data["interval_seconds"].is_null());
            assert!(data["cpu"]["usage_percent"].is_null());
            for interface in data["interfaces"].as_array().unwrap() {
                assert!(interface["rx_bps"].is_null());
                assert!(interface["tx_bps"].is_null());
                assert_eq!(interface["rate_state"], "awaiting_second_sample");
            }
            Some(&data["installation"])
        } else if path == "/api/system/installation" {
            Some(&data)
        } else if path == "/api/services" {
            assert_eq!(data["leases"]["available"], false);
            None
        } else {
            assert_eq!(data["enabled"], false);
            assert_ne!(data["service"]["state"], "running");
            assert!(!data.to_string().contains("PRIVATE KEY"));
            None
        };
        if let Some(installation) = installation {
            assert_eq!(installation["mode"], "lab");
            assert_eq!(installation["boot"]["source"], "lab");
            assert_eq!(installation["state"]["persistent"], false);
            assert_eq!(installation["disks"]["available"], false);
            assert!(installation["disks"]["devices"]
                .as_array()
                .unwrap()
                .is_empty());
            assert!(installation["installation"].is_null());
        }
    }
    assert_eq!(
        serde_json::to_value(runtime.snapshot().unwrap()).unwrap(),
        state_before
    );
    assert_eq!(files(directory.path()), files_before);
}

#[tokio::test]
async fn operational_read_routes_accept_same_origin_http2_and_reject_a_different_origin() {
    let (_directory, _runtime, app, token) = setup(true);
    for path in [
        "/api/dashboard",
        "/api/system/installation",
        "/api/services",
        "/api/ssh",
    ] {
        for (origin, expected) in [
            ("https://aegis.local:8443", StatusCode::OK),
            ("https://other.example", StatusCode::FORBIDDEN),
            ("http://aegis.local:8443", StatusCode::FORBIDDEN),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .version(Version::HTTP_2)
                        .uri(format!("https://aegis.local:8443{path}"))
                        .header("authorization", format!("Bearer {token}"))
                        .header("origin", origin)
                        .header("sec-fetch-site", "same-origin")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path} with {origin}");
        }
    }
}

#[tokio::test]
async fn frontend_forwards_only_the_new_closed_operations() {
    let directory = tempfile::tempdir().unwrap();
    let app = aegis::frontend::router(
        control::Client {
            socket: directory.path().join("absent-control.socket"),
            expected_uid: 0,
        },
        true,
    );
    for (method, path) in ROUTES {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .version(Version::HTTP_2)
                    .uri(format!("https://aegis.local:8443{path}"))
                    .header("origin", "https://aegis.local:8443")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        // A bounded failure to reach the deliberately absent IPC endpoint
        // proves routing, not an actual privileged exchange or authorization.
        let (status, data) = value(response).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path}: {data}"
        );
        assert!(data["error"]
            .as_str()
            .unwrap()
            .contains("local control service"));
    }
}

#[test]
fn ssh_configuration_uses_service_confirmation_revision_checks_and_rollback() {
    let (directory, runtime, app, _token) = setup(false);
    let original = runtime.snapshot().unwrap().policy;
    let mut config = aegis::ssh::SshConfig::default();
    assert!(runtime
        .configure_ssh(true, config.clone(), original.revision)
        .is_err());
    assert_eq!(runtime.snapshot().unwrap().policy, original);
    config.authorized_keys = vec![
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea aegis-public-test-fixture".into(),
    ];
    config.max_auth_tries = 4;
    let staged = runtime
        .configure_ssh(true, config.clone(), original.revision)
        .unwrap();
    assert_eq!(staged["confirmation_workspace"], "interfaces");
    assert!(!runtime.network_status().unwrap()["pending"].is_null());
    assert!(runtime.snapshot().unwrap().policy.management.ssh_enabled);
    assert!(runtime
        .configure_ssh(false, config.clone(), original.revision)
        .is_err());
    runtime.rollback_network().unwrap();
    assert!(!runtime.snapshot().unwrap().policy.management.ssh_enabled);
    let revision = runtime.snapshot().unwrap().policy.revision;
    let staged = runtime
        .configure_ssh(true, config.clone(), revision)
        .unwrap();
    runtime
        .confirm_network(staged["commit_id"].as_str().unwrap())
        .unwrap();
    let current = runtime.snapshot().unwrap().policy;
    assert!(current.management.ssh_enabled);
    assert_eq!(current.management.ssh, config);
    drop(app);
    drop(runtime);
    let reopened = Runtime::open(directory.path(), false, "/usr/sbin/nft".into()).unwrap();
    assert_eq!(
        reopened.snapshot().unwrap().policy.management,
        current.management
    );
    assert!(reopened.network_status().unwrap()["pending"].is_null());
}

#[test]
fn legacy_ssh_admission_migrates_without_starting_a_server_and_preserves_originals() {
    for pending_rollback in [false, true] {
        let (directory, runtime, app, _token) = setup(false);
        let mut original = serde_json::to_value(runtime.snapshot().unwrap()).unwrap();
        drop(app);
        drop(runtime);
        let revision = original["policy"]["revision"].as_u64().unwrap();
        let generation = original["generation"].as_u64().unwrap();
        original["policy"]["management"]["ssh_enabled"] = json!(true);
        original["policy"]["management"]
            .as_object_mut()
            .unwrap()
            .remove("ssh");
        if pending_rollback {
            original["pending_policy"] = json!({
                "id":"legacy-confirmation", "deadline":runtime::now()+90,
                "previous":original["policy"].clone()
            });
        }
        let bytes = serde_json::to_vec_pretty(&original).unwrap();
        std::fs::write(directory.path().join("state.json"), &bytes).unwrap();
        let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
        let migrated = runtime.snapshot().unwrap();
        assert!(!migrated.policy.management.ssh_enabled);
        assert_eq!(
            migrated.policy.management.ssh,
            aegis::ssh::SshConfig::default()
        );
        assert_eq!(
            migrated.policy.revision,
            revision + 1 + u64::from(pending_rollback)
        );
        assert_eq!(
            migrated.generation,
            generation + 1 + u64::from(pending_rollback)
        );
        assert!(migrated.pending_policy.is_none());
        assert!(!directory.path().join("ssh-authority").exists());
        let history = directory.path().join("migration-history").join(format!(
            "legacy-ssh-state-{}.json",
            aegis::storage::digest(&bytes)
        ));
        assert_eq!(std::fs::read(&history).unwrap(), bytes);
        let audit = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
        assert_eq!(audit.matches("legacy_ssh_flag_disabled").count(), 1);
        drop(runtime);
        let reopened = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
        assert_eq!(reopened.snapshot().unwrap().policy, migrated.policy);
        let audit = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
        assert_eq!(audit.matches("legacy_ssh_flag_disabled").count(), 1);
    }
}

#[test]
fn legacy_policy_initialization_preserves_the_original_admission_flag() {
    let directory = tempfile::tempdir().unwrap();
    let mut policy = serde_json::to_value(aegis::policy::Policy::example()).unwrap();
    policy["management"]["ssh_enabled"] = json!(true);
    policy["management"].as_object_mut().unwrap().remove("ssh");
    let bytes = serde_json::to_vec_pretty(&policy).unwrap();
    std::fs::write(directory.path().join("policy.json"), &bytes).unwrap();
    runtime::initialize(directory.path()).unwrap();
    let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
    assert!(!runtime.snapshot().unwrap().policy.management.ssh_enabled);
    assert_eq!(
        std::fs::read(directory.path().join("policy.json")).unwrap(),
        bytes
    );
    assert_eq!(
        std::fs::read(directory.path().join("migration-history").join(format!(
            "legacy-ssh-policy-{}.json",
            aegis::storage::digest(&bytes)
        )))
        .unwrap(),
        bytes
    );
    assert!(!directory.path().join("ssh-authority").exists());
}

#[test]
fn explicit_invalid_ssh_configuration_is_not_treated_as_a_legacy_flag() {
    for typed_config in [json!({}), Value::Null] {
        let (directory, runtime, app, _token) = setup(false);
        let mut snapshot = serde_json::to_value(runtime.snapshot().unwrap()).unwrap();
        drop(app);
        drop(runtime);
        snapshot["policy"]["management"]["ssh_enabled"] = json!(true);
        snapshot["policy"]["management"]["ssh"] = typed_config;
        assert!(!aegis::policy::migrate_legacy_ssh_policy(
            &mut snapshot["policy"]
        ));
        let bytes = serde_json::to_vec_pretty(&snapshot).unwrap();
        std::fs::write(directory.path().join("state.json"), &bytes).unwrap();
        assert!(Runtime::open(directory.path(), false, "/unused/nft".into()).is_err());
        assert_eq!(
            std::fs::read(directory.path().join("state.json")).unwrap(),
            bytes
        );
        assert!(!directory.path().join("migration-history").exists());
    }
}

#[tokio::test]
async fn read_only_installation_has_no_mutating_http_method() {
    let (directory, _runtime, app, token) = setup(false);
    let before = files(directory.path());
    for method in ["POST", "PUT", "DELETE"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/api/system/installation")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"device":"/dev/vda","erase":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
    assert_eq!(files(directory.path()), before);
}

#[tokio::test]
async fn rapid_dashboard_requests_do_not_starve_the_counter_baseline() {
    let directory = tempfile::tempdir().unwrap();
    let monitor = aegis::dashboard::Monitor::default();
    let first = monitor.snapshot(directory.path(), false);
    assert!(first["interval_seconds"].is_null());
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let second = monitor.snapshot(directory.path(), false);
    let seconds = second["interval_seconds"].as_f64().unwrap();
    if seconds < 0.2 {
        assert!(second["cpu"]["usage_percent"].is_null());
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        let third = monitor.snapshot(directory.path(), false);
        // Retaining the first sample means both waits contribute. Advancing on
        // every short request would discard the first interval and starve rates.
        assert!(third["interval_seconds"].as_f64().unwrap() >= seconds + 0.04);
    }
}
