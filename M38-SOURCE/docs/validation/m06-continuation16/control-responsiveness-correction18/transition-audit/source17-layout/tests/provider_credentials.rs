//! Supported credential operations use only disposable synthetic values.
//! These tests do not read deployment credentials or contact outside providers.
use aegis::{
    ai::ProviderConfig,
    backup,
    control::{self, ControlRequest, Operation},
    provider_credentials,
    runtime::{self, Runtime},
    server::{self, AppState},
    updates::BootHealth,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tower::ServiceExt;

const REFERENCE: &str = "AEGIS_SYNTHETIC_API_CREDENTIAL";
const FIRST: &str = "disposable-api-credential-first";
const SECOND: &str = "disposable-api-credential-second";

fn provider(id: &str, reference: &str) -> ProviderConfig {
    let mut provider = ProviderConfig::example();
    provider.id = id.into();
    provider.api_key_env = Some(reference.into());
    provider
}
fn configured() -> (tempfile::TempDir, PathBuf, Runtime, Router, String) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("controller");
    let runtime = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
    runtime
        .set_providers(
            vec![provider("first", REFERENCE), provider("shared", REFERENCE)],
            runtime.snapshot().unwrap().generation,
        )
        .unwrap();
    let token = runtime::read_token(&path).unwrap();
    let router = server::router(Arc::new(AppState::new(runtime.clone(), &token)));
    (directory, path, runtime, router, token)
}
fn with_removal_history(count: usize) -> (tempfile::TempDir, PathBuf, Runtime, Router, String) {
    assert!(count <= provider_credentials::MAX_HISTORICAL_REFERENCES);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("controller");
    drop(Runtime::open(&path, false, "/unused/nft".into()).unwrap());
    let entries: serde_json::Map<String, Value> = (0..count)
        .map(|index| (format!("AEGIS_RETIRED_{index}"), json!({"state":"removed"})))
        .collect();
    aegis::storage::atomic_bytes(
        &path.join("provider-secrets.json"),
        &serde_json::to_vec(&json!({
            "schema_version":1,
            "revision":count,
            "entries":entries
        }))
        .unwrap(),
    )
    .unwrap();
    let runtime = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
    let token = runtime::read_token(&path).unwrap();
    let router = server::router(Arc::new(AppState::new(runtime.clone(), &token)));
    (directory, path, runtime, router, token)
}
async fn request(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}
fn input(runtime: &Runtime, value: Option<&str>) -> Value {
    let status = runtime.provider_credentials_status().unwrap();
    let mut body = json!({"reference":REFERENCE,"expected_generation":status["generation"],"expected_credential_revision":status["credential_revision"]});
    if let Some(value) = value {
        body["value"] = value.into();
    }
    body
}
fn no_disclosure(path: &Path, values: &[Value]) {
    for text in values.iter().map(Value::to_string).chain(
        ["state.json", "audit.jsonl"]
            .into_iter()
            .map(|name| std::fs::read_to_string(path.join(name)).unwrap()),
    ) {
        assert!(
            !text.contains(FIRST) && !text.contains(SECOND),
            "credential value was disclosed"
        );
    }
}

#[tokio::test]
async fn all_credential_routes_reauthenticate_http_and_privileged_control() {
    let (_directory, path, runtime, app, token) = configured();
    let before = std::fs::read(path.join("state.json")).unwrap();
    for (method, route, operation) in [
        (
            "GET",
            "/api/providers/credentials",
            Operation::ProviderCredentials,
        ),
        (
            "PUT",
            "/api/providers/credentials",
            Operation::SetProviderCredential,
        ),
        (
            "POST",
            "/api/providers/credentials/remove",
            Operation::RemoveProviderCredential,
        ),
    ] {
        let (status, _) =
            request(&app, method, route, "invalid", input(&runtime, Some(FIRST))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            Operation::from_route(method, route)
                .unwrap()
                .route()
                .unwrap(),
            (method, route.into())
        );
        let message = ControlRequest {
            version: control::PROTOCOL_VERSION,
            credential: "invalid".into(),
            client_ip: "127.0.0.1".parse().unwrap(),
            operation,
            body: input(&runtime, Some(FIRST)),
        };
        assert!(!format!("{message:?}").contains(FIRST));
        assert_eq!(
            control::dispatch(app.clone(), message)
                .await
                .unwrap()
                .status,
            401
        );
    }
    assert_eq!(std::fs::read(path.join("state.json")).unwrap(), before);
    assert!(!path.join("provider-secrets.json").exists());
    let message = ControlRequest {
        version: control::PROTOCOL_VERSION,
        credential: token,
        client_ip: "127.0.0.1".parse().unwrap(),
        operation: Operation::SetProviderCredential,
        body: input(&runtime, Some(FIRST)),
    };
    let response = control::dispatch(app, message).await.unwrap();
    assert_eq!(response.status, 200);
    no_disclosure(&path, &[response.body]);
}

#[tokio::test]
async fn shared_reference_rotate_remove_and_cold_restart_use_write_only_status() {
    let (_directory, path, runtime, app, token) = configured();
    let generation = runtime.snapshot().unwrap().generation;
    for (value, revision) in [(FIRST, 1), (SECOND, 2)] {
        let (code, result) = request(
            &app,
            "PUT",
            "/api/providers/credentials",
            &token,
            input(&runtime, Some(value)),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(result["applied"], true);
        assert_eq!(result["audit_recorded"], true);
        assert_eq!(result["credential_revision"], revision);
        assert_eq!(result["generation"], generation);
        assert_eq!(result["credentials"][0]["source"], "stored");
        assert_eq!(
            result["credentials"][0]["provider_ids"],
            json!(["first", "shared"])
        );
        for provider in &runtime.snapshot().unwrap().providers {
            assert_eq!(
                provider_credentials::resolve(&path, provider)
                    .unwrap()
                    .value
                    .as_deref(),
                Some(value)
            );
        }
        no_disclosure(&path, &[result]);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path.join("provider-secrets.json")).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.nlink(), 1);
    }
    drop(app);
    drop(runtime);
    let runtime = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
    assert_eq!(
        provider_credentials::resolve(&path, &runtime.snapshot().unwrap().providers[1])
            .unwrap()
            .value
            .as_deref(),
        Some(SECOND)
    );
    let status = runtime.provider_credentials_status().unwrap();
    runtime
        .set_provider_credential(
            REFERENCE,
            None,
            status["generation"].as_u64().unwrap(),
            status["credential_revision"].as_u64().unwrap(),
        )
        .unwrap();
    drop(runtime);
    let runtime = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
    assert_eq!(
        runtime.provider_credentials_status().unwrap()["credentials"][0]["source"],
        "removed"
    );
    assert!(
        provider_credentials::resolve(&path, &runtime.snapshot().unwrap().providers[0]).is_err()
    );
    no_disclosure(&path, &[runtime.provider_credentials_status().unwrap()]);
}

#[tokio::test]
async fn stale_revisions_generation_and_unconfigured_references_never_replace_value() {
    let (_directory, path, runtime, app, token) = configured();
    let first = input(&runtime, Some(FIRST));
    assert_eq!(
        request(
            &app,
            "PUT",
            "/api/providers/credentials",
            &token,
            first.clone()
        )
        .await
        .0,
        StatusCode::OK
    );
    let before = std::fs::read(path.join("provider-secrets.json")).unwrap();
    let mut stale_revision = first;
    stale_revision["value"] = SECOND.into();
    let mut stale_generation = input(&runtime, Some(SECOND));
    stale_generation["expected_generation"] = 0.into();
    let mut unconfigured = input(&runtime, Some(SECOND));
    unconfigured["reference"] = "AEGIS_UNCONFIGURED_REFERENCE".into();
    for body in [stale_revision, stale_generation, unconfigured] {
        let (code, result) = request(&app, "PUT", "/api/providers/credentials", &token, body).await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
        no_disclosure(&path, &[result]);
        assert_eq!(
            std::fs::read(path.join("provider-secrets.json")).unwrap(),
            before
        );
    }
}

#[tokio::test]
async fn full_history_rejects_new_references_but_shared_reuse_can_rotate_and_retire() {
    let (_directory, path, runtime, app, token) =
        with_removal_history(provider_credentials::MAX_HISTORICAL_REFERENCES);
    let before_state = std::fs::read(path.join("state.json")).unwrap();
    let before_registry = std::fs::read(path.join("provider-secrets.json")).unwrap();
    let (code, response) = request(
        &app,
        "PUT",
        "/api/providers",
        &token,
        json!({
            "expected_generation":runtime.snapshot().unwrap().generation,
            "providers":[provider("unreservable", REFERENCE)]
        }),
    )
    .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(response["error"]
        .as_str()
        .unwrap()
        .contains("cannot reserve all configured references"));
    assert_eq!(
        std::fs::read(path.join("state.json")).unwrap(),
        before_state
    );
    assert_eq!(
        std::fs::read(path.join("provider-secrets.json")).unwrap(),
        before_registry
    );
    assert!(!path.join("provider-credentials-pending.json").exists());

    let reused = "AEGIS_RETIRED_0";
    let shared = vec![provider("first", reused), provider("shared", reused)];
    let (code, _) = request(
        &app,
        "PUT",
        "/api/providers",
        &token,
        json!({"expected_generation":runtime.snapshot().unwrap().generation,"providers":shared}),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    for value in [FIRST, SECOND] {
        let status = runtime.provider_credentials_status().unwrap();
        let (code, response) = request(
            &app,
            "PUT",
            "/api/providers/credentials",
            &token,
            json!({
                "reference":reused,
                "value":value,
                "expected_generation":status["generation"],
                "expected_credential_revision":status["credential_revision"]
            }),
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(response["historical_references"], 128);
        assert_eq!(
            response["credentials"][0]["provider_ids"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    let (code, _) = request(
        &app,
        "PUT",
        "/api/providers",
        &token,
        json!({
            "expected_generation":runtime.snapshot().unwrap().generation,
            "providers":[provider("shared", reused)]
        }),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        provider_credentials::resolve(&path, &provider("shared", reused))
            .unwrap()
            .value
            .as_deref(),
        Some(SECOND)
    );
    let (code, _) = request(
        &app,
        "PUT",
        "/api/providers",
        &token,
        json!({"expected_generation":runtime.snapshot().unwrap().generation,"providers":[]}),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    drop(app);
    drop(runtime);
    let reopened = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
    let registry: Value =
        serde_json::from_slice(&std::fs::read(path.join("provider-secrets.json")).unwrap())
            .unwrap();
    assert_eq!(registry["entries"].as_object().unwrap().len(), 128);
    assert!(registry["entries"]
        .as_object()
        .unwrap()
        .values()
        .all(|entry| entry == &json!({"state":"removed"})));
    reopened
        .set_providers(
            vec![provider("reused", reused)],
            reopened.snapshot().unwrap().generation,
        )
        .unwrap();
    assert_eq!(
        reopened.provider_credentials_status().unwrap()["credentials"][0]["source"],
        "removed"
    );
    assert!(provider_credentials::resolve(&path, &provider("reused", reused)).is_err());
    no_disclosure(
        &path,
        &[response, reopened.provider_credentials_status().unwrap()],
    );
}

#[tokio::test]
async fn unset_references_reserve_capacity_and_remain_removable_at_the_boundary() {
    let (_directory, path, runtime, app, token) =
        with_removal_history(provider_credentials::MAX_HISTORICAL_REFERENCES - 1);
    let first = provider("first", REFERENCE);
    let second = provider("second", "AEGIS_SECOND_UNSET_REFERENCE");
    let before_registry = std::fs::read(path.join("provider-secrets.json")).unwrap();
    for existing in [false, true] {
        if existing {
            // Shared providers reserve one slot. No stored value is required.
            let (code, _) = request(
                &app,
                "PUT",
                "/api/providers",
                &token,
                json!({
                    "expected_generation":runtime.snapshot().unwrap().generation,
                    "providers":[first.clone(),provider("shared", REFERENCE)]
                }),
            )
            .await;
            assert_eq!(code, StatusCode::OK);
        }
        let before_state = std::fs::read(path.join("state.json")).unwrap();
        let (code, _) = request(
            &app,
            "PUT",
            "/api/providers",
            &token,
            json!({
                "expected_generation":runtime.snapshot().unwrap().generation,
                "providers":[first.clone(),second.clone()]
            }),
        )
        .await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            std::fs::read(path.join("state.json")).unwrap(),
            before_state
        );
        assert_eq!(
            std::fs::read(path.join("provider-secrets.json")).unwrap(),
            before_registry
        );
        assert!(!path.join("provider-credentials-pending.json").exists());
    }
    let (code, _) = request(
        &app,
        "PUT",
        "/api/providers",
        &token,
        json!({"expected_generation":runtime.snapshot().unwrap().generation,"providers":[]}),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    drop(app);
    drop(runtime);
    let reopened = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
    assert!(reopened.snapshot().unwrap().providers.is_empty());
    assert_eq!(
        reopened.provider_credentials_status().unwrap()["historical_references"],
        128
    );
    let registry: Value =
        serde_json::from_slice(&std::fs::read(path.join("provider-secrets.json")).unwrap())
            .unwrap();
    assert_eq!(registry["entries"][REFERENCE], json!({"state":"removed"}));
    assert!(provider_credentials::resolve(&path, &first).is_err());
    no_disclosure(&path, &[reopened.provider_credentials_status().unwrap()]);
}

#[tokio::test]
async fn invalid_payloads_do_not_echo_values_or_unexpected_property_names() {
    let (_directory, path, runtime, app, token) = configured();
    for value in [
        json!({"unexpected-secret":FIRST}),
        json!(format!("{FIRST}\n")),
        json!("x".repeat(4097)),
        json!("\u{0}"),
        Value::Null,
    ] {
        let mut body = input(&runtime, None);
        body["value"] = value;
        let (status, response) =
            request(&app, "PUT", "/api/providers/credentials", &token, body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        no_disclosure(&path, &[response]);
    }
    let mut body = input(&runtime, Some(FIRST));
    body[FIRST] = SECOND.into();
    let (status, response) = request(&app, "PUT", "/api/providers/credentials", &token, body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    no_disclosure(&path, &[response]);
    assert!(!path.join("provider-secrets.json").exists());
}

#[test]
fn removing_the_last_shared_reference_prunes_value_without_reviving_it_later() {
    let (_directory, path, runtime, app, _token) = configured();
    let status = runtime.provider_credentials_status().unwrap();
    runtime
        .set_provider_credential(
            REFERENCE,
            Some(FIRST),
            status["generation"].as_u64().unwrap(),
            0,
        )
        .unwrap();
    let mut providers = runtime.snapshot().unwrap().providers;
    providers.pop();
    runtime
        .set_providers(providers.clone(), runtime.snapshot().unwrap().generation)
        .unwrap();
    assert_eq!(
        provider_credentials::resolve(&path, &providers[0])
            .unwrap()
            .value
            .as_deref(),
        Some(FIRST)
    );
    assert_eq!(
        runtime.provider_credentials_status().unwrap()["credential_revision"],
        1
    );
    runtime
        .set_providers(vec![], runtime.snapshot().unwrap().generation)
        .unwrap();
    let status = runtime.provider_credentials_status().unwrap();
    assert_eq!(status["credentials"], json!([]));
    assert_eq!(status["credential_revision"], 2);
    assert_eq!(status["historical_references"], 1);
    assert!(!path.join("provider-credentials-pending.json").exists());
    runtime
        .set_providers(providers, runtime.snapshot().unwrap().generation)
        .unwrap();
    assert_eq!(
        runtime.provider_credentials_status().unwrap()["credentials"][0]["source"],
        "removed"
    );
    assert!(
        provider_credentials::resolve(&path, &runtime.snapshot().unwrap().providers[0]).is_err()
    );
    drop(app);
    no_disclosure(&path, &[status]);
}

#[tokio::test]
async fn encrypted_backup_restores_rotation_and_removal_markers_through_cold_open() {
    let (_directory, path, runtime, app, _token) = configured();
    // A restorable appliance backup includes its administrator credential. This
    // lab login initializes the real credential path without touching host users.
    let auth = aegis::auth::AuthService::new(&path, false);
    let login = auth
        .login("127.0.0.1".parse().unwrap(), "admin".into(), "aegis".into())
        .await
        .unwrap();
    assert!(auth.authenticate(&login.token));
    let administrator_hash = std::fs::read(path.join("console-password.hash")).unwrap();
    let generation = runtime.snapshot().unwrap().generation;
    runtime
        .set_provider_credential(REFERENCE, Some(FIRST), generation, 0)
        .unwrap();
    runtime
        .set_provider_credential(REFERENCE, Some(SECOND), generation, 1)
        .unwrap();
    let password = "disposable-provider-backup-passphrase";
    let rotated = backup::export_encrypted(&path, password).unwrap();
    runtime
        .set_provider_credential(REFERENCE, None, generation, 2)
        .unwrap();
    let removed = backup::export_encrypted(&path, password).unwrap();
    for bytes in [&rotated, &removed] {
        assert!(!bytes
            .windows(FIRST.len())
            .any(|part| part == FIRST.as_bytes()));
        assert!(!bytes
            .windows(SECOND.len())
            .any(|part| part == SECOND.as_bytes()));
        let summary = backup::inspect_encrypted(bytes, password).unwrap();
        assert!(summary.includes_provider_secrets);
        assert!(summary.includes_administrator_credential);
    }
    drop(app);
    drop(runtime);
    for (archive, expected_revision, expected_value) in
        [(&rotated, 2, Some(SECOND)), (&removed, 3, None)]
    {
        let staged = backup::stage_restore(&path, archive, password, false).unwrap();
        let id = staged.id.unwrap();
        let runtime = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
        let status = runtime.provider_credentials_status().unwrap();
        assert!(runtime
            .set_provider_credential(
                REFERENCE,
                Some(FIRST),
                status["generation"].as_u64().unwrap(),
                status["credential_revision"].as_u64().unwrap()
            )
            .is_err());
        drop(runtime);
        backup::commit_restore(&path, &id).unwrap();
        backup::confirm_restore(
            &path,
            &id,
            BootHealth {
                management: true,
                firewall: true,
                networking: true,
                state: true,
                services: true,
            },
        )
        .unwrap();
        assert_eq!(
            std::fs::read(path.join("console-password.hash")).unwrap(),
            administrator_hash
        );
        let runtime = Runtime::open(&path, false, "/unused/nft".into()).unwrap();
        assert_eq!(
            runtime.provider_credentials_status().unwrap()["credential_revision"],
            expected_revision
        );
        let result =
            provider_credentials::resolve(&path, &runtime.snapshot().unwrap().providers[0]);
        if let Some(expected) = expected_value {
            assert_eq!(result.unwrap().value.as_deref(), Some(expected));
        } else {
            assert!(result.is_err());
        }
        no_disclosure(&path, &[runtime.provider_credentials_status().unwrap()]);
        drop(runtime);
    }
}

#[tokio::test]
async fn unavailable_credentials_record_sanitized_no_action_without_spawning_worker() {
    let (_directory, path, runtime, _app, _token) = configured();
    runtime
        .ingest(vec![aegis::policy::Evidence {
            id: "credential-missing-event".into(),
            timestamp: runtime::now(),
            source: "lab_fixture".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.25".into(),
            dst_ip: "203.0.113.77".into(),
            severity: 9,
            summary: "Synthetic credential availability check".into(),
        }])
        .unwrap();
    let error = server::run_analysis(&runtime, "first", false, false)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("unavailable, invalid, or removed"));
    let snapshot = runtime.snapshot().unwrap();
    assert_eq!(snapshot.inference_requests.len(), 1);
    assert!(snapshot.proposals.is_empty() && snapshot.active_actions.is_empty());
    assert!(runtime.inference_gate.clone().try_acquire_owned().is_ok());
    assert!(std::fs::read_to_string(path.join("audit.jsonl"))
        .unwrap()
        .contains("inference_no_action"));
    no_disclosure(&path, &[runtime.status().unwrap()]);
}

#[test]
fn credential_cli_requires_stdin_and_never_advertises_a_value_argument() {
    let command = env!("CARGO_BIN_EXE_aegis");
    let help = std::process::Command::new(command)
        .args(["provider-credentials", "store", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("--stdin") && text.contains("--reference"));
    assert!(!text.contains("--value") && !text.contains("--key"));
    let missing = std::process::Command::new(command)
        .args(["provider-credentials", "store", "--reference", REFERENCE])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--stdin"));
}
