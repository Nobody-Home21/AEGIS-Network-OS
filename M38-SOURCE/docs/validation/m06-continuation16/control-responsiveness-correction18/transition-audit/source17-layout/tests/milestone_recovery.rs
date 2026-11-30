use aegis::{
    control::{self, ControlRequest, ControlResponse, Operation},
    runtime::{self, Runtime},
    server::{self, AppState},
};
use axum::{http::StatusCode, routing::get, Json, Router};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};

fn setup() -> (tempfile::TempDir, Router, String, Runtime) {
    let dir = tempfile::tempdir().unwrap();
    let rt = Runtime::open(dir.path(), false, "/usr/sbin/nft".into()).unwrap();
    let token = runtime::read_token(dir.path()).unwrap();
    let app = server::router(Arc::new(AppState::new(rt.clone(), &token)));
    (dir, app, token, rt)
}
async fn call(app: &Router, token: &str, operation: Operation, body: Value) -> ControlResponse {
    control::dispatch(
        app.clone(),
        ControlRequest {
            version: 1,
            credential: token.into(),
            client_ip: "127.0.0.1".parse().unwrap(),
            operation,
            body,
        },
    )
    .await
    .unwrap()
}
fn ok(response: ControlResponse) -> Value {
    assert_eq!(response.status, 200, "{}", response.body);
    response.body
}

#[tokio::test]
async fn new_recovery_operations_require_root_owned_authentication() {
    let (_dir, app, _token, _rt) = setup();
    for operation in [
        Operation::Updates,
        Operation::UpdateUpload,
        Operation::UpdateChunk,
        Operation::UpdateDownload,
        Operation::UpdateDelete,
        Operation::UpdateStage,
        Operation::UpdateArm,
        Operation::UpdateCancel,
        Operation::BackupExport,
        Operation::BackupInspect,
        Operation::BackupRestore,
        Operation::BackupCommit,
        Operation::BackupCancel,
    ] {
        let encoded = serde_json::to_value(&operation).unwrap();
        let decoded: Operation = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded.route().unwrap(), operation.route().unwrap());
        let (method, path) = operation.route().unwrap();
        assert_eq!(
            serde_json::to_value(Operation::from_route(method, &path).unwrap()).unwrap(),
            encoded
        );
        assert_eq!(call(&app, "", operation, json!({})).await.status, 401);
    }
}

#[tokio::test]
async fn encrypted_backup_round_trips_through_authenticated_chunked_api() {
    let (dir, app, token, rt) = setup();
    let password = "Independent API recovery test passphrase 2026";
    ok(call(
        &app,
        "",
        Operation::Login,
        json!({"username":"admin","password":"aegis"}),
    )
    .await);
    let exported = ok(call(
        &app,
        &token,
        Operation::BackupExport,
        json!({"passphrase":password}),
    )
    .await);
    let id = exported["id"].as_str().unwrap();
    let mut bytes = Vec::new();
    let mut offset = 0;
    loop {
        let part = ok(call(
            &app,
            &token,
            Operation::UpdateDownload,
            json!({"id":id,"offset":offset}),
        )
        .await);
        bytes.extend(hex::decode(part["data_hex"].as_str().unwrap()).unwrap());
        offset = part["next_offset"].as_u64().unwrap();
        if part["complete"] == true {
            break;
        }
    }
    assert_eq!(bytes.len() as u64, exported["bytes"].as_u64().unwrap());
    assert!(bytes.starts_with(aegis::backup::MAGIC));
    assert!(!String::from_utf8_lossy(&bytes).contains("console-password.hash"));
    ok(call(&app, &token, Operation::UpdateDelete, json!({"id":id})).await);
    let upload = ok(call(
        &app,
        &token,
        Operation::UpdateUpload,
        json!({"expected_bytes":bytes.len()}),
    )
    .await);
    let id = upload["id"].as_str().unwrap();
    let mut offset = 0usize;
    for chunk in bytes.chunks(aegis::updates::MAX_CHUNK) {
        ok(call(
            &app,
            &token,
            Operation::UpdateChunk,
            json!({"id":id,"offset":offset,"data_hex":hex::encode(chunk)}),
        )
        .await);
        offset += chunk.len();
    }
    assert_ne!(
        call(
            &app,
            &token,
            Operation::BackupInspect,
            json!({"upload_id":id,"passphrase":"incorrect passphrase"})
        )
        .await
        .status,
        200
    );
    let inspected = ok(call(
        &app,
        &token,
        Operation::BackupInspect,
        json!({"upload_id":id,"passphrase":password}),
    )
    .await);
    assert_eq!(inspected["includes_administrator_credential"], true);
    let before = rt.snapshot().unwrap();
    let staged = ok(call(
        &app,
        &token,
        Operation::BackupRestore,
        json!({"upload_id":id,"passphrase":password}),
    )
    .await);
    assert_eq!(staged["phase"], "staged");
    let restore_id = staged["id"].as_str().unwrap();
    assert!(
        aegis::backup::commit_restore(dir.path(), restore_id).is_err(),
        "live writer must prevent directory exchange"
    );
    assert!(
        rt.replace_policy(before.policy.clone(), before.policy.revision)
            .is_err(),
        "staged restore blocks interleaved policy edits"
    );
    let commit = ok(call(
        &app,
        &token,
        Operation::BackupCommit,
        json!({"id":restore_id}),
    )
    .await);
    assert_eq!(commit["lab_only"], true);
    assert_eq!(commit["restart_scheduled"], false);
    assert_eq!(rt.snapshot().unwrap().generation, before.generation);
    ok(call(
        &app,
        &token,
        Operation::BackupCancel,
        json!({"id":restore_id}),
    )
    .await);
    let status = ok(call(&app, &token, Operation::Updates, json!({})).await);
    assert_eq!(status["restore"]["pending"], false);
}

#[tokio::test]
async fn enabling_inspection_uses_reversible_network_transaction() {
    let (_dir, app, token, rt) = setup();
    let revision = rt.snapshot().unwrap().policy.revision;
    assert_ne!(
        call(
            &app,
            &token,
            Operation::DetectionSensor,
            json!({"enabled":true,"expected_policy_revision":revision})
        )
        .await
        .status,
        200
    );
    let view = ok(call(&app, &token, Operation::Detection, json!({})).await);
    let staged=ok(call(&app,&token,Operation::DetectionStage,json!({"expected_revision":view["revision"],"source_id":"manual","label":"Recovery test rules","rules":"alert icmp any any -> any any (msg:\"Recovery test\"; sid:9000001; rev:1;)\n"})).await);
    ok(call(
        &app,
        &token,
        Operation::DetectionActivate,
        json!({"expected_revision":staged["revision"],"candidate_id":staged["candidate"]["id"]}),
    )
    .await);
    let enabled = ok(call(
        &app,
        &token,
        Operation::DetectionSensor,
        json!({"enabled":true,"expected_policy_revision":revision}),
    )
    .await);
    assert_eq!(enabled["confirmation_workspace"], "interfaces");
    assert!(rt.snapshot().unwrap().policy.ips.enabled);
    ok(call(&app, &token, Operation::RollbackNetwork, json!({})).await);
    assert!(
        !rt.snapshot().unwrap().policy.ips.enabled,
        "rollback must restore the service policy as well as interface metadata"
    );
}

#[test]
fn administrative_audit_failure_blocks_operation_and_following_mutations() {
    let (dir, _app, _token, rt) = setup();
    let audit = dir.path().join("audit.jsonl");
    std::fs::remove_file(&audit).unwrap();
    std::fs::create_dir(&audit).unwrap();
    let entered = std::cell::Cell::new(false);
    assert!(rt
        .administrative("test_admin_intent", || {
            entered.set(true);
            Ok(())
        })
        .is_err());
    assert!(!entered.get());
    assert_eq!(rt.status().unwrap()["mutation_blocked"], true);
    assert!(rt.set_frozen(true).is_err());
}

async fn tls_health(status: StatusCode, version: &str) -> (u16, axum_server::Handle) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = axum_server::tls_rustls::RustlsConfig::from_pem(
        include_bytes!("ai_test_server.pem").to_vec(),
        include_bytes!("ai_test_server.key").to_vec(),
    )
    .await
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    let body = json!({"service":"aegis","status":"running","version":version});
    let router = Router::new().route(
        "/healthz",
        get(move || {
            let body = body.clone();
            async move { (status, Json(body)) }
        }),
    );
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(listener, config)
            .handle(shutdown)
            .serve(router.into_make_service())
            .await
            .unwrap();
    });
    (port, handle)
}
#[tokio::test]
async fn health_proves_https_key_possession_and_exact_running_version() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let (port, server) = tls_health(StatusCode::OK, aegis::VERSION).await;
    // Public fixture is for DNS localhost only; local health pins the exact
    // installed certificate while provider hostname verification remains strict.
    aegis::maintenance::probe_management_https(&root.join("ai_test_server.pem"), port)
        .await
        .unwrap();
    assert!(
        aegis::maintenance::probe_management_https(&root.join("ai_test_ca.pem"), port)
            .await
            .is_err()
    );
    server.shutdown();
    let (port, server) = tls_health(StatusCode::OK, "0.0.0-wrong-image").await;
    assert!(
        aegis::maintenance::probe_management_https(&root.join("ai_test_server.pem"), port)
            .await
            .is_err()
    );
    server.shutdown();
    let (port, server) = tls_health(StatusCode::FOUND, aegis::VERSION).await;
    assert!(
        aegis::maintenance::probe_management_https(&root.join("ai_test_server.pem"), port)
            .await
            .is_err()
    );
    server.shutdown();
}
