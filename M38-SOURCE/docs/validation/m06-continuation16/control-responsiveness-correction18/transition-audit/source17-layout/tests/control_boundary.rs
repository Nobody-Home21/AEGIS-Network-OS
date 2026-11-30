use aegis::{
    control::{self, ControlRequest, Operation},
    runtime::{self, Runtime},
    server::{self, AppState},
};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};

fn request(operation: Operation, credential: &str, body: Value) -> ControlRequest {
    ControlRequest {
        version: control::PROTOCOL_VERSION,
        credential: credential.into(),
        client_ip: "127.0.0.1".parse().unwrap(),
        operation,
        body,
    }
}
fn setup() -> (tempfile::TempDir, axum::Router, String) {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(dir.path(), false, "/usr/sbin/nft".into()).unwrap();
    let token = runtime::read_token(dir.path()).unwrap();
    let app = server::router(Arc::new(AppState::new(runtime, &token)));
    (dir, app, token)
}
#[test]
fn local_protocol_rejects_unknown_commands_fields_and_path_arguments() {
    for value in [
        json!({"kind":"exec","command":"id"}),
        json!({"kind":"set_policy","command":"id"}),
        json!({"kind":"status","path":"/etc/shadow"}),
        json!({"kind":"activate","id":"../../auth/password"}),
    ] {
        let accepted = serde_json::from_value::<Operation>(value)
            .ok()
            .is_some_and(|o| o.route().is_ok());
        assert!(!accepted);
    }
    assert!(Operation::from_route("GET", "/api/../../etc/shadow").is_none());
    assert!(Operation::from_route("POST", "/api/actions/x%2f../activate").is_none());
    assert!(Operation::from_route("DELETE", "/api/policy").is_none());
    assert!(
        Operation::from_route("POST", "/api/updates/confirm").is_none(),
        "web cannot manufacture boot health confirmation"
    );
}
#[test]
fn cold_configuration_startup_budget_does_not_extend_health_probes() {
    assert_eq!(
        Operation::Health.execution_deadline(),
        std::time::Duration::from_secs(2)
    );
    for operation in [
        Operation::SetPolicy,
        Operation::SetUtm,
        Operation::SetAdvanced,
        Operation::SetSsh,
        Operation::SetNetwork,
    ] {
        assert_eq!(
            operation.execution_deadline(),
            std::time::Duration::from_secs(600)
        );
    }
    assert_eq!(
        Operation::Login.execution_deadline(),
        std::time::Duration::from_secs(150)
    );
}
#[tokio::test]
async fn privileged_dispatch_authenticates_every_sensitive_operation_again() {
    let (_dir, app, _token) = setup();
    for operation in [
        Operation::AuthStatus,
        Operation::Status,
        Operation::Policy,
        Operation::Snapshot,
        Operation::Network,
        Operation::SetPolicy,
        Operation::SetNetwork,
        Operation::Freeze,
        Operation::Detection,
        Operation::DetectionSources,
        Operation::DetectionStage,
        Operation::DetectionSensor,
    ] {
        let r = control::dispatch(app.clone(), request(operation, "", json!({})))
            .await
            .unwrap();
        assert_eq!(r.status, 401);
    }
}
#[tokio::test]
async fn actuator_readiness_uses_public_health_without_weakening_authentication() {
    let (_dir, app, _token) = setup();
    let health = control::dispatch(app.clone(), request(Operation::Health, "", json!({})))
        .await
        .unwrap();
    assert_eq!(health.status, 200);
    assert_eq!(
        health.body,
        json!({"service":"aegis","status":"running","version":aegis::VERSION})
    );
    let authentication = control::dispatch(app, request(Operation::AuthStatus, "", json!({})))
        .await
        .unwrap();
    assert_eq!(authentication.status, 401);
}
#[tokio::test]
async fn privileged_dispatch_rejects_spoofed_version_and_oversized_credentials() {
    let (_dir, app, token) = setup();
    let mut r = request(Operation::Status, &token, json!({}));
    r.version = 99;
    assert!(control::dispatch(app.clone(), r).await.is_err());
    assert!(
        control::dispatch(app, request(Operation::Status, &"a".repeat(129), json!({})))
            .await
            .is_err()
    );
}
#[tokio::test]
async fn local_authentication_owns_sessions_and_revokes_them_on_logout() {
    let (_dir, app, _token) = setup();
    let bad = control::dispatch(
        app.clone(),
        request(
            Operation::Login,
            "",
            json!({"username":"admin","password":"wrong"}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(bad.status, 401);
    let login = control::dispatch(
        app.clone(),
        request(
            Operation::Login,
            "",
            json!({"username":"admin","password":"aegis"}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(login.status, 200);
    let token = login.body["token"].as_str().unwrap();
    assert_eq!(
        control::dispatch(app.clone(), request(Operation::Status, token, json!({})))
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        control::dispatch(app.clone(), request(Operation::Logout, token, json!({})))
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        control::dispatch(app, request(Operation::Status, token, json!({})))
            .await
            .unwrap()
            .status,
        401
    );
}
#[tokio::test]
async fn typed_policy_guard_runs_after_valid_transport_authentication() {
    let (_dir, app, token) = setup();
    let bad = control::dispatch(
        app.clone(),
        request(
            Operation::Freeze,
            &token,
            json!({"frozen":true,"shell":"id"}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(bad.status, 422);
    let too_large = control::dispatch(
        app,
        request(
            Operation::Login,
            "",
            json!({"username":"admin","password":"x".repeat(3000)}),
        ),
    )
    .await;
    assert!(too_large.is_err());
}

struct Daemon {
    child: tokio::process::Child,
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    token: String,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}
impl Daemon {
    async fn start(web_uid: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        runtime::initialize(&state).unwrap();
        let token = runtime::read_token(&state).unwrap();
        let socket = dir.path().join("ipc/control.sock");
        let binary =
            std::env::var_os("AEGIS_BINARY").unwrap_or_else(|| env!("CARGO_BIN_EXE_aegis").into());
        let child = tokio::process::Command::new(binary)
            .args(["actuator", "--state-dir"])
            .arg(&state)
            .arg("--socket")
            .arg(&socket)
            .arg("--web-uid")
            .arg(web_uid.to_string())
            .kill_on_drop(true)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(socket.exists());
        Self {
            child,
            _dir: dir,
            socket,
            token,
        }
    }
    fn client(&self) -> control::Client {
        control::Client {
            socket: self.socket.clone(),
            expected_uid: unsafe { libc::geteuid() },
        }
    }
}

#[tokio::test]
#[ignore = "requires AF_UNIX support; run in the independent appliance guest boundary gate"]
async fn readiness_probe_rejects_a_different_live_actuator_pid() {
    let daemon = Daemon::start(unsafe { libc::geteuid() }).await;
    let pid = daemon.child.id().unwrap();
    let client = daemon.client();
    let response = client
        .request_from_pid(request(Operation::Health, "", json!({})), pid)
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert!(client
        .request_from_pid(
            request(Operation::Health, "", json!({})),
            std::process::id()
        )
        .await
        .is_err());
    assert!(client
        .request_from_pid(request(Operation::Health, "", json!({})), 0)
        .await
        .is_err());
    if unsafe { libc::geteuid() } == 0 {
        control::actuator_ready(&daemon.socket, pid).await.unwrap();
        assert!(control::actuator_ready(&daemon.socket, std::process::id())
            .await
            .is_err());
    }
}
#[tokio::test]
#[ignore = "requires AF_UNIX support; restricted hosts use the independent guest boundary gate"]
async fn actual_unix_transport_requires_peer_identity_and_a_separate_session() {
    let daemon = Daemon::start(unsafe { libc::geteuid() }).await;
    let client = daemon.client();
    let r = client
        .request(request(Operation::Status, "", json!({})))
        .await
        .unwrap();
    assert_eq!(r.status, 401);
    let r = client
        .request(request(Operation::Status, &daemon.token, json!({})))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.body["live_enforcement"], false);
    let hostile = control::Client {
        socket: daemon.socket.clone(),
        expected_uid: unsafe { libc::geteuid() } + 1,
    };
    assert!(hostile
        .request(request(Operation::Status, &daemon.token, json!({})))
        .await
        .is_err());
}
#[tokio::test]
#[ignore = "requires AF_UNIX support; restricted hosts use the independent guest boundary gate"]
async fn unknown_unix_peer_is_disconnected_before_parsing_a_request() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    } // UID0 is the deliberate local recovery principal.
    let daemon = Daemon::start(unsafe { libc::geteuid() } + 1).await;
    assert!(daemon
        .client()
        .request(request(Operation::Status, &daemon.token, json!({})))
        .await
        .is_err());
}
#[tokio::test]
#[ignore = "requires AF_UNIX support; restricted hosts use the independent guest boundary gate"]
async fn socket_substitution_and_oversized_frames_do_not_mutate_state() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let daemon = Daemon::start(unsafe { libc::geteuid() }).await;
    let mut stream = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    stream
        .write_u32((control::MAX_REQUEST + 1) as u32)
        .await
        .unwrap();
    let len = stream.read_u32().await.unwrap();
    assert!(len < 1024);
    let mut b = vec![0; len as usize];
    stream.read_exact(&mut b).await.unwrap();
    let r: control::ControlResponse = serde_json::from_slice(&b).unwrap();
    assert_eq!(r.status, 422);
    let file = daemon._dir.path().join("fake.socket");
    std::fs::write(&file, b"not a socket").unwrap();
    let client = control::Client {
        socket: file,
        expected_uid: unsafe { libc::geteuid() },
    };
    assert!(client
        .request(request(Operation::Health, "", json!({})))
        .await
        .is_err());
    assert_eq!(
        daemon
            .client()
            .request(request(Operation::Status, &daemon.token, json!({})))
            .await
            .unwrap()
            .status,
        200
    );
}
#[tokio::test]
#[ignore = "requires AF_UNIX support; restricted hosts use the independent guest boundary gate"]
async fn frontend_keeps_origin_and_body_limits_before_crossing_the_boundary() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let daemon = Daemon::start(unsafe { libc::geteuid() }).await;
    let app = aegis::frontend::router(daemon.client(), true);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("host", "aegis.local:8443")
                .header("origin", "https://attacker.example")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("content-type", "application/json")
                .body(Body::from("x".repeat(4096)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 413);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/status?command=id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
}
#[test]
fn web_identity_refuses_root_and_the_inference_worker_account() {
    assert!(aegis::frontend::drop_privileges(0, 0).is_err());
    assert!(aegis::frontend::drop_privileges(65532, 65532).is_err());
}
#[tokio::test]
async fn live_monolithic_management_cannot_be_started() {
    let dir = tempfile::tempdir().unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args(["serve", "--apply", "--state-dir"])
        .arg(dir.path())
        .output()
        .await
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("separate actuator and web"));
    assert!(!Path::new(dir.path()).join("state.json").exists());
}
