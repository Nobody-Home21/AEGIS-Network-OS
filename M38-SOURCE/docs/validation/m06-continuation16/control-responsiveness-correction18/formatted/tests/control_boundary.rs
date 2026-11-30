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

// Append-only native regression for tests/control_boundary.rs.
// Existing helpers/imports and every prior test remain unchanged.
#[test]
#[ignore = "requires AF_UNIX support; run in the isolated native control boundary gate"]
fn administrative_lock_does_not_starve_control_health() -> anyhow::Result<()> {
    use anyhow::{ensure, Context};
    use std::{
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    let directory = tempfile::tempdir()?;
    let state = directory.path().join("state");
    runtime::initialize(&state)?;
    let runtime = Runtime::open(&state, false, "/nonexistent/aegis-inert-nft".into())?;
    ensure!(
        !runtime.is_live(),
        "transport regression must use disposable lab state"
    );
    ensure!(
        runtime.snapshot()?.policy.ai.mode != "autonomous",
        "no inference is permitted in this fixture"
    );
    let token = runtime::read_token(&state)?;
    let socket = directory.path().join("ipc/control.sock");
    let eve = directory.path().join("empty-eve.json");
    std::fs::write(&eve, b"")?;
    let uid = unsafe { libc::geteuid() };
    let expected_pid = std::process::id();
    let (stop_sender, stop_receiver) = tokio::sync::oneshot::channel();
    let driver_runtime = runtime.clone();
    let driver_socket = socket.clone();
    let driver = thread::spawn(move || -> anyhow::Result<Value> {
        let result = (|| -> anyhow::Result<Value> {
            // Probe deadlines must run independently of the two server workers;
            // otherwise a starved server could also prevent its test timeout.
            let probe_runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let client = control::Client {
                socket: driver_socket,
                expected_uid: uid,
            };
            let startup = Instant::now();
            while !client.socket.exists() && startup.elapsed() < Duration::from_secs(5) {
                thread::sleep(Duration::from_millis(20));
            }
            ensure!(
                client.socket.exists(),
                "disposable control listener did not bind"
            );
            let baseline = probe_runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    client
                        .request_from_pid(request(Operation::Health, "", json!({})), expected_pid),
                )
                .await
                .context("baseline exact-PID health timed out")?
            })?;
            ensure!(
                baseline.status == 200 && baseline.body["service"] == "aegis",
                "baseline exact-PID health was not established"
            );

            let (held_sender, held_receiver) = mpsc::channel();
            let (release_sender, release_receiver) = mpsc::channel();
            let holding_runtime = driver_runtime.clone();
            let holder = thread::spawn(move || {
                holding_runtime.administrative("native_control_responsiveness_probe", || {
                    held_sender
                        .send(())
                        .context("holder acknowledgement failed")?;
                    release_receiver
                        .recv_timeout(Duration::from_secs(20))
                        .context("independent administrative holder watchdog expired")?;
                    Ok(())
                })
            });
            held_receiver
                .recv_timeout(Duration::from_secs(3))
                .context("administrative lock was not acquired")?;

            // Only two requests may remain outstanding. The health probe uses a
            // third slot, deliberately below the unchanged eight-slot capacity.
            let mut cancelled_status_probes = 0;
            for _ in 0..2 {
                let observation = probe_runtime.block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(100),
                        client.request(request(Operation::Status, &token, json!({}))),
                    )
                    .await
                });
                if observation.is_err() {
                    cancelled_status_probes += 1;
                }
            }
            // Cross both actual background intervals: EVE 2s and autonomy 5s.
            // This wait is on the independent OS thread, never a server worker.
            thread::sleep(Duration::from_secs(6));
            let started = Instant::now();
            let held_health = probe_runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(2),
                    client
                        .request_from_pid(request(Operation::Health, "", json!({})), expected_pid),
                )
                .await
                .context("control health stalled behind an administrative state lock")?
            });
            let health_elapsed_ms = started.elapsed().as_millis();
            // Release and join before evaluating the expected old-source failure.
            // Dropping the sender on an earlier error also releases the holder.
            let _ = release_sender.send(());
            holder
                .join()
                .map_err(|_| anyhow::anyhow!("administrative holder panicked"))??;

            let snapshot = driver_runtime.snapshot()?;
            let revision = snapshot.policy.revision;
            let staged = driver_runtime.replace_policy(snapshot.policy, revision)?;
            let commit = staged["commit_id"]
                .as_str()
                .context("lab policy has no confirmation identity")?;
            let confirmed = probe_runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    client.request(request(
                        Operation::ConfirmPolicy,
                        &token,
                        json!({"id":commit}),
                    )),
                )
                .await
                .context("one-shot lab policy confirmation timed out")?
            })?;
            ensure!(
                confirmed.status == 200 && confirmed.body["confirmed"] == true,
                "the single lab policy confirmation did not succeed after release"
            );
            let recovered = probe_runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    client
                        .request_from_pid(request(Operation::Health, "", json!({})), expected_pid),
                )
                .await
                .context("post-release exact-PID health timed out")?
            })?;
            ensure!(
                recovered.status == 200
                    && recovered.body["service"] == "aegis"
                    && recovered.body["status"] == "running"
                    && recovered.body["version"] == aegis::VERSION,
                "post-release exact-PID health identity differs"
            );
            let responsive = held_health.as_ref().is_ok_and(|response| {
                response.status == 200
                    && response.body["service"] == "aegis"
                    && response.body["status"] == "running"
                    && response.body["version"] == aegis::VERSION
            });
            Ok(
                json!({"held_health_responsive":responsive,"held_health_elapsed_ms":health_elapsed_ms,
                "cancelled_status_probes":cancelled_status_probes,"maximum_lock_held_probe_connections":3,
                "server_async_workers":2,"server_connection_slots":8,"eve_background_enabled":true,
                "policy_confirmation_attempts":1,"confirmed_after_release":true,
                "exact_pid_health_after_release":true,"live_enforcement":false,
                "credentials_or_policy_confirmation_id_logged":false}),
            )
        })();
        let _ = stop_sender.send(());
        result
    });
    let server_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let served = server_runtime.block_on(async {
        tokio::select! {
            result = control::serve(runtime, socket, uid, Some(eve)) => result,
            _ = stop_receiver => Ok(())
        }
    });
    let observed = driver
        .join()
        .map_err(|_| anyhow::anyhow!("independent transport probe panicked"))?;
    drop(server_runtime);
    served?;
    let observed = observed?;
    println!("AEGIS_CONTROL_RESPONSIVENESS {}", observed);
    ensure!(
        observed["cancelled_status_probes"] == 2,
        "both deliberately cancelled status probes must hold the administrative boundary"
    );
    ensure!(observed["held_health_responsive"] == true,
        "authenticated transport could not answer exact-PID health while policy administration held its lock");
    Ok(())
}
