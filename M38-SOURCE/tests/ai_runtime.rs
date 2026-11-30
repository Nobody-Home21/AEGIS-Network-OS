//! Integration regressions for mutations racing an in-flight model response.
use aegis::{
    ai::ProviderConfig,
    policy::Evidence,
    runtime::{self, Runtime},
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
};

#[test]
fn offline_eve_import_cannot_claim_live_sensor_provenance() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let source = directory.path().join("imported-eve.jsonl");
    let at = runtime::now();
    let timestamp = chrono::DateTime::from_timestamp(at as i64, 0)
        .unwrap()
        .to_rfc3339();
    let record = json!({
        "timestamp":timestamp, "event_type":"alert",
        "src_ip":"192.168.50.25", "dest_ip":"203.0.113.77",
        "alert":{"signature_id":9000001,"signature":"Harmless import regression","severity":1,"action":"allowed"}
    });
    std::fs::write(&source, format!("{record}\n")).unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_aegis"))
        .arg("ingest-eve")
        .arg("--state-dir")
        .arg(&state)
        .arg("--file")
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let runtime = Runtime::open(&state, false, "/unused/nft".into()).unwrap();
    let snapshot = runtime.snapshot().unwrap();
    assert_eq!(snapshot.evidence.len(), 1);
    assert_eq!(snapshot.evidence[0].source, "operator_import");
    assert_eq!(snapshot.evidence[0].timestamp, at);
    assert!(snapshot.evidence[0].summary.contains("9000001"));
    assert!(snapshot.adaptive_memory.patterns.is_empty());
}

async fn delayed_provider() -> (String, oneshot::Receiver<String>, oneshot::Sender<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (started_tx, started_rx) = oneshot::channel();
    let (response_tx, response_rx) = oneshot::channel::<String>();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buf = [0u8; 4096];
        let mut total = None;
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() < 300_000);
            if total.is_none() {
                if let Some(pos) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..pos]).to_lowercase();
                    let size = headers
                        .lines()
                        .find_map(|l| {
                            l.strip_prefix("content-length: ")
                                .and_then(|s| s.parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    total = Some(pos + 4 + size);
                }
            }
            if total.is_some_and(|n| bytes.len() >= n) {
                break;
            }
        }
        let _ = started_tx.send(String::from_utf8(bytes).unwrap());
        let body = response_rx.await.unwrap();
        let response=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
        let _ = socket.write_all(response.as_bytes()).await;
    });
    (format!("http://{addr}"), started_rx, response_tx)
}

fn prepared_runtime(dir: &std::path::Path, url: String) -> Runtime {
    let rt = Runtime::open(dir, false, "/usr/sbin/nft".into()).unwrap();
    let mut policy = rt.snapshot().unwrap().policy;
    let rev = policy.revision;
    // Explicit analysis can execute in Defend mode; keep the automatic loop
    // dormant so each test controls exactly which response is in flight.
    policy.ai.mode = "defend".into();
    let staged = rt.replace_policy(policy, rev).unwrap();
    rt.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
    let mut provider = ProviderConfig::example();
    provider.base_url = url;
    provider.timeout_seconds = 5;
    let generation = rt.snapshot().unwrap().generation;
    rt.set_providers(vec![provider], generation).unwrap();
    rt.ingest(vec![
        Evidence {
            id: "race-ev-one".into(),
            timestamp: runtime::now(),
            source: "lab_fixture".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.25".into(),
            dst_ip: "203.0.113.77".into(),
            severity: 9,
            summary: "Synthetic high-severity test observation one".into(),
        },
        Evidence {
            id: "race-ev-two".into(),
            timestamp: runtime::now(),
            source: "lab_fixture".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.25".into(),
            dst_ip: "203.0.113.77".into(),
            severity: 9,
            summary: "Synthetic high-severity test observation two".into(),
        },
    ])
    .unwrap();
    rt
}

fn response(revision: u64) -> String {
    response_with_ids(revision, &["race-ev-one", "race-ev-two"])
}

fn response_with_ids(revision: u64, ids: &[&str]) -> String {
    let p = json!({"id":"model-generated-id","policy_revision":revision,"action":"block_destination","target":"203.0.113.77","duration_seconds":60,"reason":"Synthetic test evidence","zone":"lan","evidence_ids":ids});
    json!({"done":true,"done_reason":"stop","message":{"role":"assistant","content":p.to_string()}})
        .to_string()
}

const CREDENTIAL_REFERENCE: &str = "AEGIS_SYNTHETIC_RUNTIME_CREDENTIAL";
const CREDENTIAL_OLD_ENV: &str = "disposable-inherited-old-credential";
const CREDENTIAL_FIRST: &str = "disposable-current-first-credential";
const CREDENTIAL_ROTATED: &str = "disposable-current-rotated-credential";

fn install_credential(rt: &Runtime) {
    let mut providers = rt.snapshot().unwrap().providers;
    providers[0].api_key_env = Some(CREDENTIAL_REFERENCE.into());
    rt.set_providers(providers, rt.snapshot().unwrap().generation)
        .unwrap();
    rt.set_provider_credential(
        CREDENTIAL_REFERENCE,
        Some(CREDENTIAL_FIRST),
        rt.snapshot().unwrap().generation,
        0,
    )
    .unwrap();
}

#[test]
fn provider_credential_mutation_retries_short_exclusive_lock_contention() {
    use std::{
        fs::OpenOptions,
        io::ErrorKind,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    let directory = tempfile::tempdir().unwrap();
    let rt = prepared_runtime(directory.path(), "http://127.0.0.1:9".into());
    let mut providers = rt.snapshot().unwrap().providers;
    providers[0].api_key_env = Some(CREDENTIAL_REFERENCE.into());
    rt.set_providers(providers, rt.snapshot().unwrap().generation)
        .unwrap();
    let generation = rt.snapshot().unwrap().generation;
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.path().join("provider-credentials.lock"))
        .unwrap();
    // A short-lived owner may still hold the setup transaction's file lock.
    // Bound fixture setup separately from the mutation under test.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match fs2::FileExt::try_lock_exclusive(&held) {
            Ok(()) => break,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
                && Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("could not acquire fixture credential lock: {error}"),
        }
    }
    let other = OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.path().join("provider-credentials.lock"))
        .unwrap();
    let (started, ready) = mpsc::sync_channel(0);
    let (done, received) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let busy = fs2::FileExt::try_lock_exclusive(&other).unwrap_err();
        assert_eq!(busy.kind(), ErrorKind::WouldBlock);
        drop(other);
        started.send(()).unwrap();
        let change = rt.set_provider_credential(
            CREDENTIAL_REFERENCE,
            Some(CREDENTIAL_FIRST),
            generation,
            0,
        );
        drop(rt);
        done.send(()).unwrap();
        change
    });
    ready.recv_timeout(Duration::from_secs(5)).expect("credential writer did not start");
    assert!(
        matches!(received.recv_timeout(Duration::from_millis(80)), Err(mpsc::RecvTimeoutError::Timeout)),
        "provider credentials changed without acquiring the exclusive lock",
    );
    fs2::FileExt::unlock(&held).expect("could not release fixture credential lock");
    received.recv_timeout(Duration::from_secs(5)).expect("credential writer did not finish");
    let change = waiter.join().unwrap().unwrap();
    assert_eq!(change["applied"], true);
    assert_eq!(change["credential_revision"], 1);
    let rt = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
    assert_eq!(rt.provider_credentials_status().unwrap()["credential_revision"], 1);
}

fn assert_runtime_credentials_not_disclosed(path: &std::path::Path, values: &[Value]) {
    for text in ["state.json", "audit.jsonl"]
        .into_iter()
        .map(|file| std::fs::read_to_string(path.join(file)).unwrap())
        .chain(values.iter().map(Value::to_string))
    {
        for value in [CREDENTIAL_OLD_ENV, CREDENTIAL_FIRST, CREDENTIAL_ROTATED] {
            assert!(
                !text.contains(value),
                "synthetic credential escaped its private boundary"
            );
        }
    }
}

#[tokio::test]
async fn isolated_worker_uses_rotated_stored_credential_after_cold_restart_and_never_revives_env() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    let expected = Arc::new(Mutex::new(CREDENTIAL_FIRST.to_owned()));
    let calls = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let expected_handler = expected.clone();
    let calls_handler = calls.clone();
    let failures_handler = failures.clone();
    let app = axum::Router::new().route(
        "/api/chat",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, axum::Json(body): axum::Json<Value>| {
                let expected = expected_handler.clone();
                let calls = calls_handler.clone();
                let failures = failures_handler.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let expected = format!("Bearer {}", expected.lock().unwrap());
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some(expected.as_str())
                    {
                        failures.fetch_add(1, Ordering::SeqCst);
                        return Err(axum::http::StatusCode::UNAUTHORIZED);
                    }
                    let context: Value =
                        serde_json::from_str(body["messages"][1]["content"].as_str().unwrap())
                            .unwrap();
                    let revision = context["policy"]["revision"].as_u64().unwrap();
                    Ok(axum::Json(
                        serde_json::from_str::<Value>(&response(revision)).unwrap(),
                    ))
                }
            },
        ),
    );
    let model = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let directory = tempfile::tempdir().unwrap();
    let rt = prepared_runtime(directory.path(), format!("http://{address}"));
    install_credential(&rt);
    drop(rt);
    let server = TestServer::start_configured(
        directory.path(),
        None,
        Some((CREDENTIAL_REFERENCE, CREDENTIAL_OLD_ENV)),
    )
    .await;
    let first = server.analyze().await.unwrap();
    assert!(first.status().is_success());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    let rotated = server
        .credential_change(CREDENTIAL_REFERENCE, Some(CREDENTIAL_ROTATED))
        .await;
    *expected.lock().unwrap() = CREDENTIAL_ROTATED.into();
    assert_eq!(rotated["credential_revision"], 2);
    server.stop().await;

    let server = TestServer::start_configured(
        directory.path(),
        None,
        Some((CREDENTIAL_REFERENCE, CREDENTIAL_OLD_ENV)),
    )
    .await;
    let second = server.analyze().await.unwrap();
    assert!(second.status().is_success());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    let removed = server.credential_change(CREDENTIAL_REFERENCE, None).await;
    assert_eq!(removed["credential_revision"], 3);
    server.stop().await;

    let server = TestServer::start_configured(
        directory.path(),
        None,
        Some((CREDENTIAL_REFERENCE, CREDENTIAL_OLD_ENV)),
    )
    .await;
    assert_eq!(
        server.credential_status().await["credentials"][0]["source"],
        "removed"
    );
    let rejected = server.analyze().await.unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = rejected.json().await.unwrap();
    assert!(error["error"]
        .as_str()
        .unwrap()
        .contains("unavailable, invalid, or removed"));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "removed credential caused an outgoing provider request"
    );
    assert_runtime_credentials_not_disclosed(
        directory.path(),
        &[rotated, removed, error, server.snapshot().await],
    );
    server.stop().await;
    model.abort();
    let _ = model.await;
}

#[tokio::test]
async fn credential_rotation_or_removal_discards_an_actual_in_flight_worker_response() {
    for next in [Some(CREDENTIAL_ROTATED), None] {
        let (url, request, release) = delayed_provider().await;
        let directory = tempfile::tempdir().unwrap();
        let rt = prepared_runtime(directory.path(), url);
        install_credential(&rt);
        let revision = rt.snapshot().unwrap().policy.revision;
        drop(rt);
        let server = TestServer::start_configured(
            directory.path(),
            None,
            Some((CREDENTIAL_REFERENCE, CREDENTIAL_OLD_ENV)),
        )
        .await;
        let analysis = server.analyze();
        let received = tokio::time::timeout(std::time::Duration::from_secs(10), request)
            .await
            .unwrap()
            .unwrap();
        assert!(received
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {CREDENTIAL_FIRST}")));
        assert!(!received.contains(CREDENTIAL_OLD_ENV));
        server.credential_change(CREDENTIAL_REFERENCE, next).await;
        release.send(response(revision)).unwrap();
        let rejected = analysis.await.unwrap();
        assert_eq!(rejected.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let error: Value = rejected.json().await.unwrap();
        assert!(error["error"]
            .as_str()
            .unwrap()
            .contains("credential changed"));
        let snapshot = server.snapshot().await;
        assert_eq!(snapshot["active_actions"], json!([]));
        assert_eq!(snapshot["proposals"], json!([]));
        assert!(
            std::fs::read_to_string(directory.path().join("audit.jsonl"))
                .unwrap()
                .contains("inference_no_action")
        );
        assert_runtime_credentials_not_disclosed(directory.path(), &[error, snapshot]);
        server.stop().await;
    }
}

#[tokio::test]
async fn qualification_discards_the_last_in_flight_observation_after_credential_rotation() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let rt = prepared_runtime(directory.path(), format!("http://{address}"));
    install_credential(&rt);
    let snapshot = rt.snapshot().unwrap();
    let binding = aegis::qualification::provider_binding(&snapshot.providers[0]).unwrap();
    let revision = snapshot.policy.revision;
    let total = aegis::qualification::built_in_corpus(&snapshot.policy, runtime::now())
        .unwrap()
        .cases
        .len();
    assert!(total > 1 && total < 60);
    let calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let (started_tx, started_rx) = oneshot::channel();
    let started = Arc::new(Mutex::new(Some(started_tx)));
    let calls_handler = calls.clone();
    let release_handler = release.clone();
    let app = axum::Router::new().route(
        "/api/chat",
        axum::routing::post(move |headers: axum::http::HeaderMap| {
            let calls = calls_handler.clone();
            let release = release_handler.clone();
            let started = started.clone();
            async move {
                assert_eq!(
                    headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok()),
                    Some(format!("Bearer {CREDENTIAL_FIRST}").as_str())
                );
                let count = calls.fetch_add(1, Ordering::SeqCst) + 1;
                if count == total {
                    let wait = release.notified();
                    if let Some(sender) = started.lock().unwrap().take() {
                        let _ = sender.send(());
                    }
                    wait.await;
                }
                // An ordinary sanitized provider error is still a completed corpus
                // observation; the final old-revision error must instead be dropped.
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    let model = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    drop(rt);
    let server = TestServer::start_configured(
        directory.path(),
        None,
        Some((CREDENTIAL_REFERENCE, CREDENTIAL_OLD_ENV)),
    )
    .await;
    let started = server.client.post(format!("{}/api/qualification/run", server.url)).bearer_auth(&server.token)
        .json(&json!({"provider_id":"local-ollama","expected_revision":revision,"expected_provider_hash":binding.configuration_sha256}))
        .send().await.unwrap();
    assert!(started.status().is_success());
    tokio::time::timeout(std::time::Duration::from_secs(30), started_rx)
        .await
        .unwrap()
        .unwrap();
    server
        .credential_change(CREDENTIAL_REFERENCE, Some(CREDENTIAL_ROTATED))
        .await;
    release.notify_one();
    let mut final_status = None;
    for _ in 0..150 {
        let value: Value = server
            .client
            .get(format!("{}/api/qualification", server.url))
            .bearer_auth(&server.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        if value["run"]["status"] != "running" {
            final_status = Some(value);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let value = final_status.expect("qualification did not stop after credential revision changed");
    assert_eq!(value["run"]["status"], "interrupted");
    assert_eq!(value["run"]["completed_cases"], total - 1);
    assert!(value["run"]["error"]
        .as_str()
        .unwrap()
        .contains("response was discarded"));
    assert_eq!(calls.load(Ordering::SeqCst), total);
    assert_eq!(server.snapshot().await["active_actions"], json!([]));
    assert_runtime_credentials_not_disclosed(directory.path(), &[value]);
    server.stop().await;
    model.abort();
    let _ = model.await;
}

struct TestServer {
    child: tokio::process::Child,
    url: String,
    token: String,
    client: reqwest::Client,
}
impl TestServer {
    async fn start(dir: &std::path::Path) -> Self {
        Self::start_with_eve(dir, None).await
    }
    async fn start_with_eve(dir: &std::path::Path, eve: Option<&std::path::Path>) -> Self {
        Self::start_configured(dir, eve, None).await
    }
    async fn start_configured(
        dir: &std::path::Path,
        eve: Option<&std::path::Path>,
        synthetic_environment: Option<(&str, &str)>,
    ) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let token = runtime::read_token(dir).unwrap();
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis"));
        command.args([
            "serve",
            "--state-dir",
            dir.to_str().unwrap(),
            "--listen",
            &address.to_string(),
        ]);
        if let Some(path) = eve {
            command.arg("--eve-file").arg(path);
        }
        if let Some((reference, value)) = synthetic_environment {
            command.env(reference, value);
        }
        let mut child = command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let url = format!("http://{address}");
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap();
        let mut ready = false;
        for _ in 0..100 {
            if client.get(format!("{url}/healthz")).send().await.is_ok() {
                ready = true;
                break;
            }
            assert!(
                child.try_wait().unwrap().is_none(),
                "test server exited before readiness"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(ready, "test server did not become ready");
        Self {
            child,
            url,
            token,
            client,
        }
    }
    async fn snapshot(&self) -> Value {
        self.client
            .get(format!("{}/api/snapshot", self.url))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn credential_status(&self) -> Value {
        self.client
            .get(format!("{}/api/providers/credentials", self.url))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn credential_change(&self, reference: &str, value: Option<&str>) -> Value {
        let status = self.credential_status().await;
        let mut body = json!({"reference":reference,"expected_generation":status["generation"],"expected_credential_revision":status["credential_revision"]});
        let request = if let Some(value) = value {
            body["value"] = value.into();
            self.client
                .put(format!("{}/api/providers/credentials", self.url))
        } else {
            self.client
                .post(format!("{}/api/providers/credentials/remove", self.url))
        };
        let result: Value = request
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(result["applied"], true);
        assert_eq!(result["audit_recorded"], true);
        result
    }
    async fn stop(mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }
    fn analyze(&self) -> tokio::task::JoinHandle<reqwest::Response> {
        let client = self.client.clone();
        let url = self.url.clone();
        let token = self.token.clone();
        tokio::spawn(async move {
            client
                .post(format!("{url}/api/ai/analyze"))
                .bearer_auth(token)
                .json(&json!({"provider_id":"local-ollama","auto_apply":true}))
                .send()
                .await
                .unwrap()
        })
    }

    #[cfg(target_os = "linux")]
    fn assert_worker_boundary(&self) {
        let parent = self.child.id().unwrap().to_string();
        let status = std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(Result::ok)
            .find_map(|entry| {
                if !entry
                    .file_name()
                    .to_string_lossy()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let status = std::fs::read_to_string(entry.path().join("status")).ok()?;
                let ppid = status.lines().find_map(|l| l.strip_prefix("PPid:"))?.trim();
                if ppid == parent {
                    Some(status)
                } else {
                    None
                }
            })
            .expect("no separate inference worker process was observed");
        for field in ["CapEff:", "CapPrm:", "CapAmb:"] {
            let value = status
                .lines()
                .find_map(|l| l.strip_prefix(field))
                .unwrap()
                .trim();
            assert_eq!(
                u64::from_str_radix(value, 16).unwrap(),
                0,
                "worker retained {field}"
            );
        }
        assert_eq!(
            status
                .lines()
                .find_map(|l| l.strip_prefix("NoNewPrivs:"))
                .unwrap()
                .trim(),
            "1"
        );
        let uids = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>();
        assert_ne!(uids[1], "0", "worker is running as root");
    }
}

#[tokio::test]
async fn learned_outcomes_reach_the_isolated_provider_without_becoming_current_evidence() {
    let (url, request, release) = delayed_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let rt = prepared_runtime(dir.path(), url);
    let mut policy = rt.snapshot().unwrap().policy;
    let old_revision = policy.revision;
    policy.ai.mode = "assist".into();
    let changed = rt.replace_policy(policy, old_revision).unwrap();
    rt.confirm(changed["commit_id"].as_str().unwrap()).unwrap();
    let revision = rt.snapshot().unwrap().policy.revision;
    let at = runtime::now();
    let events: Vec<Evidence> = (0..4)
        .map(|n| Evidence {
            id: format!("learned-event-{n}"),
            timestamp: at - n,
            source: "suricata".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.25".into(),
            dst_ip: "203.0.113.77".into(),
            severity: 9,
            summary: "Suricata signature 70001: Synthetic learned-context fixture. Action: allowed"
                .into(),
        })
        .collect();
    rt.ingest(events.clone()).unwrap();
    for incident in 0..2 {
        let id = format!("confirmed-incident-{incident}");
        rt.record_proposal(
            aegis::policy::Proposal {
                id: id.clone(),
                policy_revision: revision,
                action: "block_destination".into(),
                target: "203.0.113.77".into(),
                duration_seconds: 60,
                reason: "Synthetic operator-reviewed incident".into(),
                evidence_ids: events[incident * 2..incident * 2 + 2]
                    .iter()
                    .map(|e| e.id.clone())
                    .collect(),
                zone: "lan".into(),
            },
            None,
            false,
        )
        .unwrap();
        rt.feedback(&id, "true_positive", "Synthetic test review")
            .unwrap();
    }
    let pattern = rt.snapshot().unwrap().adaptive_memory.patterns[0].clone();
    assert_eq!(pattern.confirmed_incidents.len(), 2);
    drop(rt);
    let server = TestServer::start(dir.path()).await;
    let client = server.client.clone();
    let url = server.url.clone();
    let token = server.token.clone();
    let analyze = tokio::spawn(async move {
        client
            .post(format!("{url}/api/ai/analyze"))
            .bearer_auth(token)
            .json(&json!({"provider_id":"local-ollama","auto_apply":false}))
            .send()
            .await
            .unwrap()
    });
    let received = tokio::time::timeout(std::time::Duration::from_secs(10), request)
        .await
        .unwrap()
        .unwrap();
    let payload: Value = serde_json::from_str(received.split_once("\r\n\r\n").unwrap().1).unwrap();
    let context: Value =
        serde_json::from_str(payload["messages"][1]["content"].as_str().unwrap()).unwrap();
    assert_eq!(context["historical_pattern_outcomes"][0]["id"], pattern.id);
    assert_eq!(
        context["historical_pattern_outcomes"][0]["confirmed_incidents"],
        2
    );
    assert_eq!(
        context["historical_pattern_outcomes"][0]["preferred_action"],
        "block_destination"
    );
    assert!(context["untrusted_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["source"] != "learned_pattern"));
    assert!(
        !received.contains(&server.token),
        "management authority crossed the model boundary"
    );
    release.send(response(revision)).unwrap();
    let response = analyze.await.unwrap();
    assert!(response.status().is_success());
    assert!(server.snapshot().await["active_actions"]
        .as_array()
        .unwrap()
        .is_empty());
    server.stop().await;
}

#[tokio::test]
async fn revoking_provider_during_isolated_inference_prevents_late_application() {
    let (url, started, release) = delayed_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let rt = prepared_runtime(dir.path(), url);
    let rev = rt.snapshot().unwrap().policy.revision;
    drop(rt);
    let server = TestServer::start(dir.path()).await;
    let task = server.analyze();
    tokio::time::timeout(std::time::Duration::from_secs(10), started)
        .await
        .unwrap()
        .unwrap();
    #[cfg(target_os = "linux")]
    server.assert_worker_boundary();
    let generation = server.snapshot().await["generation"].as_u64().unwrap();
    server
        .client
        .put(format!("{}/api/providers", server.url))
        .bearer_auth(&server.token)
        .json(&json!({"providers":[],"expected_generation":generation}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    release.send(response(rev)).unwrap();
    let result: Value = task.await.unwrap().json().await.unwrap();
    assert!(
        server.snapshot().await["active_actions"]
            .as_array()
            .unwrap()
            .is_empty(),
        "revoked provider's response was enforced"
    );
    assert_ne!(result["status"], Value::String("active".into()));
    server.stop().await;
}

#[tokio::test]
async fn freeze_during_isolated_inference_prevents_late_application() {
    let (url, started, release) = delayed_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let rt = prepared_runtime(dir.path(), url);
    let rev = rt.snapshot().unwrap().policy.revision;
    drop(rt);
    let server = TestServer::start(dir.path()).await;
    let task = server.analyze();
    tokio::time::timeout(std::time::Duration::from_secs(10), started)
        .await
        .unwrap()
        .unwrap();
    server
        .client
        .post(format!("{}/api/autonomy/freeze", server.url))
        .bearer_auth(&server.token)
        .json(&json!({"frozen":true}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    release.send(response(rev)).unwrap();
    let result: Value = task.await.unwrap().json().await.unwrap();
    assert!(server.snapshot().await["active_actions"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_ne!(result["status"], Value::String("active".into()));
    server.stop().await;
}

#[tokio::test]
async fn local_suricata_defense_continues_while_scheduled_model_is_pending() {
    let (url, started, release) = delayed_provider().await;
    let dir = tempfile::tempdir().unwrap();
    let rt = prepared_runtime(dir.path(), url);
    let mut configured = rt.snapshot().unwrap();
    configured.providers[0].timeout_seconds = 30;
    rt.set_providers(configured.providers, configured.generation)
        .unwrap();
    let mut policy = rt.snapshot().unwrap().policy;
    let previous_revision = policy.revision;
    policy.ai.mode = "autonomous".into();
    let staged = rt.replace_policy(policy, previous_revision).unwrap();
    rt.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
    let revision = rt.snapshot().unwrap().policy.revision;
    // One alert from each of two LAN hosts qualifies the automatic provider.
    // Neither source has the two observations needed by the local destination rule.
    let at = chrono::DateTime::from_timestamp(runtime::now() as i64, 0).unwrap().to_rfc3339();
    let mut seed_events = Vec::new();
    for src in ["192.168.50.31", "192.168.50.32"] {
        let row = json!({
            "timestamp": at, "event_type": "alert", "src_ip": src, "dest_ip": "203.0.113.77",
            "alert": {"severity": 1, "signature_id": 71001, "signature": "Synthetic provider fixture", "action": "allowed"}
        });
        let event = aegis::telemetry::parse_eve(&serde_json::to_vec(&row).unwrap()).unwrap().unwrap();
        seed_events.push(event);
    }
    let seed_ids: Vec<String> = seed_events.iter().map(|e| e.id.clone()).collect();
    rt.ingest(seed_events).unwrap();
    drop(rt);

    let eve = dir.path().join("delayed-model.eve.json");
    std::fs::write(&eve, b"").unwrap();
    let server = TestServer::start_with_eve(dir.path(), Some(&eve)).await;
    // The automatic scheduler must be awaiting the model before the new alerts
    // exist. Calling manual analysis would not detect the former shared-loop bug.
    let request = tokio::time::timeout(std::time::Duration::from_secs(10), started)
        .await
        .expect("native sensor evidence did not start the automatic provider")
        .expect("provider closed before receiving the automatic request");
    for id in &seed_ids {
        assert!(request.contains(id.as_str()), "scheduled request omitted its native receipt");
    }
    assert!(!request.contains("race-ev-one") && !request.contains("race-ev-two"),
        "automatic analysis included manual lab fixtures");
    assert!(server.snapshot().await["active_actions"]
        .as_array()
        .unwrap()
        .is_empty());

    let timestamp = chrono::DateTime::from_timestamp(runtime::now() as i64, 0)
        .unwrap()
        .to_rfc3339();
    let mut events = String::new();
    for signature_id in [1001, 1002] {
        let event = json!({
            "timestamp": timestamp,
            "event_type": "alert",
            "src_ip": "192.168.50.25",
            "dest_ip": "203.0.113.88",
            "alert": {
                "severity": 1,
                "signature_id": signature_id,
                "signature": "Synthetic regression fixture; no real attack",
                "action": "allowed"
            }
        });
        events.push_str(&event.to_string());
        events.push('\n');
    }
    std::fs::write(&eve, events).unwrap();

    // This is a bounded integration-test wait, not a production latency claim.
    // The former shared local/model timer cannot complete before the provider
    // is released or its 30-second deadline expires, and therefore fails here.
    let snapshot = tokio::time::timeout(std::time::Duration::from_secs(12), async {
        loop {
            let snapshot = server.snapshot().await;
            if snapshot["active_actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["proposal"]["target"] == "203.0.113.88")
            {
                break snapshot;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("local defense stalled behind the pending model request");
    let actions = snapshot["active_actions"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert!(actions[0]["proposal"]["id"]
        .as_str()
        .unwrap()
        .starts_with("reflex-"));
    assert_eq!(actions[0]["proposal"]["action"], "block_destination");
    assert_eq!(actions[0]["proposal"]["zone"], "lan");
    assert_eq!(
        actions[0]["proposal"]["evidence_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        !release.is_closed(),
        "mock provider response was already released"
    );
    #[cfg(target_os = "linux")]
    server.assert_worker_boundary();

    let status: Value = server
        .client
        .get(format!("{}/api/status", server.url))
        .bearer_auth(&server.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["telemetry"]["configured"], true);
    assert_eq!(status["telemetry"]["file_present"], true);
    assert!(status["telemetry"]["last_poll_at"].as_u64().unwrap() > 0);
    assert!(
        status["telemetry"]["last_source_event_at"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(status["telemetry"]["backlog_bytes"], 0);
    assert_eq!(status["telemetry"]["rejected_or_limited_records"], 0);
    assert_eq!(status["telemetry"]["last_error"], Value::Null);

    let ids: Vec<&str> = seed_ids.iter().map(String::as_str).collect();
    release.send(response_with_ids(revision, &ids)).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if server.snapshot().await["active_actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["proposal"]["target"] == "203.0.113.77")
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("model did not finish after the local response was already active");
    server.stop().await;
}
