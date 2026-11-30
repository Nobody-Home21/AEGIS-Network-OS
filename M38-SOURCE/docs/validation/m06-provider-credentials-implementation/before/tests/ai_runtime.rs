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
    let p = json!({"id":"model-generated-id","policy_revision":revision,"action":"block_destination","target":"203.0.113.77","duration_seconds":60,"reason":"Synthetic test evidence","zone":"lan","evidence_ids":["race-ev-one","race-ev-two"]});
    json!({"done":true,"done_reason":"stop","message":{"role":"assistant","content":p.to_string()}})
        .to_string()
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
    drop(rt);

    let eve = dir.path().join("delayed-model.eve.json");
    std::fs::write(&eve, b"").unwrap();
    let server = TestServer::start_with_eve(dir.path(), Some(&eve)).await;
    // The automatic scheduler must be awaiting the model before the new alerts
    // exist. Calling manual analysis would not detect the former shared-loop bug.
    tokio::time::timeout(std::time::Duration::from_secs(10), started)
        .await
        .unwrap()
        .unwrap();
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

    release.send(response(revision)).unwrap();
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
