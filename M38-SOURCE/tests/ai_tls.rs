//! End-to-end TLS tests use TEST-ONLY certificates for localhost. These keys
//! are public test fixtures and MUST NOT be installed on an appliance.
use aegis::ai::{propose, ProviderConfig};
use aegis::policy::{Evidence, Policy};
use axum::{routing::post, Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use serde_json::json;

async fn tls_provider() -> (u16, axum_server::Handle) {
    tls_provider_with_auth(None).await
}

async fn tls_provider_with_auth(expected: Option<String>) -> (u16, axum_server::Handle) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = RustlsConfig::from_pem(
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
    let body = json!({
        "done":true,"done_reason":"stop","message":{"role":"assistant","content":
        json!({"id":"tls-test","policy_revision":Policy::example().revision,"action":"block_destination",
            "target":"203.0.113.9","duration_seconds":60,"reason":"Synthetic TLS protocol test",
            "evidence_ids":["tls-evidence"],"zone":"lan"}).to_string()}
    });
    let app = Router::new().route(
        "/api/chat",
        post(move |headers: axum::http::HeaderMap| {
            let body = body.clone();
            let expected = expected.clone();
            async move {
                if expected.is_some_and(|key| {
                    headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        != Some(&format!("Bearer {key}"))
                }) {
                    return Err(axum::http::StatusCode::UNAUTHORIZED);
                }
                Ok(Json(body))
            }
        }),
    );
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(listener, config)
            .handle(shutdown)
            .serve(app.into_make_service())
            .await
            .unwrap();
    });
    (port, handle)
}

fn context() -> (Policy, Vec<Evidence>) {
    (
        Policy::example(),
        vec![Evidence {
            id: "tls-evidence".into(),
            timestamp: 1_800_000_000,
            source: "tls-test".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.20".into(),
            dst_ip: "203.0.113.9".into(),
            severity: 9,
            summary: "Synthetic TLS test evidence; no real attack observed.".into(),
        }],
    )
}

#[tokio::test]
async fn custom_private_ca_is_required_and_hostname_verification_stays_enabled() {
    let (port, server) = tls_provider().await;
    let (policy, evidence) = context();
    let mut config = ProviderConfig::example();
    config.base_url = format!("https://localhost:{port}");
    config.allow_insecure_http = false;
    config.timeout_seconds = 5;
    let error = propose(&config, &policy, &evidence).await.unwrap_err();
    assert!(error.contains("transport failed"));

    let directory = tempfile::tempdir().unwrap();
    let ca = directory.path().join("trusted-test-ca.pem");
    std::fs::write(&ca, include_bytes!("ai_test_ca.pem")).unwrap();
    config.ca_certificate = Some(ca.to_string_lossy().into_owned());
    let proposal = propose(&config, &policy, &evidence).await.unwrap();
    assert_eq!(proposal.id, "tls-test");

    // The fixture is issued only to DNS:localhost, not the IP address.
    config.base_url = format!("https://127.0.0.1:{port}");
    assert!(propose(&config, &policy, &evidence)
        .await
        .unwrap_err()
        .contains("transport failed"));
    server.graceful_shutdown(Some(std::time::Duration::from_secs(1)));
}

#[tokio::test]
async fn malformed_ca_is_rejected_without_disabling_tls_validation() {
    let (policy, evidence) = context();
    let directory = tempfile::tempdir().unwrap();
    let ca = directory.path().join("invalid-ca.pem");
    std::fs::write(&ca, b"not a certificate").unwrap();
    let mut config = ProviderConfig::example();
    config.ca_certificate = Some(ca.to_string_lossy().into_owned());
    let error = propose(&config, &policy, &evidence).await.unwrap_err();
    assert!(error.contains("no certificates"));
    assert!(!error.contains("invalid-ca.pem"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn worker_uses_supplied_public_ca_without_any_source_file_access() {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    let (port, server) = tls_provider().await;
    let (policy, evidence) = context();
    let mut provider = ProviderConfig::example();
    provider.base_url = format!("https://localhost:{port}");
    provider.allow_insecure_http = false;
    provider.timeout_seconds = 5;
    for (pem, source_path, expected) in [
        (None, None, "transport"),
        (Some(include_str!("ai_test_ca.pem")), None, "proposal"),
        (
            Some(include_str!("ai_test_ca.pem")),
            Some("/root/private-controller/provider-ca/never-open-this.pem"),
            "invalid_input",
        ),
    ] {
        provider.ca_certificate = source_path.map(str::to_owned);
        let request = json!({"provider":provider,"policy":policy,"evidence":evidence,"ca_pem":pem});
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis"));
        command
            .arg("infer-worker")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if unsafe { libc::geteuid() } == 0 {
            use std::os::unix::process::CommandExt;
            unsafe {
                command.as_std_mut().pre_exec(|| {
                    if libc::setgroups(0, std::ptr::null()) != 0
                        || libc::setgid(65532) != 0
                        || libc::setuid(65532) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&request).unwrap())
            .await
            .unwrap();
        let output =
            tokio::time::timeout(std::time::Duration::from_secs(10), child.wait_with_output())
                .await
                .unwrap()
                .unwrap();
        assert!(output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if expected == "proposal" {
            assert_eq!(value["status"], "proposal");
            assert_eq!(value["proposal"]["id"], "tls-test");
        } else {
            assert_eq!(value["status"], "no_action");
            assert_eq!(value["code"], expected);
        }
    }
    server.graceful_shutdown(Some(std::time::Duration::from_secs(1)));
}

#[tokio::test]
async fn encrypted_restore_keeps_private_ca_and_secret_usable_by_the_isolated_worker() {
    use aegis::{
        backup,
        runtime::{self, Runtime},
        updates::BootHealth,
    };
    use std::process::Stdio;
    let (port, server) =
        tls_provider_with_auth(Some("test-only-restored-provider-key".into())).await;
    let dir = tempfile::tempdir().unwrap();
    let controller = dir.path().join("controller");
    let init = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args(["init", "--state-dir", controller.to_str().unwrap()])
        .stdout(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(init.status.success());
    aegis::auth::AuthService::new(&controller, false)
        .login("127.0.0.1".parse().unwrap(), "admin".into(), "aegis".into())
        .await
        .unwrap();
    let source_ca = dir.path().join("original-ca.pem");
    std::fs::write(&source_ca, include_bytes!("ai_test_ca.pem")).unwrap();
    let mut provider = ProviderConfig::example();
    provider.base_url = format!("https://localhost:{port}");
    provider.allow_insecure_http = false;
    provider.ca_certificate = Some(source_ca.to_str().unwrap().into());
    provider.api_key_env = Some("AEGIS_RESTORED_TLS_KEY".into());
    provider.timeout_seconds = 5;
    let rt = Runtime::open(&controller, false, "/usr/sbin/nft".into()).unwrap();
    rt.set_providers(vec![provider], rt.snapshot().unwrap().generation)
        .unwrap();
    let (_, mut evidence) = context();
    evidence[0].timestamp = runtime::now();
    rt.ingest(evidence).unwrap();
    drop(rt);
    aegis::storage::atomic_bytes(
        &controller.join("provider-secrets.json"),
        br#"{"AEGIS_RESTORED_TLS_KEY":"test-only-restored-provider-key"}"#,
    )
    .unwrap();
    let password = "test-only-encrypted-recovery-passphrase";
    let encrypted = backup::export_encrypted(&controller, password).unwrap();
    let staged = backup::stage_restore(&controller, &encrypted, password, false).unwrap();
    let id = staged.id.unwrap();
    backup::commit_restore(&controller, &id).unwrap();
    backup::confirm_restore(
        &controller,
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
    std::fs::remove_file(source_ca).unwrap();
    let restored_ca = controller.join("provider-ca/local-ollama.pem");
    assert!(restored_ca.is_file());
    {
        let restored = Runtime::open(&controller, false, "/usr/sbin/nft".into()).unwrap();
        assert!(
            restored.snapshot().unwrap().evidence.is_empty(),
            "restored history must not supply current sensor authority"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&controller).unwrap().permissions().mode() & 0o077,
            0
        );
        assert_eq!(
            std::fs::metadata(&restored_ca)
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args([
            "serve",
            "--state-dir",
            controller.to_str().unwrap(),
            "--listen",
            &address.to_string(),
        ])
        .env_remove("AEGIS_RESTORED_TLS_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let base = format!("http://{address}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    for attempt in 0..100 {
        if client.get(format!("{base}/healthz")).send().await.is_ok() {
            break;
        }
        assert!(
            attempt < 99 && child.try_wait().unwrap().is_none(),
            "restored controller failed to start"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let token = runtime::read_token(&controller).unwrap();
    // Restoring credentials/CA does not restore live observations. Supply new
    // lab evidence through the normal API before exercising the restored TLS
    // provider; the fixture still performs no native packet enforcement.
    let (_, mut fresh_evidence) = context();
    fresh_evidence[0].timestamp = runtime::now();
    let imported = client
        .post(format!("{base}/api/evidence"))
        .bearer_auth(&token)
        .json(&json!({"events":fresh_evidence}))
        .send()
        .await
        .unwrap();
    assert!(imported.status().is_success());
    let response = client
        .post(format!("{base}/api/ai/analyze"))
        .bearer_auth(token)
        .json(&json!({"provider_id":"local-ollama","auto_apply":false}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value: serde_json::Value = response.json().await.unwrap();
    let _ = child.start_kill();
    let _ = child.wait().await;
    server.graceful_shutdown(Some(std::time::Duration::from_secs(1)));
    assert!(
        status.is_success(),
        "restored private CA/credential inference failed: {value}"
    );
    assert_eq!(value["live_enforcement"], false);
    assert_eq!(
        std::fs::read(restored_ca).unwrap(),
        include_bytes!("ai_test_ca.pem")
    );
}

#[tokio::test]
async fn private_keys_are_not_forwarded_as_public_ca_material() {
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("mixed.pem");
    std::fs::write(
        &ca,
        [
            include_bytes!("ai_test_ca.pem").as_slice(),
            include_bytes!("ai_test_server.key").as_slice(),
        ]
        .concat(),
    )
    .unwrap();
    let mut provider = ProviderConfig::example();
    provider.ca_certificate = Some(ca.to_str().unwrap().into());
    let (policy, evidence) = context();
    let error = propose(&provider, &policy, &evidence).await.unwrap_err();
    assert_eq!(error, "provider CA must contain public certificates only");
}
