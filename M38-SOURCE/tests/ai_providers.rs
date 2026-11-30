//! These tests run genuine HTTP requests against bounded local mock providers.
//! They verify protocol and trust-boundary behavior, not model decision quality.
use aegis::ai::{
    available_providers, proposal_schema, propose, OpenAiTokenParameter, ProviderConfig,
    ProviderKind,
};
use aegis::policy::{Evidence, Policy};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn context() -> (Policy, Vec<Evidence>) {
    let policy = Policy::example();
    let evidence = vec![Evidence {
        id: "evidence-001".into(),
        timestamp: 1_800_000_000,
        source: "suricata-test".into(),
        kind: "alert".into(),
        src_ip: "192.168.50.25".into(),
        dst_ip: "203.0.113.9".into(),
        severity: 9,
        summary: "Synthetic protocol-test evidence; no real attack observed.".into(),
    }];
    (policy, evidence)
}

fn proposal(revision: u64) -> Value {
    json!({"id":"test-proposal","policy_revision":revision,"action":"block_destination",
        "target":"203.0.113.9","duration_seconds":60,"reason":"Test evidence supports a scoped temporary restriction",
        "evidence_ids":["evidence-001"],"zone":"lan"})
}

fn envelope(kind: &ProviderKind, content: &str) -> Value {
    match kind {
        ProviderKind::CopilotStudio => unreachable!("multi-request Direct Line exchange has its own fixtures"),
        ProviderKind::Ollama => {
            json!({"done":true,"done_reason":"stop","message":{"role":"assistant","content":content}})
        }
        ProviderKind::OpenAiCompatible => {
            json!({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":content}}]})
        }
        ProviderKind::Anthropic => {
            json!({"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":content}]})
        }
        ProviderKind::Gemini => {
            json!({"candidates":[{"finishReason":"STOP","content":{"role":"model","parts":[{"text":content}]}}]})
        }
    }
}

async fn mock(
    status: u16,
    body: String,
    extra: &str,
    delay_ms: u64,
) -> (String, oneshot::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let extra = extra.to_owned();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut expected = None;
        loop {
            let count = socket.read(&mut chunk).await.unwrap();
            if count == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..count]);
            assert!(request.len() < 300_000);
            if expected.is_none() {
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..end]).to_lowercase();
                    let size = headers
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("content-length: ")
                                .and_then(|n| n.parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    expected = Some(end + 4 + size);
                }
            }
            if expected.is_some_and(|size| request.len() >= size) {
                break;
            }
        }
        let _ = tx.send(String::from_utf8(request).unwrap());
        if delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        let response = format!("HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len());
        let _ = socket.write_all(response.as_bytes()).await;
    });
    (format!("http://{address}"), rx)
}

fn local_config(kind: ProviderKind, url: String) -> ProviderConfig {
    let mut config = ProviderConfig::example();
    config.kind = kind;
    config.base_url = url;
    config.model = "test-model".into();
    config
}

#[test]
fn provider_configuration_has_no_serialized_secret() {
    let mut c = ProviderConfig::example();
    c.api_key_env = Some("AEGIS_TEST_SECRET_REF".into());
    let value = serde_json::to_string(&c).unwrap();
    assert!(value.contains("AEGIS_TEST_SECRET_REF"));
    assert!(!value.contains("api_key\""));
    c.validate().unwrap();
    let unknown = value.trim_end_matches('}').to_owned() + ",\"api_key\":\"secret\"}";
    assert!(serde_json::from_str::<ProviderConfig>(&unknown).is_err());
}

#[test]
fn endpoint_validation_rejects_unsafe_transports_and_url_credentials() {
    for url in [
        "http://8.8.8.8",
        "http://169.254.169.254",
        "http://0.0.0.0",
        "http://[::]",
        "http://[fe80::1]",
        "http://[::ffff:8.8.8.8]",
        "ftp://127.0.0.1",
        "file:///tmp/model",
        "https://user:password@model.example",
        "https://model.example?key=secret",
        "https://model.example#fragment",
    ] {
        let mut c = ProviderConfig::example();
        c.base_url = url.into();
        assert!(c.validate().is_err(), "accepted {url}");
    }
    for url in [
        "http://127.0.0.1:11434",
        "http://10.2.3.4:8080",
        "http://192.168.1.2",
        "http://[::1]:8080",
        "http://[fd00::20]:8080",
        "https://models.example.internal/v1",
    ] {
        let mut c = ProviderConfig::example();
        c.base_url = url.into();
        c.validate().unwrap();
    }
    let mut c = ProviderConfig::example();
    c.allow_insecure_http = false;
    assert!(c.validate().unwrap_err().contains("explicit"));
}

#[test]
fn configuration_bounds_and_native_key_requirements_are_enforced() {
    for env in [
        "PATH",
        "LD_PRELOAD",
        "DYLD_LIBRARY_PATH",
        "SSLKEYLOGFILE",
        "HTTP_PROXY",
    ] {
        let mut candidate = ProviderConfig::example();
        candidate.api_key_env = Some(env.into());
        assert!(
            candidate.validate().is_err(),
            "accepted process-control env {env}"
        );
    }
    let mut c = ProviderConfig::example();
    c.timeout_seconds = 121;
    assert!(c.validate().is_err());
    c.timeout_seconds = 30;
    c.max_response_bytes = usize::MAX;
    assert!(c.validate().is_err());
    c.max_response_bytes = 65536;
    c.max_evidence_items = 0;
    assert!(c.validate().is_err());
    c.max_evidence_items = 64;
    c.api_key_env = Some("key\nheader".into());
    assert!(c.validate().is_err());
    c.api_key_env = None;
    c.kind = ProviderKind::Anthropic;
    assert!(c.validate().is_err());
    c.api_key_env = Some("AEGIS_KEY".into());
    c.ca_certificate = Some("relative.pem".into());
    assert!(c.validate().is_err());
    c.ca_certificate = None;
    c.kind = ProviderKind::Gemini;
    c.model = "name/path".into();
    assert!(c.validate().is_err());
}

#[test]
fn capability_catalog_marks_unimplemented_bedrock_and_schema_has_abstention() {
    assert!(available_providers()
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["kind"] == "bedrock" && entry["status"] == "not implemented"));
    let schema = proposal_schema();
    assert_eq!(schema["additionalProperties"], false);
    assert!(schema["properties"]["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "abstain"));
    assert_eq!(schema["required"].as_array().unwrap().len(), 8);
}

#[tokio::test]
async fn ollama_uses_native_nonstreaming_schema_and_returns_proposal() {
    let (policy, evidence) = context();
    let (url, request) = mock(
        200,
        envelope(
            &ProviderKind::Ollama,
            &proposal(policy.revision).to_string(),
        )
        .to_string(),
        "",
        0,
    )
    .await;
    let config = local_config(ProviderKind::Ollama, url);
    let result = propose(&config, &policy, &evidence).await.unwrap();
    assert_eq!(result.target, "203.0.113.9");
    let request = request.await.unwrap();
    assert!(request.starts_with("POST /api/chat "));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["stream"], false);
    assert_eq!(body["format"]["additionalProperties"], false);
    assert_eq!(body["options"]["num_predict"], 2048);
    assert!(body["messages"][1]["content"]
        .as_str()
        .unwrap()
        .contains("untrusted_evidence"));
}

#[tokio::test]
async fn openai_compatible_preserves_prefix_token_parameter_and_secret_header() {
    let (policy, evidence) = context();
    let (url, request) = mock(
        200,
        envelope(
            &ProviderKind::OpenAiCompatible,
            &proposal(policy.revision).to_string(),
        )
        .to_string(),
        "",
        0,
    )
    .await;
    let mut config = local_config(ProviderKind::OpenAiCompatible, format!("{url}/v1/"));
    config.openai_token_parameter = OpenAiTokenParameter::MaxCompletionTokens;
    config.api_key_env = Some("AEGIS_PROTOCOL_TEST_OPENAI".into());
    std::env::set_var("AEGIS_PROTOCOL_TEST_OPENAI", "protocol-test-secret");
    propose(&config, &policy, &evidence).await.unwrap();
    std::env::remove_var("AEGIS_PROTOCOL_TEST_OPENAI");
    let request = request.await.unwrap();
    assert!(request.starts_with("POST /v1/chat/completions "));
    assert!(request
        .to_lowercase()
        .contains("authorization: bearer protocol-test-secret"));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["max_completion_tokens"], 2048);
    assert!(body.get("max_tokens").is_none());
    assert_eq!(body["response_format"]["json_schema"]["strict"], true);
}

#[tokio::test]
async fn anthropic_native_messages_uses_correct_headers_and_schema() {
    let (policy, evidence) = context();
    let (url, request) = mock(
        200,
        envelope(
            &ProviderKind::Anthropic,
            &proposal(policy.revision).to_string(),
        )
        .to_string(),
        "",
        0,
    )
    .await;
    let mut config = local_config(ProviderKind::Anthropic, format!("{url}/v1"));
    config.api_key_env = Some("AEGIS_PROTOCOL_TEST_ANTHROPIC".into());
    std::env::set_var("AEGIS_PROTOCOL_TEST_ANTHROPIC", "test-anthropic-secret");
    propose(&config, &policy, &evidence).await.unwrap();
    std::env::remove_var("AEGIS_PROTOCOL_TEST_ANTHROPIC");
    let request = request.await.unwrap();
    assert!(request.starts_with("POST /v1/messages "));
    assert!(request
        .to_lowercase()
        .contains("anthropic-version: 2023-06-01"));
    assert!(request
        .to_lowercase()
        .contains("x-api-key: test-anthropic-secret"));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["output_config"]["format"]["type"], "json_schema");
    assert!(body["system"].as_str().unwrap().contains("untrusted data"));
}

#[tokio::test]
async fn gemini_native_generate_content_uses_header_key_without_url_secret() {
    let (policy, evidence) = context();
    let (url, request) = mock(
        200,
        envelope(
            &ProviderKind::Gemini,
            &proposal(policy.revision).to_string(),
        )
        .to_string(),
        "",
        0,
    )
    .await;
    let mut config = local_config(ProviderKind::Gemini, format!("{url}/v1beta"));
    config.api_key_env = Some("AEGIS_PROTOCOL_TEST_GEMINI".into());
    std::env::set_var("AEGIS_PROTOCOL_TEST_GEMINI", "test-google-secret");
    propose(&config, &policy, &evidence).await.unwrap();
    std::env::remove_var("AEGIS_PROTOCOL_TEST_GEMINI");
    let request = request.await.unwrap();
    assert!(request.starts_with("POST /v1beta/models/test-model:generateContent "));
    assert!(!request
        .lines()
        .next()
        .unwrap()
        .contains("test-google-secret"));
    assert!(request
        .to_lowercase()
        .contains("x-goog-api-key: test-google-secret"));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(
        body["generationConfig"]["responseMimeType"],
        "application/json"
    );
    assert_eq!(
        body["generationConfig"]["responseJsonSchema"]["additionalProperties"],
        false
    );
}

#[tokio::test]
async fn all_adapters_reject_truncation_and_ambiguous_multiple_outputs() {
    let (policy, evidence) = context();
    let content = proposal(policy.revision).to_string();
    let mut cases = Vec::new();
    let mut v = envelope(&ProviderKind::Ollama, &content);
    v["done"] = json!(false);
    cases.push((ProviderKind::Ollama, v));
    let mut v = envelope(&ProviderKind::Ollama, &content);
    v["done_reason"] = json!("length");
    cases.push((ProviderKind::Ollama, v));
    let mut v = envelope(&ProviderKind::OpenAiCompatible, &content);
    v["choices"][0]["finish_reason"] = json!("length");
    cases.push((ProviderKind::OpenAiCompatible, v));
    let mut v = envelope(&ProviderKind::OpenAiCompatible, &content);
    let extra = v["choices"][0].clone();
    v["choices"].as_array_mut().unwrap().push(extra);
    cases.push((ProviderKind::OpenAiCompatible, v));
    let mut v = envelope(&ProviderKind::Anthropic, &content);
    v["stop_reason"] = json!("max_tokens");
    cases.push((ProviderKind::Anthropic, v));
    let mut v = envelope(&ProviderKind::Anthropic, &content);
    v["content"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"tool_use","name":"shell"}));
    cases.push((ProviderKind::Anthropic, v));
    let mut v = envelope(&ProviderKind::Gemini, &content);
    v["candidates"][0]["finishReason"] = json!("MAX_TOKENS");
    cases.push((ProviderKind::Gemini, v));
    for (kind, value) in cases {
        let (url, _) = mock(200, value.to_string(), "", 0).await;
        let mut config = local_config(kind, url);
        if matches!(config.kind, ProviderKind::Anthropic | ProviderKind::Gemini) {
            config.api_key_env = Some("AEGIS_PROTOCOL_TEST_TRUNCATION".into());
            std::env::set_var("AEGIS_PROTOCOL_TEST_TRUNCATION", "unused-test-key");
        }
        assert!(propose(&config, &policy, &evidence)
            .await
            .unwrap_err()
            .contains("incomplete"));
    }
    std::env::remove_var("AEGIS_PROTOCOL_TEST_TRUNCATION");
}

#[tokio::test]
async fn provider_error_bodies_and_credentials_are_never_returned() {
    let (policy, evidence) = context();
    let (url, _) = mock(
        429,
        "{\"error\":\"secret-echo-and-sensitive-evidence\"}".into(),
        "",
        0,
    )
    .await;
    let config = local_config(ProviderKind::Ollama, url);
    let error = propose(&config, &policy, &evidence).await.unwrap_err();
    assert!(error.contains("429"));
    assert!(!error.contains("secret-echo"));
    assert!(!error.contains("127.0.0.1"));
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (policy, evidence) = context();
    let (url, _) = mock(
        302,
        "{}".into(),
        "Location: http://169.254.169.254/latest/meta-data/\r\n",
        0,
    )
    .await;
    let config = local_config(ProviderKind::Ollama, url);
    assert!(propose(&config, &policy, &evidence)
        .await
        .unwrap_err()
        .contains("HTTP 302"));
}

#[tokio::test]
async fn output_size_and_deadline_limits_reject_before_acceptance() {
    let (policy, evidence) = context();
    let (url, _) = mock(200, "x".repeat(2048), "", 0).await;
    let mut config = local_config(ProviderKind::Ollama, url);
    config.max_response_bytes = 1024;
    assert!(propose(&config, &policy, &evidence)
        .await
        .unwrap_err()
        .contains("byte budget"));
    let (url, _) = mock(200, "{}".into(), "", 1600).await;
    config.base_url = url;
    config.timeout_seconds = 1;
    let error = propose(&config, &policy, &evidence).await.unwrap_err();
    assert!(error.contains("deadline") || error.contains("transport"));
}

#[tokio::test]
async fn strict_proposal_parsing_rejects_unknown_duplicate_or_unfounded_data() {
    let (policy, evidence) = context();
    let good = proposal(policy.revision);
    let mut unknown = good.clone();
    unknown["shell_command"] = json!("arbitrary command");
    let mut stale = good.clone();
    stale["policy_revision"] = json!(policy.revision + 1);
    let mut phantom = good.clone();
    phantom["evidence_ids"] = json!(["invented-id"]);
    let mut cidr = good.clone();
    cidr["target"] = json!("0.0.0.0/0");
    let mut abstain = good.clone();
    abstain["action"] = json!("abstain");
    let duplicate =
        good.to_string().trim_end_matches('}').to_owned() + ",\"action\":\"block_host\"}";
    let bodies = [
        unknown.to_string(),
        stale.to_string(),
        phantom.to_string(),
        cidr.to_string(),
        abstain.to_string(),
        duplicate,
        format!("```json\n{good}\n```"),
        format!("{good}{good}"),
    ];
    for content in bodies {
        let (url, _) = mock(
            200,
            envelope(&ProviderKind::Ollama, &content).to_string(),
            "",
            0,
        )
        .await;
        let config = local_config(ProviderKind::Ollama, url);
        assert!(
            propose(&config, &policy, &evidence).await.is_err(),
            "accepted {content}"
        );
    }
}

#[tokio::test]
async fn explicit_abstention_has_a_clock_and_rejects_contradictory_fields() {
    let (policy, evidence) = context();
    let valid = json!({"id":"abstain-test","policy_revision":policy.revision,"action":"abstain",
        "target":"","duration_seconds":0,"reason":"Insufficient corroboration","evidence_ids":[],"zone":""});
    let (url, request) = mock(
        200,
        envelope(&ProviderKind::Ollama, &valid.to_string()).to_string(),
        "",
        0,
    )
    .await;
    let config = local_config(ProviderKind::Ollama, url);
    let before = aegis::runtime::now();
    assert_eq!(
        propose(&config, &policy, &evidence).await.unwrap_err(),
        "provider abstained; no action proposed"
    );
    let sent = request.await.unwrap();
    let payload: Value = serde_json::from_str(sent.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let context: Value =
        serde_json::from_str(payload["messages"][1]["content"].as_str().unwrap()).unwrap();
    let clock = context["analysis_time"].as_u64().unwrap();
    assert!(clock >= before && clock <= aegis::runtime::now());
    for (field, value) in [
        ("target", json!("203.0.113.9")),
        ("duration_seconds", json!(1)),
        ("evidence_ids", json!(["evidence-001"])),
        ("zone", json!("lan")),
        ("policy_revision", json!(policy.revision + 1)),
        ("id", json!("bad id")),
        ("reason", json!("line\nbreak")),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        let (url, _) = mock(
            200,
            envelope(&ProviderKind::Ollama, &invalid.to_string()).to_string(),
            "",
            0,
        )
        .await;
        let error = propose(&local_config(ProviderKind::Ollama, url), &policy, &evidence)
            .await
            .unwrap_err();
        assert!(error.contains("model abstention"), "{field}: {error}");
    }
}

#[tokio::test]
async fn evidence_limits_reject_without_any_provider_request() {
    let (policy, mut evidence) = context();
    let config = ProviderConfig::example();
    assert!(propose(&config, &policy, &[])
        .await
        .unwrap_err()
        .contains("evidence count"));
    evidence[0].summary = "x".repeat(4097);
    assert!(propose(&config, &policy, &evidence)
        .await
        .unwrap_err()
        .contains("input bounds"));
}

#[tokio::test]
async fn older_endpoint_can_disable_server_schema_without_disabling_local_validation() {
    let (policy, evidence) = context();
    let (url, request) = mock(
        200,
        envelope(&ProviderKind::OpenAiCompatible, "not-json").to_string(),
        "",
        0,
    )
    .await;
    let mut config = local_config(ProviderKind::OpenAiCompatible, url);
    config.structured_output = false;
    assert!(propose(&config, &policy, &evidence)
        .await
        .unwrap_err()
        .contains("strict proposal"));
    let request = request.await.unwrap();
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert!(body.get("response_format").is_none());
}
