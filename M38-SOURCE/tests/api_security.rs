use aegis::{
    runtime::{self, Runtime},
    server::{self, AppState},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use std::sync::Arc;
use tower::ServiceExt;

fn setup() -> (tempfile::TempDir, axum::Router, String) {
    let d = tempfile::tempdir().unwrap();
    let rt = Runtime::open(d.path(), false, "/usr/sbin/nft".into()).unwrap();
    let token = runtime::read_token(d.path()).unwrap();
    let app = server::router(Arc::new(AppState::new(rt, &token)));
    (d, app, token)
}
#[tokio::test]
async fn all_sensitive_routes_require_authentication() {
    let (_d, app, _) = setup();
    for path in [
        "/api/status",
        "/api/policy",
        "/api/snapshot",
        "/api/firewall",
        "/api/audit",
        "/api/providers/catalog",
        "/api/auth/status",
        "/api/network",
    ] {
        let r = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
}
#[tokio::test]
async fn authenticated_status_reports_lab_truthfully() {
    let (_d, app, t) = setup();
    let r = app
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header("Authorization", format!("Bearer {t}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(r.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let j: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(j["execution_mode"], "lab");
    assert_eq!(j["live_enforcement"], false);
    assert!(j["startup"].is_null());
}
#[tokio::test]
async fn unauthorized_cross_origin_cannot_mutate() {
    let (_d, app, t) = setup();
    let r = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/autonomy/freeze")
                .header("Authorization", format!("Bearer {t}"))
                .header("Content-Type", "application/json")
                .header("Host", "127.0.0.1:8088")
                .header("Origin", "https://attacker.example")
                .body(Body::from(r#"{"frozen":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}
#[tokio::test]
async fn request_fields_are_strict_and_body_is_bounded() {
    let (_d, app, t) = setup();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/autonomy/freeze")
                .header("Authorization", format!("Bearer {t}"))
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"frozen":true,"command":"execute"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/autonomy/freeze")
                .header("Authorization", format!("Bearer {t}"))
                .header("Content-Type", "application/json")
                .body(Body::from("x".repeat(300 * 1024)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
#[tokio::test]
async fn ui_has_security_headers_and_no_embedded_secret() {
    let (_d, app, t) = setup();
    let r = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
    assert_eq!(r.headers()["cache-control"], "no-store");
    let b = axum::body::to_bytes(r.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(!String::from_utf8(b.to_vec()).unwrap().contains(&t));
}

async fn json_request(
    app: &axum::Router,
    path: &str,
    method: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("Content-Type", "application/json");
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let code = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (code, value)
}

#[tokio::test]
async fn default_admin_login_logout_and_legacy_api_token() {
    use serde_json::json;
    let (_directory, app, legacy) = setup();
    let (code, _) = json_request(
        &app,
        "/api/auth/login",
        "POST",
        None,
        json!({"username":"admin","password":"wrong"}),
    )
    .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, login) = json_request(
        &app,
        "/api/auth/login",
        "POST",
        None,
        json!({"username":"admin","password":"aegis"}),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(login["username"], "admin");
    assert_eq!(login["default_password"], true);
    assert!(login.get("password").is_none());
    let token = login["token"].as_str().unwrap();
    assert_eq!(token.len(), 64);
    let (code, status) = json_request(&app, "/api/status", "GET", Some(token), json!({})).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(status["authentication"]["default_password"], true);
    assert_eq!(
        json_request(&app, "/api/auth/logout", "POST", Some(token), json!({}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        json_request(&app, "/api/status", "GET", Some(token), json!({}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        json_request(&app, "/api/status", "GET", Some(&legacy), json!({}))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn password_change_fails_closed_when_audit_storage_is_unavailable() {
    use serde_json::json;
    let (directory, app, _) = setup();
    let (_, login) = json_request(
        &app,
        "/api/auth/login",
        "POST",
        None,
        json!({"username":"admin","password":"aegis"}),
    )
    .await;
    let session = login["token"].as_str().unwrap();
    let before = std::fs::read(directory.path().join("console-password.hash")).unwrap();
    let audit = directory.path().join("audit.jsonl");
    std::fs::rename(&audit, directory.path().join("audit.saved.jsonl")).unwrap();
    std::fs::create_dir(&audit).unwrap();
    let (code, response) = json_request(
        &app,
        "/api/auth/password",
        "POST",
        Some(session),
        json!({"current_password":"aegis","new_password":"must-not-be-applied-123"}),
    )
    .await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(response["error"]
        .as_str()
        .unwrap()
        .contains("audit storage"));
    assert_eq!(
        std::fs::read(directory.path().join("console-password.hash")).unwrap(),
        before
    );
    assert_eq!(
        json_request(&app, "/api/auth/status", "GET", Some(session), json!({}))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn password_change_revokes_sessions_and_survives_restart() {
    use serde_json::json;
    let (directory, app, legacy) = setup();
    let (_, login) = json_request(
        &app,
        "/api/auth/login",
        "POST",
        None,
        json!({"username":"admin","password":"aegis"}),
    )
    .await;
    let session = login["token"].as_str().unwrap();
    assert_eq!(
        json_request(
            &app,
            "/api/auth/password",
            "POST",
            Some(session),
            json!({"current_password":"incorrect","new_password":"new-test-password-123"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (code, result) = json_request(
        &app,
        "/api/auth/password",
        "POST",
        Some(session),
        json!({"current_password":"aegis","new_password":"new-test-password-123"}),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(result["sign_in_required"], true);
    assert_eq!(result["audit_recorded"], true);
    assert!(result["warning"].is_null());
    let audit = std::fs::read_to_string(directory.path().join("audit.jsonl")).unwrap();
    assert!(audit.contains("admin_password_change_requested"));
    assert!(audit.contains("admin_password_changed"));
    assert!(!audit.contains("new-test-password-123"));
    assert!(!audit.contains("incorrect"));
    assert_eq!(
        json_request(&app, "/api/status", "GET", Some(session), json!({}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        json_request(
            &app,
            "/api/auth/login",
            "POST",
            None,
            json!({"username":"admin","password":"aegis"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let hash = std::fs::read_to_string(directory.path().join("console-password.hash")).unwrap();
    assert!(hash.starts_with("$6$rounds=100000$"));
    assert!(!hash.contains("new-test-password"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(directory.path().join("console-password.hash"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    drop(app);
    let runtime = Runtime::open(directory.path(), false, "/usr/sbin/nft".into()).unwrap();
    let restarted = server::router(Arc::new(AppState::new(runtime, &legacy)));
    let (code, login) = json_request(
        &restarted,
        "/api/auth/login",
        "POST",
        None,
        json!({"username":"admin","password":"new-test-password-123"}),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(login["default_password"], false);
}

#[tokio::test]
async fn login_rejects_cross_origin_form_posts_unknown_fields_and_large_bodies() {
    use serde_json::json;
    let (_directory, app, _) = setup();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("Content-Type", "application/json")
                .header("Host", "127.0.0.1:8088")
                .header("Origin", "https://attacker.example")
                .body(Body::from(
                    json!({"username":"admin","password":"aegis"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("Content-Type", "text/plain")
                .body(Body::from(
                    "{\"username\":\"admin\",\"password\":\"aegis\"}",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        json_request(
            &app,
            "/api/auth/login",
            "POST",
            None,
            json!({"username":"admin","password":"aegis","command":"execute"})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        json_request(
            &app,
            "/api/auth/login",
            "POST",
            None,
            json!({"username":"admin","password":"x".repeat(3000)})
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn authentication_endpoint_enforces_attempt_limit() {
    use serde_json::json;
    let (_directory, app, _) = setup();
    for _ in 0..12 {
        assert_eq!(
            json_request(
                &app,
                "/api/auth/login",
                "POST",
                None,
                json!({"username":"admin","password":""})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        json_request(
            &app,
            "/api/auth/login",
            "POST",
            None,
            json!({"username":"admin","password":"aegis"})
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn provider_model_probe_rejects_unauthenticated_and_malformed_body() {
    let (_d, app, token) = setup();
    let unauth = app.clone().oneshot(Request::builder()
        .method("POST").uri("/api/providers/probe")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"credential":"do-not-echo"}"#)).unwrap()).await.unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let malformed = app.oneshot(Request::builder()
        .method("POST").uri("/api/providers/probe")
        .header("Authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"credential":"do-not-echo"}"#)).unwrap()).await.unwrap();
    assert!(malformed.status().is_client_error());
    let bytes = axum::body::to_bytes(malformed.into_body(), 4096).await.unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("do-not-echo"));
}
