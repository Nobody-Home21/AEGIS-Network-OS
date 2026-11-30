//! Origin guards must run on both real routing paths. Frontend acceptance is
//! observed as a bounded 503 from an intentionally absent local control socket;
//! these tests do not claim an IPC exchange or require AF_UNIX availability.
use aegis::{
    control::Client,
    runtime::{self, Runtime},
    server::{self, AppState},
};
use axum::{
    body::Body,
    http::{Request, StatusCode, Version},
    Router,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn frontend(https: bool) -> (tempfile::TempDir, Router) {
    let directory = tempfile::tempdir().unwrap();
    let client = Client {
        socket: directory.path().join("intentionally-absent-control.socket"),
        expected_uid: 0,
    };
    (directory, aegis::frontend::router(client, https))
}

fn browser_request(uri: &str, origin: &str) -> axum::http::request::Builder {
    Request::builder()
        .version(Version::HTTP_2)
        .uri(uri)
        .header("origin", origin)
        .header("sec-fetch-site", "same-origin")
}

async fn value(response: axum::response::Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn frontend_http2_authority_without_host_passes_origin_guard() {
    let (_directory, app) = frontend(true);
    let response = app
        .oneshot(
            browser_request(
                "https://aegis.local:8443/api/auth/login",
                "https://aegis.local:8443",
            )
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"admin","password":"aegis"}"#))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(value(response).await["error"]
        .as_str()
        .unwrap()
        .contains("local control service"));
}

#[tokio::test]
async fn frontend_accepts_http1_and_equivalent_default_authorities() {
    let (_directory, app) = frontend(true);
    for (uri, host, origin) in [
        (
            "/api/status",
            "aegis.local:8443",
            "https://aegis.local:8443",
        ),
        (
            "https://aegis.local/api/status",
            "AEGIS.local:443",
            "https://aegis.local",
        ),
        (
            "https://[::1]/api/status",
            "[0:0:0:0:0:0:0:1]:443",
            "https://[::1]:443",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                browser_request(uri, origin)
                    .version(if uri.starts_with('/') {
                        Version::HTTP_11
                    } else {
                        Version::HTTP_2
                    })
                    .header("host", host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }
}

#[tokio::test]
async fn frontend_rejects_origin_conflicts_before_body_decoding_or_ipc() {
    let (_directory, app) = frontend(true);
    for (origin, host) in [
        ("https://attacker.example", None),
        ("http://aegis.local:8443", None),
        ("https://aegis.local:8444", None),
        ("null", None),
        ("https://aegis.local:8443/path", None),
        ("https://attacker.example", Some("attacker.example")),
    ] {
        let mut request = browser_request("https://aegis.local:8443/api/auth/login", origin)
            .method("POST")
            .header("content-type", "application/json");
        if let Some(host) = host {
            request = request.header("host", host);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from("invalid JSON")).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin}");
        assert_eq!(
            value(response).await["error"],
            "Cross-origin requests are not permitted"
        );
    }
}

#[tokio::test]
async fn frontend_fetch_metadata_and_forwarded_headers_cannot_authorize_a_request() {
    let (_directory, app) = frontend(true);
    for fetch_site in ["cross-site", "same-site"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header("host", "aegis.local:8443")
                    .header("sec-fetch-site", fetch_site)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let response = app
        .oneshot(
            browser_request(
                "https://aegis.local:8443/api/status",
                "https://attacker.example",
            )
            .header("forwarded", "host=attacker.example;proto=https")
            .header("x-forwarded-host", "attacker.example")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn frontend_transport_is_explicit_and_non_browser_access_stays_available() {
    for https in [false, true] {
        let (_directory, app) = frontend(https);
        let expected = if https { "https" } else { "http" };
        let wrong = if https { "http" } else { "https" };
        let response = app
            .clone()
            .oneshot(
                browser_request(
                    &format!("{expected}://aegis.local:8443/api/status"),
                    &format!("{expected}://aegis.local:8443"),
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response = app
            .clone()
            .oneshot(
                browser_request(
                    &format!("{wrong}://aegis.local:8443/api/status"),
                    &format!("{wrong}://aegis.local:8443"),
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test]
async fn server_tls_http2_login_mutation_and_logout_use_the_same_guard() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(directory.path(), false, "/usr/sbin/nft".into()).unwrap();
    let api_token = runtime::read_token(directory.path()).unwrap();
    let app = server::router(Arc::new(
        AppState::new(runtime.clone(), &api_token).with_https(true),
    ));
    let origin = "https://aegis.local:8443";
    let login = app
        .clone()
        .oneshot(
            browser_request("https://aegis.local:8443/api/auth/login", origin)
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"admin","password":"aegis"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let token = value(login).await["token"].as_str().unwrap().to_owned();
    let mutation = app
        .clone()
        .oneshot(
            browser_request("https://aegis.local:8443/api/autonomy/freeze", origin)
                .method("POST")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(json!({"frozen":true}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mutation.status(), StatusCode::OK);
    assert_eq!(runtime.status().unwrap()["frozen"], true);
    let before = runtime.snapshot().unwrap().generation;
    let blocked = app
        .clone()
        .oneshot(
            browser_request(
                "https://aegis.local:8443/api/autonomy/freeze",
                "http://aegis.local:8443",
            )
            .method("POST")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(json!({"frozen":false}).to_string()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    assert_eq!(runtime.snapshot().unwrap().generation, before);
    let logout = app
        .clone()
        .oneshot(
            browser_request("https://aegis.local:8443/api/auth/logout", origin)
                .method("POST")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::OK);
    let after = app
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn server_http_listener_refuses_https_origin_even_in_lab_mode() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(directory.path(), false, "/usr/sbin/nft".into()).unwrap();
    let api_token = runtime::read_token(directory.path()).unwrap();
    let app = server::router(Arc::new(
        AppState::new(runtime, &api_token).with_https(false),
    ));
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("host", "localhost:8088")
                .header("origin", "https://localhost:8088")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"admin","password":"aegis"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
