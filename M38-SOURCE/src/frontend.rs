//! Network-facing management frontend. It owns no policy state, credentials or
//! kernel capability. Root-owned local IPC independently authenticates requests.
use crate::control::{Client, ControlRequest, Operation, PROTOCOL_VERSION};
use anyhow::{bail, Result};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

#[derive(Clone)]
struct WebState {
    client: Client,
    https: bool,
    gate: Arc<tokio::sync::Semaphore>,
}

async fn headers(request: Request, next: Next) -> Response {
    let mut r = next.run(request).await;
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    r
}
fn error(code: StatusCode, message: &str) -> Response {
    (code, Json(json!({"error":message}))).into_response()
}

pub fn router(client: Client, https: bool) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/app.js"),
                )
            }),
        )
        .route(
            "/quickstart.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/quickstart.js"),
                )
            }),
        )
        .route(
            "/sdwan-ui.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/sdwan-ui.js"),
                )
            }),
        )
        .route(
            "/security-ui.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/security-ui.js"),
                )
            }),
        )
        .route(
            "/service-flow.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/service-flow.js"),
                )
            }),
        )
        .route(
            "/behavior-ui.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/behavior-ui.js"),
                )
            }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../web/app.css"),
                )
            }),
        )
        .route("/healthz", get(forward))
        .route("/api/{*path}", any(forward))
        .layer(middleware::from_fn(headers))
        .with_state(Arc::new(WebState {
            client,
            https,
            gate: Arc::new(tokio::sync::Semaphore::new(16)),
        }))
}

async fn forward(State(s): State<Arc<WebState>>, request: Request) -> Response {
    if request.uri().query().is_some() {
        return error(
            StatusCode::BAD_REQUEST,
            "Query parameters are not supported",
        );
    }
    let Some(operation) = Operation::from_route(request.method().as_str(), request.uri().path())
    else {
        return error(StatusCode::NOT_FOUND, "Unknown management operation");
    };
    if !crate::origin::same_origin(&request, s.https) {
        return error(
            StatusCode::FORBIDDEN,
            "Cross-origin requests are not permitted",
        );
    }
    let credential = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_owned();
    if credential.len() > 128 {
        return error(
            StatusCode::UNAUTHORIZED,
            "Administrator authentication required",
        );
    }
    let client_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|v| v.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let is_get = request.method() == "GET";
    if !is_get
        && !request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|v| v.trim() == "application/json")
            })
    {
        return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "JSON is required");
    }
    let Ok(_permit) = s.gate.clone().try_acquire_owned() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Management request capacity reached",
        );
    };
    let max = operation.body_limit();
    let bytes = match axum::body::to_bytes(request.into_body(), max).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request exceeds operation limit",
            )
        }
    };
    let body: Value = if bytes.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) => return error(StatusCode::UNPROCESSABLE_ENTITY, "Invalid JSON request"),
        }
    };
    let message = ControlRequest {
        version: PROTOCOL_VERSION,
        credential,
        client_ip,
        operation,
        body,
    };
    match s.client.request(message).await {
        Ok(value) => {
            let status = StatusCode::from_u16(value.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut response = (status, Json(value.body)).into_response();
            if status == StatusCode::TOO_MANY_REQUESTS { response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60")); }
            response
        }
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE,"The local control service is unavailable; established firewall policy remains in the kernel"),
    }
}

/// Drop real, effective and saved IDs and all capabilities before loading TLS
/// or opening any network listener. Dedicated UID also excludes the AI worker.
#[cfg(target_os = "linux")]
pub fn drop_privileges(uid: u32, gid: u32) -> Result<()> {
    if uid == 0 || gid == 0 || uid == 65532 {
        bail!("web service requires its dedicated unprivileged identity");
    }
    unsafe {
        if libc::geteuid() == 0 {
            if libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(gid, gid, gid) != 0
                || libc::setresuid(uid, uid, uid) != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        if libc::geteuid() != uid || libc::getegid() != gid {
            bail!("web process identity does not match configured account");
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let status = std::fs::read_to_string("/proc/self/status")?;
    for field in ["CapEff:", "CapPrm:", "CapAmb:"] {
        let value = status
            .lines()
            .find(|l| l.starts_with(field))
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("invalid");
        if value.is_empty() || !value.bytes().all(|b| b == b'0') {
            bail!("web service retains capabilities");
        }
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub fn drop_privileges(_uid: u32, _gid: u32) -> Result<()> {
    bail!("appliance privilege separation requires Linux")
}

pub async fn serve(
    client: Client,
    listen: SocketAddr,
    tls: Option<(PathBuf, PathBuf)>,
    uid: u32,
    gid: u32,
) -> Result<()> {
    if tls.is_none() && !listen.ip().is_loopback() {
        bail!("non-loopback management requires TLS");
    }
    drop_privileges(uid, gid)?;
    let app = router(client, tls.is_some());
    if let Some((cert, key)) = tls {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
        let handle = axum_server::Handle::new();
        let shutdown = handle.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
        });
        axum_server::bind_rustls(listen, config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    } else {
        let listener = tokio::net::TcpListener::bind(listen).await?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}
