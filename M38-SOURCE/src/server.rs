use crate::{
    ai::ProviderConfig,
    auth::{AuthError, AuthService},
    network::NetworkConfig,
    policy::{Evidence, Policy, Proposal},
    runtime::{self, Runtime},
    storage,
    telemetry::EveTail,
};
use anyhow::{bail, Result};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

#[derive(Clone)]
pub struct AppState {
    pub runtime: Runtime,
    pub assessment: crate::assessment::Assessment,
    token_digest: [u8; 32],
    auth: AuthService,
    https: bool,
    monitor: Arc<crate::dashboard::Monitor>,
    geo_import_gate: Arc<tokio::sync::Semaphore>,
}
impl AppState {
    pub fn new(runtime: Runtime, token: &str) -> Self {
        use sha2::Digest;
        Self {
            assessment: crate::assessment::Assessment::new(runtime.directory()),
            auth: AuthService::new(runtime.directory(), runtime.is_live()),
            https: runtime.is_live(),
            monitor: Arc::new(crate::dashboard::Monitor::default()),
            geo_import_gate: Arc::new(tokio::sync::Semaphore::new(1)),
            runtime,
            token_digest: sha2::Sha256::digest(token.as_bytes()).into(),
        }
    }

    /// Network listeners must bind origin checks to their actual transport,
    /// independently of whether firewall enforcement is live or simulated.
    pub fn with_https(mut self, https: bool) -> Self {
        self.https = https;
        self
    }
}

#[derive(Debug)]
pub struct ApiError(pub String);
impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self(e.to_string())
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error":self.0})),
        )
            .into_response()
    }
}
type ApiResult = std::result::Result<Json<Value>, ApiError>;

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Invalid => StatusCode::UNAUTHORIZED,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Busy | Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::InvalidPassword => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Conflict => StatusCode::CONFLICT,
        };
        let mut response = (status, Json(json!({"error":self.message()}))).into_response();
        if matches!(self, Self::RateLimited) {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
        response
    }
}

fn same_origin(s: &AppState, request: &Request) -> bool {
    crate::origin::same_origin(request, s.https)
}

fn bearer(request: &Request) -> &str {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
}

async fn authenticate(State(s): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    use sha2::Digest;
    let token = bearer(&request);
    let got: [u8; 32] = sha2::Sha256::digest(token.as_bytes()).into();
    let equal = got
        .iter()
        .zip(s.token_digest)
        .fold(0u8, |acc, (a, b)| acc | (*a ^ b))
        == 0;
    if token.len() != 64 || (!equal && !s.auth.authenticate(token)) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"Administrator authentication required"})),
        )
            .into_response();
    }
    if !same_origin(&s, &request) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"Cross-origin requests are not permitted"})),
        )
            .into_response();
    }
    next.run(request).await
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
    h.insert("content-security-policy",HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    r
}

pub fn router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/auth/status", get(auth_status))
        .route("/auth/logout", post(logout))
        .route(
            "/auth/password",
            post(change_password).layer(DefaultBodyLimit::max(2048)),
        )
        .route("/status", get(status))
        .route("/dashboard", get(dashboard_get))
        .route("/system/installation", get(installation_get))
        .route("/system/power", post(system_power).layer(DefaultBodyLimit::max(1024)))
        .route("/services", get(services_get).put(services_put))
        .route("/extensions", get(extensions_get))
        .route("/geo", get(geo_get).put(geo_put))
        .route("/geo/import", post(geo_import))
        .route("/geo/delete", post(geo_delete))
        .route("/qos", get(qos_get).put(qos_put))
        .route("/utm", get(utm_get).put(utm_put))
        .route("/utm/ca", get(utm_ca_get))
        .route("/utm/ca/generate", post(utm_ca_generate))
        .route("/utm/ca/import", post(utm_ca_import))
        .route("/utm/signatures/update", post(utm_signatures_update))
        .route("/advanced", get(advanced_get).put(advanced_put))
        .route("/advanced/secret", post(advanced_secret))
        .route("/ssh", get(ssh_get).put(ssh_put))
        .route("/inspection", put(inspection_put))
        .route("/qualification", get(qualification_status))
        .route("/qualification/corpus", get(qualification_corpus))
        .route("/qualification/replay", post(qualification_replay))
        .route("/qualification/run", post(qualification_run))
        .route("/qualification/cancel", post(qualification_cancel))
        .route("/network/offloads/inspect", post(offload_inspect))
        .route("/network/offloads/apply", post(offload_apply))
        .route("/network", get(network_get).put(network_put))
        .route("/network/dhcp-client/action", post(dhcp_client_action).layer(DefaultBodyLimit::max(1024)))
        .route("/network/confirm", post(network_confirm))
        .route("/network/rollback", post(network_rollback))
        .route("/snapshot", get(snapshot))
        .route("/policy", get(policy_get).put(policy_put))
        .route("/policy/confirm", post(confirm))
        .route("/firewall", get(firewall))
        .route("/connections", get(connections))
        .route("/evidence", post(evidence))
        .route("/proposals", post(proposal))
        .route("/actions/{id}/activate", post(activate))
        .route("/actions/{id}/withdraw", post(withdraw))
        .route("/actions/{id}/feedback", post(feedback))
        .route("/autonomy/freeze", post(freeze))
        .route("/providers", put(providers))
        .route("/providers/catalog", get(provider_catalog))
        .route("/providers/probe", post(provider_probe).layer(DefaultBodyLimit::max(16*1024)))
        .route(
            "/providers/credentials",
            get(provider_credentials).put(store_provider_credential),
        )
        .route(
            "/providers/credentials/remove",
            post(remove_provider_credential),
        )
        .route("/ai/analyze", post(analyze))
        .route("/audit", get(audit))
        .route("/detection", get(detection_status))
        .route("/detection/sources", put(detection_sources))
        .route(
            "/detection/stage",
            post(detection_stage).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/detection/activate", post(detection_activate))
        .route("/detection/rollback", post(detection_rollback))
        .route("/detection/fetch", post(detection_fetch))
        .route("/detection/sensor", post(detection_sensor))
        .route("/updates", get(updates_status))
        .route("/updates/upload", post(update_upload))
        .route(
            "/updates/chunk",
            post(update_chunk).layer(DefaultBodyLimit::max(600 * 1024)),
        )
        .route("/updates/download", post(update_download))
        .route("/updates/delete", post(update_delete))
        .route("/updates/stage", post(update_stage))
        .route("/updates/arm", post(update_arm))
        .route("/updates/cancel", post(update_cancel))
        .route("/backup/vault", get(backup_vault_list))
        .route("/backup/vault/save", post(backup_vault_save).layer(DefaultBodyLimit::max(2048)))
        .route("/backup/vault/download", post(backup_vault_download).layer(DefaultBodyLimit::max(1024)))
        .route("/backup/vault/delete", post(backup_vault_delete).layer(DefaultBodyLimit::max(1024)))
        .route(
            "/backup/export",
            post(backup_export).layer(DefaultBodyLimit::max(2048)),
        )
        .route(
            "/backup/inspect",
            post(backup_inspect).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/backup/restore",
            post(backup_restore).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/backup/commit", post(backup_commit))
        .route("/backup/cancel", post(backup_cancel))
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate));
    Router::new()
        .route("/api/auth/login", post(login))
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
            "/behavior-ui.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/behavior-ui.js"),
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
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../web/app.css"),
                )
            }),
        )
        .route(
            "/healthz",
            get(|| async {
                Json(json!({"service":"aegis","status":"running","version":crate::VERSION}))
            }),
        )
        .nest("/api", api)
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn(headers))
        .with_state(state)
}

async fn status(State(s): State<Arc<AppState>>) -> ApiResult {
    let mut value = s.runtime.status()?;
    value["authentication"] = serde_json::to_value(s.auth.status()).map_err(anyhow::Error::from)?;
    Ok(Json(value))
}

async fn dashboard_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let value = tokio::task::spawn_blocking(move || {
        let mut value = s
            .monitor
            .snapshot(s.runtime.directory(), s.runtime.is_live());
        value["installation"] =
            crate::appliance_status::snapshot(s.runtime.is_live(), s.runtime.directory());
        value
    })
    .await
    .map_err(|_| ApiError("Dashboard observation did not complete".into()))?;
    Ok(Json(value))
}
async fn installation_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let value = tokio::task::spawn_blocking(move || {
        crate::appliance_status::snapshot(s.runtime.is_live(), s.runtime.directory())
    })
    .await
    .map_err(|_| ApiError("Installation observation did not complete".into()))?;
    Ok(Json(value))
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Clone, Copy)]
enum PowerAction {
    Reboot,
    Shutdown,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PowerRequest {
    action: PowerAction,
    confirmation: String,
}
async fn system_power(State(s): State<Arc<AppState>>, Json(v): Json<PowerRequest>) -> ApiResult {
    admin_task(s, "administrator_system_power_requested", move |s| {
        // Never power down a developer workstation or a controller started in
        // a lab. The independent root monitor proves appliance identity again.
        if !s.runtime.is_live() {
            bail!("system power operations require the dedicated live appliance");
        }
        let (phrase, operation) = match v.action {
            PowerAction::Reboot => ("REBOOT AEGIS", crate::maintenance::SystemOperation::Reboot {}),
            PowerAction::Shutdown => ("SHUTDOWN AEGIS", crate::maintenance::SystemOperation::Shutdown {}),
        };
        if v.confirmation != phrase {
            bail!("exact system power confirmation is required");
        }
        if s.runtime.snapshot()?.pending_policy.is_some() {
            bail!("confirm or revert the pending policy before powering down");
        }
        // Avoid interrupting the separately owned installation, update, or
        // configuration restore lifecycles. Do not trust browser-supplied phase.
        if !update_manager(s)?.status()?["pending"].is_null() {
            bail!("complete the signed image update before powering down");
        }
        let restore = crate::backup::restore_status(s.runtime.directory())?;
        if restore["pending"] == true {
            bail!("complete or cancel the pending configuration restore first");
        }
        crate::maintenance::queue(operation)?;
        Ok(json!({"queued":true,"action":match v.action {PowerAction::Reboot=>"reboot",PowerAction::Shutdown=>"shutdown"},"notice":"The privileged appliance monitor will run the operation after its safety delay; disconnect is not a success receipt."}))
    }).await
}

async fn extensions_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            crate::extensions::status(rt.directory(), &rt.snapshot()?.policy, rt.is_live())
        })
        .await
        .map_err(|_| ApiError("Extension observation failed".into()))??,
    ))
}
async fn geo_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            crate::extensions::geo_status(rt.directory(), &rt.snapshot()?.policy, rt.is_live())
        })
        .await
        .map_err(|_| ApiError("Geo observation failed".into()))??,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoImport {
    upload_id: String,
    #[serde(default)]
    family: Option<crate::geo::GeoFamily>,
}
async fn geo_import(State(s): State<Arc<AppState>>, Json(v): Json<GeoImport>) -> ApiResult {
    let permit = s.geo_import_gate.clone().try_acquire_owned()
        .map_err(|_| ApiError("Another Geo import is running".into()))?;
    let summary = {
        let state = s.clone();
        let id = v.upload_id.clone();
        tokio::task::spawn_blocking(move || -> Result<_> {
            state.runtime.administrative("geo_import_requested", || Ok(()))?;
            let file = update_manager(&state)?.with_completed_upload(&id,
                crate::geo::MAX_UPLOAD_BYTES as u64, |f| Ok(f.try_clone()?))?;
            Ok((crate::geo::parse_csv_reader(file, v.family)?.summary, permit))
        }).await.map_err(|_| ApiError("Geo validation did not complete".into()))??
    };
    admin_task(s, "geo_import_publication_requested", move |s| {
        let (summary, _permit) = summary;
        let manager = update_manager(s)?;
        let result = manager.with_completed_upload(&v.upload_id, crate::geo::MAX_UPLOAD_BYTES as u64,
            |file| crate::geo::publish_validated_csv(s.runtime.directory(), file, summary))?;
        manager.delete_upload(&v.upload_id)?;
        Ok(json!({"database":result,"activated":false}))
    }).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoDelete {
    sha256: String,
    expected_revision: u64,
}
async fn geo_delete(State(s): State<Arc<AppState>>, Json(v): Json<GeoDelete>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || rt.delete_geo_database(&v.sha256, v.expected_revision))
            .await
            .map_err(|_| ApiError("Country database removal did not complete".into()))??,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigInput<T> {
    expected_revision: u64,
    config: T,
}
async fn geo_put(
    State(s): State<Arc<AppState>>,
    Json(v): Json<ConfigInput<crate::geo::GeoConfig>>,
) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            let mut p = rt.snapshot()?.policy;
            p.geo = v.config;
            rt.replace_policy(p, v.expected_revision)
        })
        .await
        .map_err(|_| ApiError("Geo policy transaction failed".into()))??,
    ))
}
async fn qos_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            let p = rt.snapshot()?.policy;
            crate::qos::status(&p.qos, &crate::extensions::interfaces(&p), rt.is_live())
        })
        .await
        .map_err(|_| ApiError("QoS observation failed".into()))??,
    ))
}
async fn qos_put(
    State(s): State<Arc<AppState>>,
    Json(v): Json<ConfigInput<crate::qos::QosConfig>>,
) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            let mut p = rt.snapshot()?.policy;
            p.qos = v.config;
            rt.replace_policy(p, v.expected_revision)
        })
        .await
        .map_err(|_| ApiError("QoS transaction failed".into()))??,
    ))
}
async fn utm_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(tokio::task::spawn_blocking(move||->Result<Value>{let p=rt.snapshot()?.policy;let paths=crate::extensions::utm_paths(rt.directory(),rt.is_live());Ok(json!({"config":p.utm,"coverage":crate::extensions::protection_coverage(&p),"status":crate::utm::status(&p.utm,&paths,rt.is_live()),"ca":crate::utm::ca_status(&crate::extensions::utm_authority(rt.directory())),"signature_update": storage::read_bounded(&rt.directory().join("utm-signature-job.json"),16384).ok().and_then(|b|serde_json::from_slice::<Value>(&b).ok()),"recent_scans":crate::content_scan::evidence_tail(&paths,64).unwrap_or_default()}))}).await.map_err(|_|ApiError("UTM observation failed".into()))??))
}
async fn utm_put(
    State(s): State<Arc<AppState>>,
    Json(v): Json<ConfigInput<crate::utm::UtmConfig>>,
) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            let mut p = rt.snapshot()?.policy;
            p.utm = v.config;
            rt.replace_policy(p, v.expected_revision)
        })
        .await
        .map_err(|_| ApiError("UTM transaction failed".into()))??,
    ))
}
async fn utm_ca_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let paths = crate::extensions::utm_authority(s.runtime.directory());
    let status = crate::utm::ca_status(&paths);
    let certificate = crate::utm::read_regular(&paths.ca_cert(), crate::utm::MAX_CA_BYTES as u64)
        .ok()
        .and_then(|v| String::from_utf8(v).ok());
    Ok(Json(json!({"status":status,"certificate_pem":certificate})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaGenerate {
    #[serde(default)]
    validity_days: Option<u16>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaImport {
    certificate_pem: String,
    private_key_pem: String,
}
async fn utm_ca_generate(State(s): State<Arc<AppState>>, Json(v): Json<CaGenerate>) -> ApiResult {
    let enabled = s.runtime.snapshot()?.policy.utm.enabled;
    if enabled {
        return Err(ApiError(
            "Disable UTM and confirm before rotating its inspection CA".into(),
        ));
    }
    admin_task_with_policy(s, "utm_ca_generation_requested", move |s, policy| {
        if policy.utm.enabled {
            anyhow::bail!("Disable UTM and confirm before rotating its inspection CA");
        }
        let validity_days = crate::utm::ca_generation_days(&policy.utm.proxy.tls, v.validity_days)?;
        crate::utm::generate_ca(
            &crate::extensions::utm_authority(s.runtime.directory()),
            validity_days,
        )
    })
    .await
}
async fn utm_ca_import(State(s): State<Arc<AppState>>, Json(v): Json<CaImport>) -> ApiResult {
    if s.runtime.snapshot()?.policy.utm.enabled {
        return Err(ApiError(
            "Disable UTM and confirm before rotating its inspection CA".into(),
        ));
    }
    admin_task(s, "utm_ca_import_requested", move |s| {
        crate::utm::import_ca(
            &crate::extensions::utm_authority(s.runtime.directory()),
            v.certificate_pem.as_bytes(),
            v.private_key_pem.as_bytes(),
        )
    })
    .await
}
static SIGNATURE_UPDATE_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
async fn utm_signatures_update(State(s): State<Arc<AppState>>) -> ApiResult {
    if !s.runtime.is_live() {
        return Err(ApiError(
            "Signature downloads run on the dedicated appliance".into(),
        ));
    }
    let config = s.runtime.snapshot()?.policy.utm;
    s.runtime
        .administrative("utm_signature_update_requested", || {
            SIGNATURE_UPDATE_ACTIVE
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .map_err(|_| anyhow::anyhow!("a signature update is already running"))?;
            Ok(())
        })?;
    let paths = crate::extensions::utm_paths(s.runtime.directory(), true);
    let receipt = s.runtime.directory().join("utm-signature-job.json");
    if let Err(e) = storage::atomic_json(
        &receipt,
        &json!({"state":"running","started_at":runtime::now()}),
    ) {
        SIGNATURE_UPDATE_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
        return Err(e.into());
    }
    tokio::task::spawn_blocking(move || {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                SIGNATURE_UPDATE_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _reset = Reset;
        let result = crate::utm::update_signatures(&config, &paths);
        let outcome = match result {
            Ok(value) => {
                let completed = value
                    .get("completed")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let state = if completed {
                    "complete"
                } else if value.get("state").and_then(Value::as_str) == Some("busy") {
                    "busy"
                } else {
                    "requested"
                };
                json!({"state":state,"observed_at":runtime::now(),"completed":completed,"result":value})
            }
            Err(error) => {
                json!({"state":"failed","completed_at":runtime::now(),"error":error.to_string()})
            }
        };
        let _ = storage::atomic_json(&receipt, &outcome);
    });
    Ok(Json(json!({"started":true,"state":"running"})))
}
async fn ssh_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            let policy = rt.snapshot()?.policy;
            crate::ssh::status(rt.directory(), &policy, rt.is_live())
        })
        .await
        .map_err(|_| ApiError("SSH service observation failed".into()))??,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshInput {
    expected_revision: u64,
    enabled: bool,
    config: crate::ssh::SshConfig,
}
async fn ssh_put(State(s): State<Arc<AppState>>, Json(v): Json<SshInput>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            rt.configure_ssh(v.enabled, v.config, v.expected_revision)
        })
        .await
        .map_err(|_| ApiError("SSH service transaction failed".into()))??,
    ))
}

async fn advanced_get(State(s): State<Arc<AppState>>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || {
            let p = rt.snapshot()?.policy;
            crate::advanced::status(
                &p.advanced,
                &p,
                &crate::extensions::advanced_paths(rt.directory(), rt.is_live()),
                rt.is_live(),
            )
        })
        .await
        .map_err(|_| ApiError("Operational service observation failed".into()))??,
    ))
}
async fn advanced_put(
    State(s): State<Arc<AppState>>,
    Json(v): Json<ConfigInput<crate::advanced::AdvancedConfig>>,
) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(
        tokio::task::spawn_blocking(move || rt.configure_advanced(v.config, v.expected_revision))
            .await
            .map_err(|_| ApiError("Operational service transaction failed".into()))??,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvancedSecret {
    id: String,
    value: String,
}
async fn advanced_secret(
    State(s): State<Arc<AppState>>,
    Json(v): Json<AdvancedSecret>,
) -> ApiResult {
    admin_task(s, "network_secret_import_requested", move |s| {
        crate::advanced::store_secret(
            &crate::extensions::advanced_authority(s.runtime.directory()),
            &v.id,
            &v.value,
        )?;
        Ok(json!({"stored":true,"id":v.id}))
    })
    .await
}

async fn services_get(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(s.runtime.services_status()?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServicesInput {
    expected_revision: u64,
    dns: crate::policy::DnsConfig,
    #[serde(default)]
    dhcpv4_enabled: Option<bool>,
    dhcp: Vec<crate::policy::DhcpPool>,
    #[serde(default)]
    dhcp_reservations: Vec<crate::policy::DhcpReservation>,
}
async fn services_put(State(s): State<Arc<AppState>>, Json(v): Json<ServicesInput>) -> ApiResult {
    Ok(Json(s.runtime.configure_services_with_switch(
        v.dns,
        v.dhcp,
        v.dhcp_reservations,
        v.dhcpv4_enabled,
        v.expected_revision,
    )?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectionInput {
    expected_revision: u64,
    ips: crate::policy::IpsConfig,
}
async fn inspection_put(
    State(s): State<Arc<AppState>>,
    Json(v): Json<InspectionInput>,
) -> ApiResult {
    Ok(Json(
        s.runtime.configure_inspection(v.ips, v.expected_revision)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    username: String,
    password: String,
}
async fn login(State(s): State<Arc<AppState>>, request: Request) -> Response {
    if !same_origin(&s, &request) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"Cross-origin requests are not permitted"})),
        )
            .into_response();
    }
    if !request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|kind| kind.trim() == "application/json")
        })
    {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"error":"JSON is required"})),
        )
            .into_response();
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|p| p.0.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let body = match axum::body::to_bytes(request.into_body(), 2048).await {
        Ok(body) => body,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"error":"Sign-in request is too large"})),
            )
                .into_response()
        }
    };
    let value: LoginInput = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error":"Expected username and password"})),
            )
                .into_response()
        }
    };
    match s.auth.login(peer, value.username, value.password).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}
async fn auth_status(State(s): State<Arc<AppState>>) -> Response {
    Json(s.auth.status()).into_response()
}
async fn logout(State(s): State<Arc<AppState>>, request: Request) -> Response {
    s.auth.logout(bearer(&request));
    Json(json!({"logged_out":true})).into_response()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordInput {
    current_password: String,
    new_password: String,
}
async fn change_password(
    State(s): State<Arc<AppState>>,
    Json(value): Json<PasswordInput>,
) -> Response {
    if s.runtime
        .note_security_event("admin_password_change_requested")
        .is_err()
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                json!({"error":"Password change is blocked because audit storage is unavailable"}),
            ),
        )
            .into_response();
    }
    match s
        .auth
        .change_password(value.current_password, value.new_password)
        .await
    {
        Ok(()) => {
            let audit_recorded = s
                .runtime
                .note_security_event("admin_password_changed")
                .is_ok();
            let warning = (!audit_recorded).then_some("The password changed, but audit storage failed and further configuration changes are blocked. Sign in with the new password to inspect recovery.");
            Json(json!({"changed":true,"sign_in_required":true,"shared_console_password":s.auth.status().shared_console_password,"audit_recorded":audit_recorded,"warning":warning})).into_response()
        }
        Err(error) => error.into_response(),
    }
}
async fn offload_inspect(State(s): State<Arc<AppState>>, Json(v): Json<crate::network::offload::Inspect>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(tokio::task::spawn_blocking(move || {
        crate::network::offload::run(rt.directory(), &rt.snapshot()?.policy, rt.is_live(), &v.interface_id, None)
    }).await.map_err(|_|ApiError("NIC probe did not complete".into()))??))
}
async fn offload_apply(State(s): State<Arc<AppState>>, Json(v): Json<crate::network::offload::Change>) -> ApiResult {
    admin_task_with_policy(s, "nic_offload_requested", move |s,policy| {
        crate::network::offload::run(s.runtime.directory(),policy,s.runtime.is_live(),&v.interface_id,Some(&v))
    }).await
}
async fn network_get(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(s.runtime.network_status()?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkUpdate {
    expected_revision: u64,
    config: NetworkConfig,
}
async fn network_put(
    State(s): State<Arc<AppState>>,
    Json(value): Json<NetworkUpdate>,
) -> ApiResult {
    Ok(Json(
        s.runtime
            .stage_network(value.config, value.expected_revision)?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DhcpClientActionInput {
    interface_id: String,
    action: crate::network::DhcpClientCommand,
}
async fn dhcp_client_action(
    State(s): State<Arc<AppState>>,
    Json(input): Json<DhcpClientActionInput>,
) -> ApiResult {
    let event = match input.action {
        crate::network::DhcpClientCommand::Renew => "dhcp_client_renew_requested",
        crate::network::DhcpClientCommand::Release => "dhcp_client_release_requested",
    };
    admin_task(s, event, move |app| {
        crate::network::dhcp_client_action(app.runtime.directory(), app.runtime.is_live(), &input.interface_id, input.action)
    }).await
}
async fn network_confirm(State(s): State<Arc<AppState>>, Json(value): Json<Confirm>) -> ApiResult {
    Ok(Json(s.runtime.confirm_network(&value.id)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyInput {}
async fn network_rollback(State(s): State<Arc<AppState>>, Json(_): Json<EmptyInput>) -> ApiResult {
    Ok(Json(s.runtime.rollback_network()?))
}
async fn snapshot(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(
        serde_json::to_value(s.runtime.snapshot()?).map_err(anyhow::Error::from)?,
    ))
}
async fn policy_get(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(
        serde_json::to_value(s.runtime.snapshot()?.policy).map_err(anyhow::Error::from)?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyUpdate {
    expected_revision: u64,
    policy: Policy,
}
async fn policy_put(State(s): State<Arc<AppState>>, Json(v): Json<PolicyUpdate>) -> ApiResult {
    Ok(Json(
        s.runtime.replace_policy(v.policy, v.expected_revision)?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    id: String,
}
async fn confirm(State(s): State<Arc<AppState>>, Json(v): Json<Confirm>) -> ApiResult {
    Ok(Json(s.runtime.confirm(&v.id)?))
}
async fn firewall(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(
        json!({"ruleset":s.runtime.export_nft()?,"live_enforcement":s.runtime.is_live()}),
    ))
}
async fn connections(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(s.runtime.connections()?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceInput {
    events: Vec<Evidence>,
}
async fn evidence(State(s): State<Arc<AppState>>, Json(mut v): Json<EvidenceInput>) -> ApiResult {
    if s.runtime.is_live() {
        for e in &mut v.events {
            e.source = "operator_import".into();
        }
    }
    Ok(Json(s.runtime.ingest(v.events)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposalInput {
    proposal: Proposal,
    #[serde(default)]
    apply: bool,
}
async fn proposal(State(s): State<Arc<AppState>>, Json(v): Json<ProposalInput>) -> ApiResult {
    Ok(Json(s.runtime.record_proposal(v.proposal, None, v.apply)?))
}
async fn activate(State(s): State<Arc<AppState>>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(s.runtime.activate(&id)?))
}
async fn withdraw(State(s): State<Arc<AppState>>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(s.runtime.withdraw(&id)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedbackInput {
    label: String,
    note: String,
}
async fn feedback(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(v): Json<FeedbackInput>,
) -> ApiResult {
    Ok(Json(s.runtime.feedback(&id, &v.label, &v.note)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Freeze {
    frozen: bool,
}
async fn freeze(State(s): State<Arc<AppState>>, Json(v): Json<Freeze>) -> ApiResult {
    Ok(Json(s.runtime.set_frozen(v.frozen)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderInput {
    providers: Vec<ProviderConfig>,
    expected_generation: u64,
}
async fn providers(State(s): State<Arc<AppState>>, Json(v): Json<ProviderInput>) -> ApiResult {
    Ok(Json(
        s.runtime
            .set_providers(v.providers, v.expected_generation)?,
    ))
}
async fn provider_catalog() -> Json<Value> {
    let presets: Value = serde_json::from_str(include_str!("model_catalog.json")).expect("valid embedded model catalog");
    Json(
        json!({"presets":presets,"automatic_tasks":["network","malware","behavior"],"implemented":[{"id":"copilot_studio","name":"Microsoft Copilot Studio Direct Line"},{"id":"ollama","name":"Ollama native"},{"id":"openai_compatible","name":"OpenAI / llama.cpp / compatible endpoint"},{"id":"anthropic","name":"Anthropic Messages"},{"id":"gemini","name":"Google Gemini"}],"not_yet_implemented":["Amazon Bedrock native authentication","automatic Entra token refresh","Microsoft 365 Copilot delegated chat","GitHub Copilot SDK","Microsoft Security Copilot sessions"],"automatic_provider_failover":false}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderProbeInput {
    provider: ProviderConfig,
    mode: crate::ai::ProbeMode,
    #[serde(default)]
    credential: Option<String>,
}
async fn provider_probe(
    State(s): State<Arc<AppState>>,
    input: std::result::Result<Json<ProviderProbeInput>, axum::extract::rejection::JsonRejection>,
) -> ApiResult {
    // A rejected JSON payload may contain an API key. Never echo or log it.
    let Json(v) = input.map_err(|_| ApiError("Invalid AI provider probe request".into()))?;
    // Probe without incident evidence and without persisted credential changes.
    v.provider.validate().map_err(ApiError)?;
    if let Some(value)=&v.credential {
        crate::provider_credentials::validate_value(value).map_err(|_|ApiError("Invalid provider credential value".into()))?;
        if v.provider.api_key_env.is_none() {
            return Err(ApiError("Specify a credential reference before testing a private key".into()));
        }
    }
    let stored=if v.credential.is_none()&&v.provider.api_key_env.is_some() {
        crate::provider_credentials::resolve(s.runtime.directory(),&v.provider)
            .ok().and_then(|resolved|resolved.value)
    } else {None};
    let credential=v.credential.as_deref().or(stored.as_deref());
    let answer=crate::worker::probe_isolated(&v.provider,v.mode,credential).await
        .map_err(|error|ApiError(error))?;
    Ok(Json(answer))
}

async fn provider_credentials(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(s.runtime.provider_credentials_status()?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderCredentialInput {
    reference: String,
    value: String,
    expected_generation: u64,
    expected_credential_revision: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveProviderCredentialInput {
    reference: String,
    expected_generation: u64,
    expected_credential_revision: u64,
}
async fn store_provider_credential(
    State(s): State<Arc<AppState>>,
    input: std::result::Result<
        Json<ProviderCredentialInput>,
        axum::extract::rejection::JsonRejection,
    >,
) -> ApiResult {
    // Rejection details can contain unexpected submitted strings. This surface
    // never echoes any part of an invalid credential-bearing request.
    let Json(v) = input.map_err(|_| ApiError("Invalid provider credential request".into()))?;
    let result = tokio::task::spawn_blocking(move || {
        s.runtime.set_provider_credential(
            &v.reference,
            Some(&v.value),
            v.expected_generation,
            v.expected_credential_revision,
        )
    })
    .await
    .map_err(|_| ApiError("Provider credential operation did not complete".into()))??;
    Ok(Json(result))
}
async fn remove_provider_credential(
    State(s): State<Arc<AppState>>,
    input: std::result::Result<
        Json<RemoveProviderCredentialInput>,
        axum::extract::rejection::JsonRejection,
    >,
) -> ApiResult {
    let Json(v) =
        input.map_err(|_| ApiError("Invalid provider credential removal request".into()))?;
    let result = tokio::task::spawn_blocking(move || {
        s.runtime.set_provider_credential(
            &v.reference,
            None,
            v.expected_generation,
            v.expected_credential_revision,
        )
    })
    .await
    .map_err(|_| ApiError("Provider credential operation did not complete".into()))??;
    Ok(Json(result))
}

async fn qualification_status(State(s): State<Arc<AppState>>) -> ApiResult {
    let mut value = s.assessment.status(&s.runtime)?;
    let snapshot = s.runtime.snapshot()?;
    value["providers"] = serde_json::to_value(
        snapshot
            .providers
            .iter()
            .map(crate::qualification::provider_binding)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(anyhow::Error::msg)?,
    )
    .map_err(anyhow::Error::from)?;
    Ok(Json(value))
}
async fn qualification_corpus(State(s): State<Arc<AppState>>) -> ApiResult {
    let policy = s.runtime.snapshot()?.policy;
    let corpus = crate::qualification::built_in_corpus(&policy, runtime::now())
        .map_err(anyhow::Error::msg)?;
    Ok(Json(
        json!({"corpus":corpus,"policy":policy,"live_actions_applied":0}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayInput {
    expected_revision: u64,
    #[serde(default)]
    corpus: Option<crate::qualification::ReplayCorpus>,
    #[serde(default)]
    observations: Option<Vec<crate::qualification::CaseObservation>>,
}
async fn qualification_replay(
    State(s): State<Arc<AppState>>,
    Json(v): Json<ReplayInput>,
) -> ApiResult {
    Ok(Json(s.assessment.replay(
        &s.runtime,
        v.expected_revision,
        v.corpus,
        v.observations,
    )?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QualificationRun {
    expected_revision: u64,
    provider_id: String,
    expected_provider_hash: String,
}
async fn qualification_run(
    State(s): State<Arc<AppState>>,
    Json(v): Json<QualificationRun>,
) -> ApiResult {
    Ok(Json(
        s.assessment
            .start_provider(
                &s.runtime,
                &v.provider_id,
                v.expected_revision,
                &v.expected_provider_hash,
            )
            .await?,
    ))
}
async fn qualification_cancel(State(s): State<Arc<AppState>>, Json(v): Json<Confirm>) -> ApiResult {
    Ok(Json(s.assessment.cancel(&v.id)?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Analyze {
    provider_id: String,
    #[serde(default)]
    auto_apply: bool,
}
async fn analyze(State(s): State<Arc<AppState>>, Json(v): Json<Analyze>) -> ApiResult {
    Ok(Json(
        run_analysis(&s.runtime, &v.provider_id, v.auto_apply, false).await?,
    ))
}
async fn audit(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(json!({"records":s.runtime.audit_tail()?})))
}

fn detection_store(s: &AppState) -> crate::detection::DetectionStore {
    crate::detection::DetectionStore::new(s.runtime.directory(), s.runtime.is_live())
}
async fn detection_status(State(s): State<Arc<AppState>>) -> ApiResult {
    Ok(Json(detection_store(&s).status()?))
}
async fn detection_sources(
    State(s): State<Arc<AppState>>,
    Json(value): Json<crate::detection::SourcesInput>,
) -> ApiResult {
    Ok(Json(
        s.runtime
            .administrative("detection_sources_requested", || {
                detection_store(&s).save_sources(value)
            })?,
    ))
}
async fn detection_stage(
    State(s): State<Arc<AppState>>,
    Json(value): Json<crate::detection::CandidateInput>,
) -> ApiResult {
    Ok(Json(
        s.runtime.administrative("detection_stage_requested", || {
            detection_store(&s).stage(value)
        })?,
    ))
}
async fn detection_activate(
    State(s): State<Arc<AppState>>,
    Json(value): Json<crate::detection::ActivateInput>,
) -> ApiResult {
    Ok(Json(
        s.runtime
            .administrative("detection_activate_requested", || {
                detection_store(&s).activate(value)
            })?,
    ))
}
async fn detection_rollback(
    State(s): State<Arc<AppState>>,
    Json(value): Json<crate::detection::RevisionInput>,
) -> ApiResult {
    Ok(Json(
        s.runtime
            .administrative("detection_rollback_requested", || {
                detection_store(&s).rollback(value)
            })?,
    ))
}
async fn detection_fetch(
    State(s): State<Arc<AppState>>,
    Json(value): Json<crate::detection::FetchInput>,
) -> ApiResult {
    s.runtime
        .administrative("detection_fetch_requested", || Ok(()))?;
    // Fetch is a staged, non-enforcing operation; its own revision check runs
    // again after the bounded download, without holding the policy lock.
    Ok(Json(detection_store(&s).fetch(value).await?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SensorInput {
    enabled: bool,
    expected_policy_revision: u64,
}
async fn detection_sensor(
    State(s): State<Arc<AppState>>,
    Json(value): Json<SensorInput>,
) -> ApiResult {
    Ok(Json(s.runtime.configure_sensor(
        value.enabled,
        value.expected_policy_revision,
    )?))
}

async fn admin_task(
    s: Arc<AppState>,
    event: &'static str,
    work: impl FnOnce(&AppState) -> Result<Value> + Send + 'static,
) -> ApiResult {
    let value = tokio::task::spawn_blocking(move || s.runtime.administrative(event, || work(&s)))
        .await
        .map_err(|_| ApiError("Administrative operation did not complete".into()))??;
    Ok(Json(value))
}
async fn admin_task_with_policy(
    s: Arc<AppState>,
    event: &'static str,
    work: impl FnOnce(&AppState, &Policy) -> Result<Value> + Send + 'static,
) -> ApiResult {
    let value = tokio::task::spawn_blocking(move || {
        s.runtime
            .administrative_with_policy(event, |policy| work(&s, policy))
    })
    .await
    .map_err(|_| ApiError("Administrative operation did not complete".into()))??;
    Ok(Json(value))
}
fn update_manager(s: &AppState) -> Result<crate::updates::Manager> {
    crate::updates::Manager::open(s.runtime.directory(), s.runtime.is_live())
}
async fn updates_status(State(s): State<Arc<AppState>>) -> ApiResult {
    let mut value = update_manager(&s)?.status()?;
    value["restore"] = crate::backup::restore_status(s.runtime.directory())?;
    value["health"] = if s.runtime.is_live() {
        storage::read_bounded(
            std::path::Path::new("/run/aegis/lifecycle-health.json"),
            16384,
        )
        .ok()
        .and_then(|v| serde_json::from_slice(&v).ok())
        .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    value["operation_result"] = if s.runtime.is_live() {
        storage::read_bounded(
            std::path::Path::new("/run/aegis/lifecycle-operation-result.json"),
            16384,
        )
        .ok()
        .and_then(|v| serde_json::from_slice(&v).ok())
        .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Ok(Json(value))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadInput {
    expected_bytes: u64,
    #[serde(default)]
    backup: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkInput {
    id: String,
    offset: u64,
    data_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DownloadInput {
    id: String,
    offset: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadStage {
    upload_id: String,
    expected_generation: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateAction {
    id: String,
    expected_generation: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupPassword {
    passphrase: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupInput {
    upload_id: String,
    passphrase: String,
}
async fn update_upload(State(s): State<Arc<AppState>>, Json(v): Json<UploadInput>) -> ApiResult {
    admin_task(s, "artifact_upload_requested", move |s| {
        update_manager(s)?.open_transfer(v.expected_bytes, v.backup)
    })
    .await
}
async fn update_chunk(State(s): State<Arc<AppState>>, Json(v): Json<ChunkInput>) -> ApiResult {
    if v.data_hex.len() > crate::updates::MAX_CHUNK * 2 {
        return Err(ApiError("Upload chunk exceeds limit".into()));
    }
    let bytes = hex::decode(&v.data_hex)
        .map_err(|_| ApiError("Upload chunk must be hexadecimal bytes".into()))?;
    // The ticket is private and administrator-authenticated; bytes do not alter
    // configuration and are independently verified before any activation.
    Ok(Json(
        update_manager(&s)?.append_upload(&v.id, v.offset, &bytes)?,
    ))
}
async fn update_download(
    State(s): State<Arc<AppState>>,
    Json(v): Json<DownloadInput>,
) -> ApiResult {
    Ok(Json(update_manager(&s)?.download_chunk(&v.id, v.offset)?))
}
async fn update_delete(State(s): State<Arc<AppState>>, Json(v): Json<Confirm>) -> ApiResult {
    update_manager(&s)?.delete_upload(&v.id)?;
    Ok(Json(json!({"deleted":true})))
}
async fn update_stage(State(s): State<Arc<AppState>>, Json(v): Json<UploadStage>) -> ApiResult {
    admin_task(s, "image_update_stage_requested", move |s| {
        if crate::backup::restore_status(s.runtime.directory())?["pending"] == true {
            bail!("finish or cancel the configuration restore first");
        }
        update_manager(s)?.stage(&v.upload_id, v.expected_generation)
    })
    .await
}
fn reboot_outcome(s: &AppState, mut result: Value) -> Result<Value> {
    if result["requires_reboot"] == true && s.runtime.is_live() {
        match crate::maintenance::queue(crate::maintenance::SystemOperation::Reboot {}) {
            Ok(()) => result["reboot_scheduled"] = json!(true),
            Err(_) => {
                result["reboot_scheduled"] = json!(false);
                result["warning"]=json!("Boot selection was saved, but automatic restart could not be queued. Inspect status and reboot from the local console.");
            }
        }
    }
    Ok(result)
}
async fn update_arm(State(s): State<Arc<AppState>>, Json(v): Json<UpdateAction>) -> ApiResult {
    admin_task(s, "image_update_activation_requested", move |s| {
        reboot_outcome(
            s,
            update_manager(s)?.activate(&v.id, v.expected_generation)?,
        )
    })
    .await
}
async fn update_cancel(State(s): State<Arc<AppState>>, Json(v): Json<UpdateAction>) -> ApiResult {
    admin_task(s, "image_update_cancellation_requested", move |s| {
        let result = update_manager(s)?.cancel(&v.id, v.expected_generation)?;
        if s.runtime.is_live() && result["requires_reboot"] == false {
            let _ = crate::maintenance::cancel_queued_reboot();
        }
        reboot_outcome(s, result)
    })
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultId { sha256: String }
async fn backup_vault_list(State(s): State<Arc<AppState>>) -> ApiResult {
    let rt = s.runtime.clone();
    Ok(Json(tokio::task::spawn_blocking(move ||
        crate::backup_vault::list(rt.directory(), rt.is_live()))
        .await.map_err(|_| ApiError("Backup catalog observation did not complete".into()))??))
}
async fn backup_vault_save(State(s): State<Arc<AppState>>, Json(v): Json<BackupPassword>) -> ApiResult {
    admin_task(s, "encrypted_backup_vault_save_requested", move |s| {
        let archive = crate::backup::export_encrypted(s.runtime.directory(), &v.passphrase)?;
        crate::backup_vault::save(s.runtime.directory(), s.runtime.is_live(), &archive)
    }).await
}
async fn backup_vault_download(State(s): State<Arc<AppState>>, Json(v): Json<VaultId>) -> ApiResult {
    admin_task(s, "encrypted_backup_vault_download_requested", move |s| {
        let bytes = crate::backup_vault::read(s.runtime.directory(), s.runtime.is_live(), &v.sha256)?;
        let mut result = update_manager(s)?.store_download(&bytes)?;
        result["filename"] = json!(format!("aegis-vault-{}.aegisbak", &v.sha256[..16]));
        Ok(result)
    }).await
}
async fn backup_vault_delete(State(s): State<Arc<AppState>>, Json(v): Json<VaultId>) -> ApiResult {
    admin_task(s, "encrypted_backup_vault_delete_requested", move |s| {
        crate::backup_vault::remove(s.runtime.directory(), s.runtime.is_live(), &v.sha256)?;
        Ok(json!({"deleted":true,"sha256":v.sha256}))
    }).await
}

async fn backup_export(State(s): State<Arc<AppState>>, Json(v): Json<BackupPassword>) -> ApiResult {
    admin_task(s, "encrypted_backup_requested", move |s| {
        let data = crate::backup::export_encrypted(s.runtime.directory(), &v.passphrase)?;
        let mut result = update_manager(s)?.store_download(&data)?;
        result["filename"] = json!(format!("aegis-configuration-{}.aegisbak", runtime::now()));
        Ok(result)
    })
    .await
}
async fn backup_inspect(State(s): State<Arc<AppState>>, Json(v): Json<BackupInput>) -> ApiResult {
    admin_task(s, "backup_inspection_requested", move |s| {
        let data = update_manager(s)?.read_upload(&v.upload_id, crate::backup::MAX_BACKUP_BYTES)?;
        Ok(serde_json::to_value(crate::backup::inspect_owned(
            data,
            &v.passphrase,
        )?)?)
    })
    .await
}
async fn backup_restore(State(s): State<Arc<AppState>>, Json(v): Json<BackupInput>) -> ApiResult {
    admin_task(s, "configuration_restore_stage_requested", move |s| {
        if !update_manager(s)?.status()?["pending"].is_null() {
            bail!("finish or cancel the image update before restoring configuration");
        }
        let data = update_manager(s)?.read_upload(&v.upload_id, crate::backup::MAX_BACKUP_BYTES)?;
        let summary = crate::backup::stage_owned(
            s.runtime.directory(),
            data,
            &v.passphrase,
            s.runtime.is_live(),
        )?;
        Ok(serde_json::to_value(summary)?)
    })
    .await
}
async fn backup_commit(State(s): State<Arc<AppState>>, Json(v): Json<Confirm>) -> ApiResult {
    admin_task(s,"configuration_restore_commit_requested",move|s| {
        let status=crate::backup::restore_status(s.runtime.directory())?;
        if status["id"]!=v.id || status["phase"]!="staged" {bail!("restore identity or phase changed");}
        if !s.runtime.is_live() {return Ok(json!({"restart_scheduled":false,"lab_only":true,"message":"Lab restore is staged. Stop the lab service and use the restore-commit CLI to apply it."}));}
        crate::maintenance::queue(crate::maintenance::SystemOperation::RestoreCommit{id:v.id})?;
        Ok(json!({"restart_scheduled":true,"message":"Configuration restore queued. Reconnect using the restored address, certificate and administrator password."}))
    }).await
}
async fn backup_cancel(State(s): State<Arc<AppState>>, Json(v): Json<Confirm>) -> ApiResult {
    admin_task(s, "configuration_restore_cancel_requested", move |s| {
        crate::backup::cancel_restore(s.runtime.directory(), &v.id)?;
        Ok(json!({"cancelled":true}))
    })
    .await
}

pub async fn run_analysis(
    rt: &Runtime,
    provider_id: &str,
    apply: bool,
    automatic: bool,
) -> Result<Value> {
    let _permit = rt
        .inference_gate
        .clone()
        .try_acquire_owned()
        .map_err(|_| anyhow::anyhow!("an analysis is already running"))?;
    let (provider, policy, evidence, ticket) = rt.reserve_inference_ticket(provider_id, automatic)?;
    let provider_hash = storage::digest(&serde_json::to_vec(&provider)?);
    let resolved = match crate::provider_credentials::resolve(rt.directory(), &provider) {
        Ok(value) => value,
        Err(_) => {
            let message = "provider credential is unavailable, invalid, or removed";
            let _ = rt.note_inference_error(provider_id, message);
            bail!("{message}");
        }
    };
    let credential = resolved.value.as_deref();
    let memory = rt.snapshot()?.adaptive_memory;
    let learned = memory.context(&evidence);
    let reference_time = runtime::now();
    let hints = if policy.adaptive.enabled {
        rt.behavior_hints(&evidence, reference_time)?
    } else {
        Vec::new()
    };
    match crate::worker::propose_isolated_with_signals(
        &provider,
        &policy,
        &evidence,
        credential,
        reference_time,
        &learned,
        &hints,
    )
    .await
    {
        Ok(mut p) => {
            // Identity is minted by the controller; model-supplied IDs cannot collide
            // with or overwrite another decision. Evidence/revision remain validated.
            p.id = runtime::new_id("ai");
            let result = rt.record_inference_result(
                p,
                Some(provider_id.into()),
                apply,
                Some(&provider_hash),
                Some(resolved.revision),
                automatic.then_some(evidence.as_slice()),
            );
            if result.is_err() {
                let _ = rt.note_inference_error(provider_id, "provider response no longer matches current authority or could not be committed");
            }
            result
        }
        Err(e) => {
            if crate::worker::is_deadline(&e) {
                if let Some(ticket) = ticket { rt.allow_deadline_retry(&ticket)?; }
            }
            let _ = rt.note_inference_error(provider_id, &e);
            bail!("{e}")
        }
    }
}

pub async fn serve(
    rt: Runtime,
    listen: SocketAddr,
    tls: Option<(PathBuf, PathBuf)>,
    eve: Option<PathBuf>,
) -> Result<()> {
    if tls.is_none() && !listen.ip().is_loopback() {
        bail!("non-loopback management requires --tls-cert and --tls-key");
    }
    let token = runtime::read_token(rt.directory())?;
    let app = router(Arc::new(
        AppState::new(rt.clone(), &token).with_https(tls.is_some()),
    ));
    spawn_background(rt.clone(), eve);
    println!(
        "AEGIS {} | {} | {}://{}",
        crate::VERSION,
        if rt.is_live() {
            "LIVE APPLIANCE"
        } else {
            "LAB: no host firewall changes"
        },
        if tls.is_some() { "https" } else { "http" },
        listen
    );
    println!(
        "Read the administrator token from {}",
        rt.directory().join("token").display()
    );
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
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    }
    Ok(())
}

/// Root actuator (or isolated lab server) owns all maintenance and inference.
pub fn spawn_background(rt: Runtime, eve: Option<PathBuf>) {
    let maintenance = rt.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            let r = maintenance.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(e) = r.tick(runtime::now()) {
                    eprintln!("maintenance failed: {e}");
                }
            })
            .await;
        }
    });
    if let Some(path) = eve {
        let ingest = rt.clone();
        tokio::spawn(async move {
            let mut flows = (ingest.is_live() && path == std::path::Path::new("/var/log/suricata/eve.json"))
                .then(|| EveTail::flow_sample("/var/log/suricata/flows.json".into()));
            let mut sample_health = runtime::FlowSampleHealth::default();
            let mut tail = EveTail::new(path);
            let mut timer = tokio::time::interval(Duration::from_secs(2));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                let ingest = ingest.clone();
                // Move the same reader through one awaited job per iteration:
                // offsets and telemetry survive a slow serialized transaction.
                let update = tokio::task::spawn_blocking(move || {
                    match tail.poll() {
                        Ok((mut events, dropped)) => {
                            if let Some(reader) = flows.as_mut() {
                                let at = runtime::now();
                                // Reserve the entire primary batch for alerts and sensor records.
                                // Excess flow records never displace primary events.
                                let budget = 64usize.saturating_sub(events.len());
                                match reader.poll_at(at) {
                                    Ok((batch, limited)) => {
                                        let total = batch.len();
                                        let original = events.len();
                                        events.extend(batch.into_iter().filter(|e| {
                                            e.kind == "flow" && e.timestamp <= at && at - e.timestamp <= 60
                                        }).take(budget));
                                        sample_health.excluded_records = sample_health.excluded_records
                                            .saturating_add((total + limited - (events.len() - original)) as u64);
                                        sample_health.reader_error = false;
                                    }
                                    Err(_) => sample_health.reader_error = true,
                                }
                                sample_health.present = reader.file_present();
                                sample_health.last_poll = at;
                                sample_health.source_epoch = reader.health(at).source_epoch;
                                sample_health.skipped_bytes = reader.skipped_bytes;
                                ingest.note_flow_sample(sample_health.clone());
                            }
                            let last_source = events.iter().map(|e| e.timestamp).max().unwrap_or(0);
                            let count = events.len();
                            let error = if events.is_empty() {
                                None
                            } else {
                                ingest.ingest(events).err().map(|e| e.to_string())
                            };
                            let lost = dropped + if error.is_some() { count } else { 0 };
                            let _ = ingest.note_telemetry(
                                tail.file_present(),
                                tail.backlog_bytes(),
                                lost,
                                if error.is_none() { last_source } else { 0 },
                                error,
                                tail.health(runtime::now()),
                            );
                        }
                        Err(e) => {
                            let _ = ingest.note_telemetry(
                                tail.file_present(),
                                tail.backlog_bytes(),
                                0,
                                0,
                                Some(e.to_string()),
                                tail.health(runtime::now()),
                            );
                        }
                    }
                    (tail, flows, sample_health)
                })
                .await;
                (tail, flows, sample_health) = match update {
                    Ok(reader) => reader,
                    Err(error) => {
                        eprintln!("EVE maintenance worker failed: {error}");
                        break;
                    }
                };
            }
        });
    }
    let supervisor = rt.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(15));
        loop {
            timer.tick().await;
            let r = supervisor.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if r.is_live() {
                    if let Ok(snapshot) = r.snapshot() {
                        let paths = crate::extensions::utm_paths(r.directory(), true);
                        if let Err(error) = crate::utm::maintain_logs(&snapshot.policy.utm, &paths)
                        {
                            eprintln!("Owned proxy log maintenance failed: {error}");
                        }
                    }
                }
                r.reconcile_services()
            })
            .await;
        }
    });
    let content = rt.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        loop {
            timer.tick().await;
            let r = content.clone();
            let _ = tokio::task::spawn_blocking(move || -> Result<()> {
                if !r.snapshot()?.policy.utm.enabled {
                    return Ok(());
                }
                let rows = crate::content_scan::evidence_tail(
                    &crate::extensions::utm_paths(r.directory(), r.is_live()),
                    64,
                )
                .unwrap_or_default();
                let events = crate::adaptive::content_evidence(&rows, runtime::now());
                if !events.is_empty() {
                    r.ingest(events)?;
                }
                Ok(())
            })
            .await;
        }
    });
    // A stalled or slow provider cannot delay the local response playbook.
    let reflex = rt.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(5));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = timer.tick() => {},
                _ = reflex.defense_wake.notified() => {},
            }
            let r = reflex.clone();
            let failed = tokio::task::spawn_blocking(move || {
                let failed = r.local_defense().is_err();
                r.note_local_response_health(failed);
                failed
            }).await.unwrap_or(true);
            let delay = if failed { Duration::from_secs(5) } else { Duration::from_millis(200) };
            tokio::time::sleep(delay).await;
        }
    });
    let autonomous = rt.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(5));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let autonomous = autonomous.clone();
            let handle = tokio::runtime::Handle::current();
            // Analysis re-enters Runtime before and after its bounded provider
            // request. Keep the whole iteration off the async workers.
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(s) = autonomous.snapshot() {
                    if s.policy.ai.mode == "autonomous" && !s.frozen && s.pending_policy.is_none() {
                        for p in crate::routing::targets(&s) {
                            let _ = handle.block_on(run_analysis(&autonomous, &p.id, true, true));
                        }
                    }
                }
            })
            .await;
        }
    });
}
