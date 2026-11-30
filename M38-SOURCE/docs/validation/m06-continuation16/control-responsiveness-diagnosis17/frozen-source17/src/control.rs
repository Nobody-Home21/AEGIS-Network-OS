//! Authenticated, bounded local control protocol.
//!
//! Only this daemon owns the Runtime, administrator credential, saved state,
//! inference scheduling and kernel authority in live mode. The web process
//! can send a closed operation enum; it cannot select a command or file path.
//! Every operation goes through the same independently authenticated and
//! validated handlers used by the lab API. No HTTP listener runs here.
use crate::{
    runtime::{self, Runtime},
    server::{self, AppState},
};
use anyhow::{bail, Context, Result};
use axum::{body::Body, extract::ConnectInfo, http::Request};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};
use tower::ServiceExt;

pub const WEB_UID: u32 = 65531;
pub const WEB_GID: u32 = 65531;
pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_REQUEST: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE: usize = 20 * 1024 * 1024;
const IO_DEADLINE: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Health,
    Login,
    AuthStatus,
    Logout,
    ChangePassword,
    Status,
    Dashboard,
    Installation,
    Services,
    Extensions,
    Geo,
    SetGeo,
    GeoImport,
    GeoDelete,
    Qos,
    SetQos,
    Utm,
    SetUtm,
    UtmCa,
    UtmCaGenerate,
    UtmCaImport,
    UtmSignaturesUpdate,
    Advanced,
    SetAdvanced,
    AdvancedSecret,
    Ssh,
    SetSsh,
    SetServices,
    SetInspection,
    Network,
    SetNetwork,
    ConfirmNetwork,
    RollbackNetwork,
    Snapshot,
    Policy,
    SetPolicy,
    ConfirmPolicy,
    Firewall,
    Connections,
    IngestEvidence,
    Propose,
    Activate { id: String },
    Withdraw { id: String },
    Feedback { id: String },
    Freeze,
    SetProviders,
    ProviderCatalog,
    ProviderCredentials,
    SetProviderCredential,
    RemoveProviderCredential,
    Analyze,
    Audit,
    Qualification,
    QualificationCorpus,
    QualificationReplay,
    QualificationRun,
    QualificationCancel,
    Detection,
    DetectionSources,
    DetectionStage,
    DetectionActivate,
    DetectionRollback,
    DetectionFetch,
    DetectionSensor,
    Updates,
    UpdateUpload,
    UpdateChunk,
    UpdateDownload,
    UpdateDelete,
    UpdateStage,
    UpdateArm,
    UpdateCancel,
    BackupExport,
    BackupInspect,
    BackupRestore,
    BackupCommit,
    BackupCancel,
}

impl<'de> Deserialize<'de> for Operation {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("operation must be an object"))?;
        let kind = object
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("operation kind is required"))?;
        let with_id = matches!(kind, "activate" | "withdraw" | "feedback");
        if object.len() != if with_id { 2 } else { 1 }
            || object
                .keys()
                .any(|k| k != "kind" && !(with_id && k == "id"))
        {
            return Err(serde::de::Error::custom("unknown operation field"));
        }
        let operation = match kind {
            "health" => Self::Health,
            "login" => Self::Login,
            "auth_status" => Self::AuthStatus,
            "logout" => Self::Logout,
            "change_password" => Self::ChangePassword,
            "status" => Self::Status,
            "dashboard" => Self::Dashboard,
            "installation" => Self::Installation,
            "services" => Self::Services,
            "extensions" => Self::Extensions,
            "geo" => Self::Geo,
            "set_geo" => Self::SetGeo,
            "geo_import" => Self::GeoImport,
            "geo_delete" => Self::GeoDelete,
            "qos" => Self::Qos,
            "set_qos" => Self::SetQos,
            "utm" => Self::Utm,
            "set_utm" => Self::SetUtm,
            "utm_ca" => Self::UtmCa,
            "utm_ca_generate" => Self::UtmCaGenerate,
            "utm_ca_import" => Self::UtmCaImport,
            "utm_signatures_update" => Self::UtmSignaturesUpdate,
            "advanced" => Self::Advanced,
            "set_advanced" => Self::SetAdvanced,
            "advanced_secret" => Self::AdvancedSecret,
            "ssh" => Self::Ssh,
            "set_ssh" => Self::SetSsh,
            "set_services" => Self::SetServices,
            "set_inspection" => Self::SetInspection,
            "network" => Self::Network,
            "set_network" => Self::SetNetwork,
            "confirm_network" => Self::ConfirmNetwork,
            "rollback_network" => Self::RollbackNetwork,
            "snapshot" => Self::Snapshot,
            "policy" => Self::Policy,
            "set_policy" => Self::SetPolicy,
            "confirm_policy" => Self::ConfirmPolicy,
            "firewall" => Self::Firewall,
            "connections" => Self::Connections,
            "ingest_evidence" => Self::IngestEvidence,
            "propose" => Self::Propose,
            "activate" => Self::Activate {
                id: object
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| serde::de::Error::custom("action identity is required"))?
                    .to_owned(),
            },
            "withdraw" => Self::Withdraw {
                id: object
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| serde::de::Error::custom("action identity is required"))?
                    .to_owned(),
            },
            "feedback" => Self::Feedback {
                id: object
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| serde::de::Error::custom("action identity is required"))?
                    .to_owned(),
            },
            "freeze" => Self::Freeze,
            "set_providers" => Self::SetProviders,
            "provider_catalog" => Self::ProviderCatalog,
            "provider_credentials" => Self::ProviderCredentials,
            "set_provider_credential" => Self::SetProviderCredential,
            "remove_provider_credential" => Self::RemoveProviderCredential,
            "analyze" => Self::Analyze,
            "audit" => Self::Audit,
            "qualification" => Self::Qualification,
            "qualification_corpus" => Self::QualificationCorpus,
            "qualification_replay" => Self::QualificationReplay,
            "qualification_run" => Self::QualificationRun,
            "qualification_cancel" => Self::QualificationCancel,
            "detection" => Self::Detection,
            "detection_sources" => Self::DetectionSources,
            "detection_stage" => Self::DetectionStage,
            "detection_activate" => Self::DetectionActivate,
            "detection_rollback" => Self::DetectionRollback,
            "detection_fetch" => Self::DetectionFetch,
            "detection_sensor" => Self::DetectionSensor,
            "updates" => Self::Updates,
            "update_upload" => Self::UpdateUpload,
            "update_chunk" => Self::UpdateChunk,
            "update_download" => Self::UpdateDownload,
            "update_delete" => Self::UpdateDelete,
            "update_stage" => Self::UpdateStage,
            "update_arm" => Self::UpdateArm,
            "update_cancel" => Self::UpdateCancel,
            "backup_export" => Self::BackupExport,
            "backup_inspect" => Self::BackupInspect,
            "backup_restore" => Self::BackupRestore,
            "backup_commit" => Self::BackupCommit,
            "backup_cancel" => Self::BackupCancel,
            _ => return Err(serde::de::Error::custom("unknown control operation")),
        };
        operation.route().map_err(serde::de::Error::custom)?;
        Ok(operation)
    }
}

impl Operation {
    pub fn route(&self) -> Result<(&'static str, String)> {
        use Operation::*;
        let pair = match self {
            Health => ("GET", "/healthz".into()),
            Login => ("POST", "/api/auth/login".into()),
            AuthStatus => ("GET", "/api/auth/status".into()),
            Logout => ("POST", "/api/auth/logout".into()),
            ChangePassword => ("POST", "/api/auth/password".into()),
            Status => ("GET", "/api/status".into()),
            Dashboard => ("GET", "/api/dashboard".into()),
            Installation => ("GET", "/api/system/installation".into()),
            Services => ("GET", "/api/services".into()),
            Extensions => ("GET", "/api/extensions".into()),
            Geo => ("GET", "/api/geo".into()),
            SetGeo => ("PUT", "/api/geo".into()),
            GeoImport => ("POST", "/api/geo/import".into()),
            GeoDelete => ("POST", "/api/geo/delete".into()),
            Qos => ("GET", "/api/qos".into()),
            SetQos => ("PUT", "/api/qos".into()),
            Utm => ("GET", "/api/utm".into()),
            SetUtm => ("PUT", "/api/utm".into()),
            UtmCa => ("GET", "/api/utm/ca".into()),
            UtmCaGenerate => ("POST", "/api/utm/ca/generate".into()),
            UtmCaImport => ("POST", "/api/utm/ca/import".into()),
            UtmSignaturesUpdate => ("POST", "/api/utm/signatures/update".into()),
            Advanced => ("GET", "/api/advanced".into()),
            SetAdvanced => ("PUT", "/api/advanced".into()),
            AdvancedSecret => ("POST", "/api/advanced/secret".into()),
            Ssh => ("GET", "/api/ssh".into()),
            SetSsh => ("PUT", "/api/ssh".into()),
            SetServices => ("PUT", "/api/services".into()),
            SetInspection => ("PUT", "/api/inspection".into()),
            Network => ("GET", "/api/network".into()),
            SetNetwork => ("PUT", "/api/network".into()),
            ConfirmNetwork => ("POST", "/api/network/confirm".into()),
            RollbackNetwork => ("POST", "/api/network/rollback".into()),
            Snapshot => ("GET", "/api/snapshot".into()),
            Policy => ("GET", "/api/policy".into()),
            SetPolicy => ("PUT", "/api/policy".into()),
            ConfirmPolicy => ("POST", "/api/policy/confirm".into()),
            Firewall => ("GET", "/api/firewall".into()),
            Connections => ("GET", "/api/connections".into()),
            IngestEvidence => ("POST", "/api/evidence".into()),
            Propose => ("POST", "/api/proposals".into()),
            Activate { id } | Withdraw { id } | Feedback { id } => {
                if id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                {
                    bail!("invalid action identity");
                }
                let action = match self {
                    Activate { .. } => "activate",
                    Withdraw { .. } => "withdraw",
                    _ => "feedback",
                };
                ("POST", format!("/api/actions/{id}/{action}"))
            }
            Freeze => ("POST", "/api/autonomy/freeze".into()),
            SetProviders => ("PUT", "/api/providers".into()),
            ProviderCatalog => ("GET", "/api/providers/catalog".into()),
            ProviderCredentials => ("GET", "/api/providers/credentials".into()),
            SetProviderCredential => ("PUT", "/api/providers/credentials".into()),
            RemoveProviderCredential => ("POST", "/api/providers/credentials/remove".into()),
            Analyze => ("POST", "/api/ai/analyze".into()),
            Audit => ("GET", "/api/audit".into()),
            Qualification => ("GET", "/api/qualification".into()),
            QualificationCorpus => ("GET", "/api/qualification/corpus".into()),
            QualificationReplay => ("POST", "/api/qualification/replay".into()),
            QualificationRun => ("POST", "/api/qualification/run".into()),
            QualificationCancel => ("POST", "/api/qualification/cancel".into()),
            Detection => ("GET", "/api/detection".into()),
            DetectionSources => ("PUT", "/api/detection/sources".into()),
            DetectionStage => ("POST", "/api/detection/stage".into()),
            DetectionActivate => ("POST", "/api/detection/activate".into()),
            DetectionRollback => ("POST", "/api/detection/rollback".into()),
            DetectionFetch => ("POST", "/api/detection/fetch".into()),
            DetectionSensor => ("POST", "/api/detection/sensor".into()),
            Updates => ("GET", "/api/updates".into()),
            UpdateUpload => ("POST", "/api/updates/upload".into()),
            UpdateChunk => ("POST", "/api/updates/chunk".into()),
            UpdateDownload => ("POST", "/api/updates/download".into()),
            UpdateDelete => ("POST", "/api/updates/delete".into()),
            UpdateStage => ("POST", "/api/updates/stage".into()),
            UpdateArm => ("POST", "/api/updates/arm".into()),
            UpdateCancel => ("POST", "/api/updates/cancel".into()),
            BackupExport => ("POST", "/api/backup/export".into()),
            BackupInspect => ("POST", "/api/backup/inspect".into()),
            BackupRestore => ("POST", "/api/backup/restore".into()),
            BackupCommit => ("POST", "/api/backup/commit".into()),
            BackupCancel => ("POST", "/api/backup/cancel".into()),
        };
        Ok(pair)
    }

    pub fn from_route(method: &str, path: &str) -> Option<Self> {
        use Operation::*;
        let operation = match (method, path) {
            ("GET", "/healthz") => Health,
            ("POST", "/api/auth/login") => Login,
            ("GET", "/api/auth/status") => AuthStatus,
            ("POST", "/api/auth/logout") => Logout,
            ("POST", "/api/auth/password") => ChangePassword,
            ("GET", "/api/status") => Status,
            ("GET", "/api/dashboard") => Dashboard,
            ("GET", "/api/system/installation") => Installation,
            ("GET", "/api/services") => Services,
            ("GET", "/api/extensions") => Extensions,
            ("GET", "/api/geo") => Geo,
            ("PUT", "/api/geo") => SetGeo,
            ("POST", "/api/geo/import") => GeoImport,
            ("POST", "/api/geo/delete") => GeoDelete,
            ("GET", "/api/qos") => Qos,
            ("PUT", "/api/qos") => SetQos,
            ("GET", "/api/utm") => Utm,
            ("PUT", "/api/utm") => SetUtm,
            ("GET", "/api/utm/ca") => UtmCa,
            ("POST", "/api/utm/ca/generate") => UtmCaGenerate,
            ("POST", "/api/utm/ca/import") => UtmCaImport,
            ("POST", "/api/utm/signatures/update") => UtmSignaturesUpdate,
            ("GET", "/api/advanced") => Advanced,
            ("PUT", "/api/advanced") => SetAdvanced,
            ("POST", "/api/advanced/secret") => AdvancedSecret,
            ("GET", "/api/ssh") => Ssh,
            ("PUT", "/api/ssh") => SetSsh,
            ("PUT", "/api/services") => SetServices,
            ("PUT", "/api/inspection") => SetInspection,
            ("GET", "/api/network") => Network,
            ("PUT", "/api/network") => SetNetwork,
            ("POST", "/api/network/confirm") => ConfirmNetwork,
            ("POST", "/api/network/rollback") => RollbackNetwork,
            ("GET", "/api/snapshot") => Snapshot,
            ("GET", "/api/policy") => Policy,
            ("PUT", "/api/policy") => SetPolicy,
            ("POST", "/api/policy/confirm") => ConfirmPolicy,
            ("GET", "/api/firewall") => Firewall,
            ("GET", "/api/connections") => Connections,
            ("POST", "/api/evidence") => IngestEvidence,
            ("POST", "/api/proposals") => Propose,
            ("POST", "/api/autonomy/freeze") => Freeze,
            ("PUT", "/api/providers") => SetProviders,
            ("GET", "/api/providers/catalog") => ProviderCatalog,
            ("GET", "/api/providers/credentials") => ProviderCredentials,
            ("PUT", "/api/providers/credentials") => SetProviderCredential,
            ("POST", "/api/providers/credentials/remove") => RemoveProviderCredential,
            ("POST", "/api/ai/analyze") => Analyze,
            ("GET", "/api/audit") => Audit,
            ("GET", "/api/qualification") => Qualification,
            ("GET", "/api/qualification/corpus") => QualificationCorpus,
            ("POST", "/api/qualification/replay") => QualificationReplay,
            ("POST", "/api/qualification/run") => QualificationRun,
            ("POST", "/api/qualification/cancel") => QualificationCancel,
            ("GET", "/api/detection") => Detection,
            ("PUT", "/api/detection/sources") => DetectionSources,
            ("POST", "/api/detection/stage") => DetectionStage,
            ("POST", "/api/detection/activate") => DetectionActivate,
            ("POST", "/api/detection/rollback") => DetectionRollback,
            ("POST", "/api/detection/fetch") => DetectionFetch,
            ("POST", "/api/detection/sensor") => DetectionSensor,
            ("GET", "/api/updates") => Updates,
            ("POST", "/api/updates/upload") => UpdateUpload,
            ("POST", "/api/updates/chunk") => UpdateChunk,
            ("POST", "/api/updates/download") => UpdateDownload,
            ("POST", "/api/updates/delete") => UpdateDelete,
            ("POST", "/api/updates/stage") => UpdateStage,
            ("POST", "/api/updates/arm") => UpdateArm,
            ("POST", "/api/updates/cancel") => UpdateCancel,
            ("POST", "/api/backup/export") => BackupExport,
            ("POST", "/api/backup/inspect") => BackupInspect,
            ("POST", "/api/backup/restore") => BackupRestore,
            ("POST", "/api/backup/commit") => BackupCommit,
            ("POST", "/api/backup/cancel") => BackupCancel,
            ("POST", path) => {
                let parts: Vec<_> = path.split('/').collect();
                if parts.len() != 5 || parts[1] != "api" || parts[2] != "actions" {
                    return None;
                }
                match parts[4] {
                    "activate" => Activate {
                        id: parts[3].into(),
                    },
                    "withdraw" => Withdraw {
                        id: parts[3].into(),
                    },
                    "feedback" => Feedback {
                        id: parts[3].into(),
                    },
                    _ => return None,
                }
            }
            _ => return None,
        };
        operation.route().ok()?;
        Some(operation)
    }

    pub fn body_limit(&self) -> usize {
        match self {
            Self::Login | Self::ChangePassword => 2048,
            Self::SetProviderCredential => 32768,
            Self::RemoveProviderCredential => 2048,
            Self::DetectionStage => 2 * 1024 * 1024,
            Self::UpdateChunk => 600 * 1024,
            _ => 256 * 1024,
        }
    }

    /// Native configuration may cold-load the complete antivirus database,
    /// then cold-load the retained generation again while rolling back a failed
    /// activation. Allow both bounded stages and their orchestration; keep this
    /// transaction reply budget separate from the short readiness probe.
    pub fn execution_deadline(&self) -> Duration {
        match self {
            Self::Health => Duration::from_secs(2),
            Self::SetPolicy
            | Self::SetGeo
            | Self::SetQos
            | Self::SetUtm
            | Self::SetAdvanced
            | Self::SetSsh
            | Self::SetServices
            | Self::SetInspection
            | Self::SetNetwork => Duration::from_secs(600),
            _ => Duration::from_secs(150),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub version: u32,
    pub credential: String,
    pub client_ip: IpAddr,
    pub operation: Operation,
    pub body: Value,
}
impl std::fmt::Debug for ControlRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlRequest")
            .field("version", &self.version)
            .field("client_ip", &self.client_ip)
            .field("operation", &self.operation)
            .field("credential", &"[redacted]")
            .field("body", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlResponse {
    pub status: u16,
    pub body: Value,
}
impl ControlResponse {
    pub fn error(status: u16, message: &str) -> Self {
        Self {
            status,
            body: json!({"error": message}),
        }
    }
}

/// This second boundary does not trust the frontend's authentication result.
/// It forwards the actual credential to the independently owned AuthService.
pub async fn dispatch(app: axum::Router, message: ControlRequest) -> Result<ControlResponse> {
    if message.version != PROTOCOL_VERSION {
        bail!("unsupported control protocol");
    }
    if message.credential.len() > 128 || message.credential.chars().any(char::is_control) {
        bail!("invalid control credential encoding");
    }
    let (method, path) = message.operation.route()?;
    let body = serde_json::to_vec(&message.body)?;
    if body.len() > message.operation.body_limit() {
        bail!("control body exceeds operation limit");
    }
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", message.credential))
        .body(if method == "GET" {
            Body::empty()
        } else {
            Body::from(body)
        })?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(message.client_ip, 0)));
    let response = app
        .oneshot(request)
        .await
        .context("control dispatch failed")?;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), MAX_RESPONSE).await?;
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"error":"Request was rejected by its typed validator"}));
    Ok(ControlResponse { status, body })
}

async fn read_frame(stream: &mut UnixStream, limit: usize) -> Result<Vec<u8>> {
    tokio::time::timeout(IO_DEADLINE, async {
        let length = stream.read_u32().await? as usize;
        if length == 0 || length > limit {
            bail!("control frame exceeds limit");
        }
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await?;
        Ok(bytes)
    })
    .await
    .context("control frame timed out")?
}
async fn write_frame(stream: &mut UnixStream, bytes: &[u8], limit: usize) -> Result<()> {
    if bytes.is_empty() || bytes.len() > limit {
        bail!("control response exceeds limit");
    }
    tokio::time::timeout(IO_DEADLINE, async {
        stream.write_u32(bytes.len() as u32).await?;
        stream.write_all(bytes).await?;
        stream.shutdown().await?;
        Ok(())
    })
    .await
    .context("control write timed out")?
}

fn prepare_socket(path: &Path, web_uid: u32, live: bool) -> Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    if !path.is_absolute() {
        bail!("control socket path must be absolute");
    }
    let parent = path.parent().context("socket parent missing")?;
    if !parent.exists() {
        std::fs::create_dir(parent)?;
    }
    let meta = std::fs::symlink_metadata(parent)?;
    let owner = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != owner {
        bail!("control socket directory must be owned by the daemon");
    }
    if live && owner != 0 {
        bail!("live actuator requires root");
    }
    if owner == 0 {
        if unsafe {
            libc::chown(
                std::ffi::CString::new(parent.as_os_str().as_encoded_bytes())?.as_ptr(),
                0,
                WEB_GID,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))?;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if !m.file_type().is_socket() || m.uid() != owner {
            bail!("refusing to replace an unowned control socket");
        }
        // Only remove a stale endpoint. A running daemon owns a writer lock too.
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            bail!("control socket is already active");
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    if live && web_uid != WEB_UID {
        bail!("live control client must be the dedicated web account");
    }
    if owner == 0 {
        if unsafe {
            libc::chown(
                std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?.as_ptr(),
                0,
                WEB_GID,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

pub async fn serve(rt: Runtime, socket: PathBuf, web_uid: u32, eve: Option<PathBuf>) -> Result<()> {
    let listener = prepare_socket(&socket, web_uid, rt.is_live())?;
    rt.mark_network_ready()?;
    let token = runtime::read_token(rt.directory())?;
    let app = server::router(Arc::new(AppState::new(rt.clone(), &token)));
    server::spawn_background(rt, eve);
    let gate = Arc::new(tokio::sync::Semaphore::new(8));
    loop {
        let (mut stream, _) = listener.accept().await?;
        let peer = stream.peer_cred()?;
        // The inference worker uses UID65532 and cannot become an actuator client.
        if peer.uid() != web_uid && peer.uid() != 0 {
            continue;
        }
        let Ok(permit) = gate.clone().try_acquire_owned() else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = async {
                let bytes = read_frame(&mut stream, MAX_REQUEST).await?;
                let request: ControlRequest = serde_json::from_slice(&bytes)?;
                let deadline = request.operation.execution_deadline();
                tokio::time::timeout(deadline, dispatch(app, request))
                    .await
                    .context("control operation timed out")?
            }
            .await;
            let response = result
                .unwrap_or_else(|_| ControlResponse::error(422, "Control operation rejected"));
            if let Ok(bytes) = serde_json::to_vec(&response) {
                let _ = write_frame(&mut stream, &bytes, MAX_RESPONSE).await;
            }
        });
    }
}

#[derive(Clone)]
pub struct Client {
    pub socket: PathBuf,
    pub expected_uid: u32,
}
impl Client {
    pub async fn request(&self, request: ControlRequest) -> Result<ControlResponse> {
        self.request_checked(request, None).await
    }

    /// A supervisor must identify its own child, not merely a root-owned socket.
    pub async fn request_from_pid(
        &self,
        request: ControlRequest,
        expected_pid: u32,
    ) -> Result<ControlResponse> {
        if expected_pid == 0 || expected_pid > i32::MAX as u32 {
            bail!("invalid expected control process identity");
        }
        self.request_checked(request, Some(expected_pid)).await
    }

    async fn request_checked(
        &self,
        request: ControlRequest,
        expected_pid: Option<u32>,
    ) -> Result<ControlResponse> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(&self.socket)?;
        if !meta.file_type().is_socket()
            || meta.uid() != self.expected_uid
            || meta.permissions().mode() & 0o007 != 0
        {
            bail!("untrusted control socket");
        }
        let mut stream =
            tokio::time::timeout(IO_DEADLINE, UnixStream::connect(&self.socket)).await??;
        let peer = stream.peer_cred()?;
        if peer.uid() != self.expected_uid
            || expected_pid.is_some_and(|pid| peer.pid() != Some(pid as i32))
        {
            bail!("untrusted control daemon");
        }
        let response_deadline = request.operation.execution_deadline() + Duration::from_secs(5);
        let bytes = serde_json::to_vec(&request)?;
        if bytes.len() > MAX_REQUEST {
            bail!("control request too large");
        }
        tokio::time::timeout(IO_DEADLINE, async {
            stream.write_u32(bytes.len() as u32).await?;
            stream.write_all(&bytes).await?;
            Result::<()>::Ok(())
        })
        .await??;
        // Analysis and signature validation may take longer than transport I/O.
        let bytes = tokio::time::timeout(response_deadline, async {
            let length = stream.read_u32().await? as usize;
            if length == 0 || length > MAX_RESPONSE {
                bail!("control response too large");
            }
            let mut bytes = vec![0; length];
            tokio::time::timeout(IO_DEADLINE, stream.read_exact(&mut bytes)).await??;
            Result::<Vec<u8>>::Ok(bytes)
        })
        .await??;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// Bounded local readiness probe used only by the appliance supervisor.
pub async fn actuator_ready(socket: &Path, expected_pid: u32) -> Result<()> {
    let client = Client {
        socket: socket.to_owned(),
        expected_uid: 0,
    };
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        client.request_from_pid(
            ControlRequest {
                version: PROTOCOL_VERSION,
                credential: String::new(),
                client_ip: "127.0.0.1".parse()?,
                operation: Operation::Health,
                body: json!({}),
            },
            expected_pid,
        ),
    )
    .await
    .context("actuator readiness timed out")??;
    if response.status != 200 {
        bail!("actuator readiness probe returned HTTP {}", response.status);
    }
    if response.body.get("service").and_then(Value::as_str) != Some("aegis")
        || response.body.get("status").and_then(Value::as_str) != Some("running")
        || response.body.get("version").and_then(Value::as_str) != Some(crate::VERSION)
    {
        bail!("actuator readiness probe did not return the expected Aegis health identity");
    }
    Ok(())
}
