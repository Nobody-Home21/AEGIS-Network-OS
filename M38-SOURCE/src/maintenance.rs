//! Independent appliance recovery. Health is measured locally; an HTTP caller
//! cannot assert that an image or restored configuration is safe to confirm.
use crate::{
    backup, control, runtime, storage,
    updates::{BootHealth, Manager},
};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::BufReader,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::io::AsyncReadExt;

const RUN: &str = "/run/aegis";
const CONTROLLER: &str = "/var/lib/aegis/controller";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SystemOperation {
    Reboot {},
    Shutdown {},
    RestoreCommit { id: String },
    RestoreRollback { id: String },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema_version: u32,
    boot_id: String,
    ready_uptime: u64,
    operation: SystemOperation,
}
fn uptime() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0) as u64
}
fn boot_id() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
fn require_appliance_at(euid: libc::uid_t, marker_path: &Path) -> Result<()> {
    if euid != 0 {
        bail!("this operation requires the root appliance recovery service");
    }
    let marker = storage::read_bounded(marker_path, 64)
        .context("this operation requires the dedicated appliance marker")?;
    if std::str::from_utf8(&marker).ok().map(str::trim) != Some("AEGIS-DEDICATED-APPLIANCE") {
        bail!("this operation requires the dedicated appliance marker");
    }
    Ok(())
}
pub fn require_appliance() -> Result<()> {
    require_appliance_at(
        unsafe { libc::geteuid() },
        Path::new("/etc/aegis/appliance"),
    )
}
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn validate_request(r: &Request) -> Result<()> {
    if r.schema_version != 1 || r.boot_id != boot_id()? {
        bail!("system operation belongs to a different boot");
    }
    match &r.operation {
        SystemOperation::Reboot {} | SystemOperation::Shutdown {} => {}
        SystemOperation::RestoreCommit { id } | SystemOperation::RestoreRollback { id } => {
            if !valid_id(id) {
                bail!("invalid restore identity");
            }
        }
    }
    Ok(())
}
fn operation_lock() -> Result<fs::File> {
    storage::private_dir(Path::new(RUN))?;
    let f = storage::private_file(&Path::new(RUN).join("lifecycle-operation.guard"), false)?;
    f.try_lock_exclusive()
        .context("another system operation is active")?;
    Ok(f)
}
pub fn operation_pending() -> bool {
    Path::new(RUN).join("system-operation.json").exists()
        || Path::new(RUN)
            .join("system-operation.running.json")
            .exists()
}
pub fn queue(operation: SystemOperation) -> Result<()> {
    require_appliance()?;
    let _guard = operation_lock()?;
    let request = Request {
        schema_version: 1,
        boot_id: boot_id()?,
        ready_uptime: uptime().saturating_add(5),
        operation,
    };
    validate_request(&request)?;
    for file in ["system-operation.json", "system-operation.running.json"] {
        let p = Path::new(RUN).join(file);
        if p.exists() {
            let old: Request = serde_json::from_slice(&storage::read_bounded(&p, 4096)?)?;
            validate_request(&old)?;
            if old.operation == request.operation {
                return Ok(());
            }
            bail!("another system operation is already queued");
        }
    }
    storage::atomic_json(&Path::new(RUN).join("system-operation.json"), &request)
}
pub fn cancel_queued_reboot() -> Result<()> {
    require_appliance()?;
    let _guard = operation_lock()?;
    let path = Path::new(RUN).join("system-operation.json");
    if path.exists() {
        let r: Request = serde_json::from_slice(&storage::read_bounded(&path, 4096)?)?;
        if matches!(r.operation, SystemOperation::Reboot {}) {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

/// Fixed program and argument choices only. Never execute a model-supplied or
/// HTTP-supplied command, path, shell fragment or service name.
async fn service(action: &str) -> Result<()> {
    if !matches!(action, "start" | "stop") {
        bail!("invalid fixed service operation");
    }
    let mut child = tokio::process::Command::new("/etc/init.d/S40aegis")
        .arg(action)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    // Restore can cold-load the complete antivirus database after network,
    // STP and sensor preparation. Do not kill a healthy S40 start before its
    // own bounded actuator-readiness window has elapsed. Ordinary health
    // observations retain their independent short deadlines.
    let deadline = Duration::from_secs(if action == "start" {
        backup::RESTORE_STARTUP_WINDOW
    } else {
        90
    });
    let outcome = tokio::time::timeout(deadline, child.wait()).await;
    match outcome {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(_)) => bail!("appliance service {action} failed"),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => {
            let _ = child.kill().await;
            bail!("appliance service {action} timed out");
        }
    }
}

/// Invoked by the independent network monitor, which serializes all service
/// restarts. The request remains recoverable if the monitor dies after a stop.
pub async fn run_queued() -> Result<Value> {
    require_appliance()?;
    let _guard = operation_lock()?;
    let pending = Path::new(RUN).join("system-operation.json");
    let running = Path::new(RUN).join("system-operation.running.json");
    let path = if running.exists() {
        &running
    } else if pending.exists() {
        &pending
    } else {
        return Ok(json!({"ran":false}));
    };
    let request: Request = serde_json::from_slice(&storage::read_bounded(path, 4096)?)?;
    validate_request(&request)?;
    if request.ready_uptime > uptime() {
        return Ok(json!({"ran":false,"queued":true}));
    }
    if path == &pending {
        fs::rename(&pending, &running)?;
    }
    let state = Path::new(CONTROLLER);
    let result: Result<Value> = async {
        match &request.operation {
            SystemOperation::Reboot {} => {
                // Boot-slot state was already fsynced by the update manager.
                unsafe { libc::sync() };
                let status = tokio::process::Command::new("/bin/busybox")
                    .arg("reboot")
                    .stdin(Stdio::null())
                    .status()
                    .await?;
                if !status.success() {
                    bail!("reboot was not accepted by init");
                }
                Ok(json!({"reboot_requested":true}))
            }
            SystemOperation::Shutdown {} => {
                // Like the reboot path, dispatch is completed only by the
                // independent privileged monitor after its monotonic delay.
                unsafe { libc::sync() };
                let status = tokio::process::Command::new("/bin/busybox")
                    .arg("poweroff")
                    .stdin(Stdio::null())
                    .status()
                    .await?;
                if !status.success() {
                    bail!("shutdown was not accepted by init");
                }
                Ok(json!({"shutdown_requested":true}))
            }
            SystemOperation::RestoreCommit { id } | SystemOperation::RestoreRollback { id } => {
                let mut before = backup::restore_status(state)?;
                if before["id"] != id.as_str() {
                    bail!("queued restore identity is stale");
                }
                let commit = matches!(&request.operation, SystemOperation::RestoreCommit { .. });
                let phase = before["phase"].as_str().unwrap_or("");
                if matches!(phase, "confirmed" | "rolled_back") {
                    if !process_identity("controller.pid", "aegis", Some("actuator"), 0, false) {
                        service("start").await?;
                    }
                    return Ok(json!({"already_completed":true,"restore":before}));
                }
                if commit
                    && !matches!(
                        phase,
                        "staged" | "swapping" | "reverting" | "pending_health"
                    )
                    || !commit && !matches!(phase, "pending_health" | "swapping" | "reverting")
                {
                    bail!("queued restore phase changed");
                }
                service("stop").await?;
                if matches!(phase, "swapping" | "reverting") {
                    // The directory exchange may have happened before its
                    // completion journal reached storage. Resolve inode identity
                    // with writers stopped, then resume startup or rollback.
                    backup::recover_interrupted_restore(state)?;
                    before = backup::restore_status(state)?;
                }
                let phase = before["phase"].as_str().unwrap_or("");
                let changed = if commit {
                    if phase == "staged" {
                        backup::commit_restore(state, id).map(|v| json!(v))
                    } else {
                        Ok(before)
                    }
                } else if phase == "pending_health" {
                    backup::rollback_restore(state, id).map(|v| json!(v))
                } else {
                    Ok(before)
                };
                // Start the retained original configuration even if the swap
                // was rejected. Startup also reconciles interrupted journals.
                let restarted = service("start").await;
                let value = changed?;
                restarted?;
                if backup::restore_status(state)?["phase"] == "pending_health" {
                    backup::begin_restore_health(state, id)?;
                }
                Ok(json!({"restore":value,"restarted":true}))
            }
        }
    }
    .await;
    let record = match result {
        Ok(value) => {
            json!({"ran":true,"success":true,"operation":request.operation,"result":value,"checked_at":runtime::now()})
        }
        Err(error) => {
            json!({"ran":true,"success":false,"operation":request.operation,"error":error.to_string(),"checked_at":runtime::now()})
        }
    };
    storage::atomic_json(
        &Path::new(RUN).join("lifecycle-operation-result.json"),
        &record,
    )?;
    fs::remove_file(&running)?;
    Ok(record)
}

/// Local health pins the exact root-owned management certificate. This accepts
/// custom names without weakening provider TLS or accepting a different key.
#[derive(Debug)]
struct LocalCertificate {
    certificate: CertificateDer<'static>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}
impl ServerCertVerifier for LocalCertificate {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end.as_ref() != self.certificate.as_ref() {
            return Err(rustls::Error::General(
                "management certificate pin mismatch".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
pub async fn probe_management_https(certificate: &Path, port: u16) -> Result<()> {
    let pem = storage::read_bounded(certificate, 131072)?;
    let cert = rustls_pemfile::certs(&mut BufReader::new(pem.as_slice()))
        .next()
        .context("management certificate missing")??;
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(LocalCertificate {
        certificate: cert,
        algorithms: provider.signature_verification_algorithms,
    });
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()?;
    let mut response = client
        .get(format!("https://127.0.0.1:{port}/healthz"))
        .send()
        .await?
        .error_for_status()?;
    if response.status() != reqwest::StatusCode::OK {
        bail!("management health requires HTTP 200");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > 4096 {
            bail!("management health response exceeds limit");
        }
        body.extend_from_slice(&chunk);
    }
    let value: Value = serde_json::from_slice(&body)?;
    if value["service"] != "aegis"
        || value["status"] != "running"
        || value["version"] != crate::VERSION
    {
        bail!("management health identity does not match the running release");
    }
    Ok(())
}
fn process_identity(
    pidfile: &str,
    name: &str,
    argument: Option<&str>,
    uid: u32,
    zero_caps: bool,
) -> bool {
    let result = (|| -> Result<bool> {
        let pid = String::from_utf8(storage::read_bounded(&Path::new(RUN).join(pidfile), 32)?)?
            .trim()
            .parse::<u32>()?;
        if pid < 2 {
            return Ok(false);
        }
        let directory = PathBuf::from(format!("/proc/{pid}"));
        let command = fs::read(directory.join("cmdline"))?;
        let args = command
            .split(|b| *b == 0)
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>();
        if args.is_empty()
            || Path::new(std::str::from_utf8(args[0])?)
                .file_name()
                .and_then(|v| v.to_str())
                != Some(name)
            || argument.is_some_and(|v| args.get(1).copied() != Some(v.as_bytes()))
        {
            return Ok(false);
        }
        let status = fs::read_to_string(directory.join("status"))?;
        let ids = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .context("process UID missing")?
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if ids.len() != 4 || ids.iter().any(|v| *v != uid) {
            return Ok(false);
        }
        if zero_caps {
            for key in ["CapEff:", "CapPrm:", "CapAmb:"] {
                if status
                    .lines()
                    .find_map(|l| l.strip_prefix(key))
                    .is_none_or(|v| v.trim() != "0000000000000000")
                {
                    return Ok(false);
                }
            }
            if status
                .lines()
                .find_map(|l| l.strip_prefix("NoNewPrivs:"))
                .is_none_or(|v| v.trim() != "1")
            {
                return Ok(false);
            }
        }
        Ok(true)
    })();
    result.unwrap_or(false)
}
async fn fixed_output(binary: &str, args: &[&str], limit: u64) -> Result<Vec<u8>> {
    let mut child = tokio::process::Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut out = child
        .stdout
        .take()
        .context("command output missing")?
        .take(limit + 1);
    let mut bytes = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        out.read_to_end(&mut bytes).await?;
        if bytes.len() as u64 > limit {
            bail!("health command output exceeds bound");
        }
        if !child.wait().await?.success() {
            bail!("health command failed");
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(bytes),
        Ok(Err(e)) => {
            let _ = child.kill().await;
            Err(e)
        }
        Err(_) => {
            let _ = child.kill().await;
            bail!("health command timed out")
        }
    }
}
fn json_file(path: &Path, max: u64) -> Result<Value> {
    Ok(serde_json::from_slice(&storage::read_bounded(path, max)?)?)
}
async fn firewall_health() -> bool {
    let result = async {
        let bytes = fixed_output(
            "/usr/sbin/nft",
            &["-j", "list", "table", "inet", "aegis"],
            2 * 1024 * 1024,
        )
        .await?;
        let value: Value = serde_json::from_slice(&bytes)?;
        let records = value["nftables"]
            .as_array()
            .context("missing firewall records")?;
        for hook in ["input", "forward"] {
            if !records
                .iter()
                .any(|r| r["chain"]["hook"] == hook && r["chain"]["policy"] == "drop")
            {
                bail!("expected firewall base chain missing");
            }
        }
        fixed_output(
            "/usr/sbin/nft",
            &["list", "table", "inet", "aegis_access"],
            1024 * 1024,
        )
        .await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    result.is_ok()
}
async fn network_health(snapshot: &runtime::Snapshot) -> bool {
    let result = async {
        if Path::new(RUN).join("network-configuring").exists() {
            bail!("network reconciliation is running");
        }
        let observed = json_file(&Path::new(RUN).join("network-status.json"), 65536)?;
        if !matches!(observed["mode"].as_str(), Some("router" | "lan_only"))
            || observed["warnings"]
                .as_array()
                .is_none_or(|v| !v.is_empty())
        {
            bail!("network startup is not healthy");
        }
        let interface = observed["management_interface"]
            .as_str()
            .context("management interface missing")?;
        let address: IpAddr = observed["management_address"]
            .as_str()
            .context("management address missing")?
            .parse()?;
        if interface == "lo" || address.is_loopback() {
            bail!("no physical management interface is ready");
        }
        let binary = if Path::new("/usr/sbin/ip").is_file() {
            "/usr/sbin/ip"
        } else {
            "/sbin/ip"
        };
        let bytes = fixed_output(binary, &["-j", "address", "show"], 1024 * 1024).await?;
        let list: Value = serde_json::from_slice(&bytes)?;
        if !list
            .as_array()
            .context("interface list missing")?
            .iter()
            .any(|i| {
                i["ifname"] == interface
                    && i["addr_info"].as_array().is_some_and(|a| {
                        a.iter().any(|a| {
                            a["local"].as_str().and_then(|s| s.parse::<IpAddr>().ok())
                                == Some(address)
                        })
                    })
            })
        {
            bail!("management address is not installed");
        }
        let forwarding = observed["forwarding_enabled"]
            .as_bool()
            .context("forwarding mode missing")?;
        if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim()
            != if forwarding { "1" } else { "0" }
        {
            bail!("forwarding mode mismatch");
        }
        let address_conflict = observed["interfaces"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|i| i["source"] == "conflict"));
        let ipv6 = crate::extensions::ipv6_forwarding_required(
            &snapshot.policy,
            forwarding,
            address_conflict,
        );
        if fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")?.trim()
            != if ipv6 { "1" } else { "0" }
        {
            bail!("IPv6 forwarding mode mismatch");
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    result.is_ok()
}
fn services_health(snapshot: &runtime::Snapshot) -> bool {
    if !crate::services::healthy(&snapshot.policy) {
        return false;
    }
    if crate::extensions::services_degraded(Path::new(CONTROLLER), &snapshot.policy).unwrap_or(true)
    {
        return false;
    }
    if crate::extensions::dnsmasq_required(&snapshot.policy)
        && !process_identity(
            "dnsmasq.pid",
            "dnsmasq",
            Some("--conf-file=/run/aegis/dnsmasq.conf"),
            65534,
            false,
        )
    {
        return false;
    }
    if snapshot.policy.dns.dedicated_system_resolver_enabled()
        && !process_identity(
            "system-dns.pid",
            "dnsmasq",
            Some("--conf-file=/run/aegis/system-dns.conf"),
            65534,
            false,
        )
    {
        return false;
    }
    if crate::extensions::dhcpv6_required(&snapshot.policy)
        && !process_identity(
            "dhcpv6.pid",
            "dnsmasq",
            Some("--conf-file=/run/aegis/dhcpv6.conf"),
            65534,
            false,
        )
    {
        return false;
    }
    if snapshot.policy.ips.enabled {
        if !process_identity("sensor.pid", "suricata", None, 65530, false) {
            return false;
        }
        let status = match json_file(&Path::new(RUN).join("sensor-status.json"), 16384) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let rules = match storage::read_bounded(
            &Path::new(CONTROLLER).join("sensor/local.rules"),
            crate::detection::MAX_RULE_BYTES as u64,
        ) {
            Ok(v) => v,
            Err(_) => return false,
        };
        if status["status"] != "running"
            || status["hardening_verified"] != true
            || status["rules_sha256"] != storage::digest(&rules)
            || status["checked_at"].as_u64().is_none_or(|t| {
                t > runtime::now().saturating_add(2) || runtime::now().saturating_sub(t) > 30
            })
        {
            return false;
        }
        let pid = storage::read_bounded(&Path::new(RUN).join("sensor.pid"), 32)
            .ok()
            .and_then(|d| String::from_utf8(d).ok())
            .and_then(|s| s.trim().parse::<u32>().ok());
        if pid.is_none_or(|pid| crate::sensor::inspect(pid, snapshot.policy.ips.queue_num).is_err())
        {
            return false;
        }
    }
    true
}
async fn measure(state: &Path, write_probe: bool) -> (BootHealth, Value) {
    let snapshot = storage::read_bounded(&state.join("state.json"), storage::MAX_STATE)
        .ok()
        .and_then(|v| serde_json::from_slice::<runtime::Snapshot>(&v).ok());
    let status = async {
        let client = control::Client {
            socket: PathBuf::from("/run/aegis-control/control.sock"),
            expected_uid: 0,
        };
        let response = client
            .request(control::ControlRequest {
                version: control::PROTOCOL_VERSION,
                credential: runtime::read_token(state)?,
                client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                operation: control::Operation::Status,
                body: json!({}),
            })
            .await?;
        if response.status != 200
            || response.body["mutation_blocked"] != false
            || response.body["version"] != crate::VERSION
        {
            bail!("root actuator is not healthy");
        }
        Ok::<Value, anyhow::Error>(response.body)
    };
    let status = tokio::time::timeout(Duration::from_secs(2), status)
        .await
        .ok()
        .and_then(Result::ok);
    let port = fs::read_to_string(Path::new(RUN).join("https-port"))
        .ok()
        .and_then(|v| v.trim().parse().ok());
    let management = if let Some(port) = port {
        probe_management_https(&state.join("tls/server.crt"), port)
            .await
            .is_ok()
    } else {
        false
    } && process_identity("web.pid", "aegis", Some("web"), control::WEB_UID, true)
        && process_identity("controller.pid", "aegis", Some("actuator"), 0, false)
        && status.is_some();
    let firewall = firewall_health().await;
    let (networking, services, mut state_ok) = if let Some(s) = &snapshot {
        (
            network_health(s).await,
            services_health(s),
            s.schema_version == 1
                && s.policy.validate().is_ok()
                && status
                    .as_ref()
                    .is_some_and(|v| v["policy_revision"] == s.policy.revision),
        )
    } else {
        (false, false, false)
    };
    if state_ok && write_probe {
        let probe = state.join(".health-write-probe");
        state_ok = storage::atomic_bytes(&probe, b"AEGIS recovery health probe\n")
            .and_then(|_| {
                fs::remove_file(&probe)?;
                fs::File::open(state)?.sync_all()?;
                Ok(())
            })
            .is_ok();
    }
    let health = BootHealth {
        management,
        firewall,
        networking,
        state: state_ok,
        services,
    };
    let value = json!({"checks":health,"healthy":health.healthy(),"checked_at":runtime::now(),"uptime_seconds":uptime(),"basis":"local process identities, pinned HTTPS, authenticated actuator, kernel tables, interface addresses, service listeners and durable state"});
    (health, value)
}
/// A short separate process performs each observation. Network timeout recovery
/// never waits behind an LLM request, a UI connection, or this health probe.
pub async fn tick() -> Result<Value> {
    require_appliance()?;
    let state = Path::new(CONTROLLER);
    let restore = backup::restore_status(state)
        .unwrap_or_else(|_| json!({"error":"restore journal unavailable"}));
    let manager = Manager::open(state, true);
    let update_pending = manager
        .as_ref()
        .ok()
        .and_then(|m| m.status().ok())
        .is_some_and(|v| !v["pending"].is_null());
    let (health, mut observation) = measure(
        state,
        update_pending || restore["phase"] == "pending_health",
    )
    .await;
    if let Ok(manager) = manager {
        match manager.reconcile(health) {
            Ok(value) => {
                if value["requires_reboot"] == true {
                    queue(SystemOperation::Reboot {})?;
                }
                observation["update_pending"] = value["pending"].clone();
            }
            Err(error) => observation["update_error"] = json!(error.to_string()),
        }
    } else {
        observation["update_error"] = json!("update metadata unavailable");
    }
    if restore["phase"] == "pending_health" {
        if let Some(id) = restore["id"].as_str() {
            if restore["rollback_required"] == true {
                queue(SystemOperation::RestoreRollback { id: id.into() })?;
            } else if health.healthy() {
                backup::confirm_restore(state, id, health)?;
            }
        }
    }
    storage::atomic_json(&Path::new(RUN).join("lifecycle-health.json"), &observation)?;
    Ok(observation)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn appliance_guard_requires_root_and_exact_marker_contents() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("appliance");
        for contents in [
            b"AEGIS-DEDICATED-APPLIANCE".as_slice(),
            b"AEGIS-DEDICATED-APPLIANCE\n".as_slice(),
        ] {
            fs::write(&marker, contents).unwrap();
            require_appliance_at(0, &marker).unwrap();
            assert!(require_appliance_at(1000, &marker).is_err());
        }
        for contents in [
            b"".as_slice(),
            b"appliance".as_slice(),
            b"AEGIS-DEDICATED-APPLIANCE-OTHER".as_slice(),
            b"AEGIS-DEDICATED-APPLIANCE\nextra".as_slice(),
            b"AEGIS-DEDICATED-APPLIANCE\0".as_slice(),
            b"\xff".as_slice(),
        ] {
            fs::write(&marker, contents).unwrap();
            assert!(require_appliance_at(0, &marker).is_err());
        }
    }
    #[test]
    fn appliance_guard_rejects_missing_nonregular_and_oversized_markers() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("appliance");
        assert!(require_appliance_at(0, &marker).is_err());
        assert!(require_appliance_at(0, dir.path()).is_err());
        fs::write(
            &marker,
            format!("AEGIS-DEDICATED-APPLIANCE{}", " ".repeat(65)),
        )
        .unwrap();
        assert!(require_appliance_at(0, &marker).is_err());
        fs::write(&marker, "AEGIS-DEDICATED-APPLIANCE\n").unwrap();
        let link = dir.path().join("marker-link");
        std::os::unix::fs::symlink(&marker, &link).unwrap();
        assert!(require_appliance_at(0, &link).is_err());
    }
    #[test]
    fn restore_operations_have_only_bounded_identities() {
        assert!(valid_id(&"a".repeat(32)));
        assert!(!valid_id("../../state"));
        assert!(!valid_id(&"f".repeat(33)));
        assert!(
            serde_json::from_str::<SystemOperation>(r#"{"kind":"reboot","command":"rm"}"#).is_err()
        );
        assert!(serde_json::from_str::<SystemOperation>(
            r#"{"kind":"restore_commit","id":"x","path":"/etc"}"#
        )
        .is_err());
    }
    #[test]
    fn local_health_rejects_different_certificates() {
        let verifier = LocalCertificate {
            certificate: CertificateDer::from(vec![1, 2, 3]),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        };
        let name = ServerName::try_from("localhost").unwrap();
        assert!(verifier
            .verify_server_cert(
                &CertificateDer::from(vec![1, 2, 4]),
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(1))
            )
            .is_err());
    }
}
