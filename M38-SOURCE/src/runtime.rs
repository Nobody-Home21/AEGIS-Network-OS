//! The model has no actuator. All state changes enter this serialized broker.
use crate::{
    ai::ProviderConfig,
    policy::{self, ActiveAction, Evidence, Policy, Proposal},
    storage::{self, Audit},
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn new_id(prefix: &str) -> String {
    format!("{}-{:016x}", prefix, rand::random::<u64>())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalRecord {
    pub proposal: Proposal,
    pub status: String,
    pub created_at: u64,
    pub provider_id: Option<String>,
    pub explanation: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Feedback {
    pub id: String,
    pub action_id: String,
    pub label: String,
    pub note: String,
    pub action: String,
    pub target: String,
    pub zone: String,
    pub timestamp: u64,
    pub suppress_until: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceBaseline {
    pub address: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub event_count: u64,
    pub alert_count: u64,
    pub destinations: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingPolicy {
    pub id: String,
    pub previous: Policy,
    pub deadline: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplianceStartup {
    mode: StartupMode,
    management_interface: String,
    management_address: String,
    management_port: u16,
    message: String,
    interfaces: Vec<StartupInterface>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StartupMode {
    Setup,
    Router,
    #[serde(rename = "lan_only")]
    LanOnly,
    Offline,
    Conflict,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartupInterface {
    name: String,
    mac: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationStatus {
    status: String,
    message: String,
    device: String,
    phase: Option<String>,
    progress_percent: Option<u8>,
    eligible_disks: Option<u32>,
    blank_disks: Option<u32>,
    checked_at: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u32,
    pub generation: u64,
    pub policy: Policy,
    pub active_actions: Vec<ActiveAction>,
    pub evidence: Vec<Evidence>,
    pub proposals: Vec<ProposalRecord>,
    pub feedback: Vec<Feedback>,
    pub baselines: Vec<DeviceBaseline>,
    pub providers: Vec<ProviderConfig>,
    pub frozen: bool,
    pub pending_policy: Option<PendingPolicy>,
    pub inference_requests: Vec<u64>,
    pub last_analysis_fingerprint: String,
    pub last_analysis_at: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub task_runs: BTreeMap<crate::routing::Task, crate::routing::TaskRun>,
    #[serde(default)]
    pub adaptive_memory: crate::adaptive::Memory,
}

impl Snapshot {
    pub fn new(policy: Policy) -> Self {
        Self {
            schema_version: 1,
            generation: 1,
            policy,
            active_actions: vec![],
            evidence: vec![],
            proposals: vec![],
            feedback: vec![],
            baselines: vec![],
            providers: vec![],
            frozen: false,
            pending_policy: None,
            inference_requests: vec![],
            last_analysis_fingerprint: String::new(),
            last_analysis_at: 0,
            task_runs: BTreeMap::new(),
            adaptive_memory: Default::default(),
        }
    }
    fn bounded(&mut self) {
        if self.evidence.len() > 512 {
            let mut keep = std::collections::BTreeSet::new();
            // Reserve half the retention capacity for recent severe alerts.
            for (idx, _) in self
                .evidence
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, e)| e.severity >= self.policy.ai.min_severity)
                .take(256)
            {
                keep.insert(idx);
            }
            for (idx, _) in self.evidence.iter().enumerate().rev() {
                if keep.len() >= 512 {
                    break;
                }
                keep.insert(idx);
            }
            self.evidence = self
                .evidence
                .iter()
                .enumerate()
                .filter(|(idx, _)| keep.contains(idx))
                .map(|(_, e)| e.clone())
                .collect();
        }
        trim(&mut self.proposals, 128);
        trim(&mut self.feedback, 128);
        trim(&mut self.baselines, 256);
        trim(&mut self.inference_requests, 120);
    }
}
fn trim<T>(v: &mut Vec<T>, max: usize) {
    if v.len() > max {
        v.drain(..v.len() - max);
    }
}

fn archive_policy(dir: &Path, policy: &Policy) -> Result<()> {
    let history = dir.join("policy-history");
    storage::private_dir(&history)?;
    storage::atomic_json(
        &history.join(format!("revision-{}.json", policy.revision)),
        policy,
    )?;
    let mut files: Vec<(u64, PathBuf)> = fs::read_dir(&history)?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.strip_prefix("revision-")
                .and_then(|v| v.strip_suffix(".json"))
                .and_then(|v| v.parse::<u64>().ok())
                .map(|n| (n, e.path()))
        })
        .collect();
    files.sort_by_key(|v| v.0);
    if files.len() > 16 {
        for (_, path) in files.iter().take(files.len() - 16) {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn preserve_legacy_ssh_input(dir: &Path, kind: &str, bytes: &[u8]) -> Result<String> {
    if !matches!(kind, "policy" | "state") || bytes.len() as u64 > storage::MAX_STATE {
        bail!("invalid legacy SSH migration input");
    }
    let digest = storage::digest(bytes);
    let history = dir.join("migration-history");
    storage::private_dir(&history)?;
    let path = history.join(format!("legacy-ssh-{kind}-{digest}.json"));
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            if storage::read_bounded(&path, storage::MAX_STATE)? != bytes {
                bail!("legacy SSH migration history does not match its input digest");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            storage::atomic_bytes(&path, bytes)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(digest)
}

/// A text record protocol for the boot script. All values come from the typed
/// validated policy; consumers must use read/case and never evaluate shell text.
pub fn network_plan(p: &Policy) -> Result<String> {
    p.validate().map_err(anyhow::Error::msg)?;
    let lan = p
        .interfaces
        .iter()
        .find(|i| i.name == p.management.interface)
        .context("management interface missing")?;
    if !lan.addresses.iter().any(|a| {
        a.parse::<ipnet::IpNet>()
            .map(|n| n.addr().is_ipv4())
            .unwrap_or(false)
    }) {
        bail!("this boot profile requires an IPv4 LAN management address");
    }
    let mut out = String::new();
    let mut ipv6 = false;
    for i in &p.interfaces {
        out.push_str(&format!("interface {}\n", i.name));
        for address in &i.addresses {
            let net = address.parse::<ipnet::IpNet>()?;
            ipv6 |= net.addr().is_ipv6();
            out.push_str(&format!("address {} {}\n", i.name, net));
        }
        if i.dhcp_client {
            out.push_str(&format!("dhcp_client {}\n", i.name));
        }
    }
    out.push_str(&format!(
        "management {} {}\nhostname {}\nipv6_forwarding {}\ndnsmasq {}\ndhcpv6 {}\nsystem_dns {}\n",
        p.management.interface,
        p.management.https_port,
        p.hostname,
        u8::from(ipv6 || crate::extensions::ipv6_forwarding_required(p, false, false)),
        u8::from(crate::extensions::dnsmasq_required(p)),
        u8::from(crate::extensions::dhcpv6_required(p)),
        u8::from(p.dns.dedicated_system_resolver_enabled())
    ));
    out.push_str(&format!(
        "ips {} {}\n",
        u8::from(p.ips.enabled),
        p.ips.queue_num
    ));
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize)]
struct TelemetryHealth {
    configured: bool,
    file_present: bool,
    last_poll_at: u64,
    last_source_event_at: u64,
    backlog_bytes: u64,
    rejected_or_limited_records: u64,
    last_error: Option<String>,
    sensor: crate::telemetry::SensorHealthSnapshot,
    flow_sample: Option<FlowSampleHealth>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct FlowSampleHealth {
    pub present: bool,
    pub last_poll: u64,
    pub skipped_bytes: u64,
    pub excluded_records: u64,
    pub reader_error: bool,
    pub source_epoch: u64,
}

struct Inner {
    behavior: crate::behavior::Tracker,
    state: Snapshot,
    audit: Audit,
    last_error: Option<String>,
    mutation_blocked: bool,
    local_response_error: bool,
    telemetry: TelemetryHealth,
    service_restarts: Vec<Instant>,
    last_service_check: Option<Instant>,
}

fn network_audit_before(i: &mut Inner, event: &str, details: Value) -> Result<()> {
    if let Err(error) = i.audit.append(now(), event, details) {
        i.mutation_blocked = true;
        i.last_error = Some("network security audit append failed".into());
        return Err(error);
    }
    Ok(())
}

fn network_audit_after(i: &mut Inner, event: &str, mut result: Value) -> Value {
    // Once network.json is durable, an audit error must not turn a committed
    // operation into an apparent failure. Recovery remains available.
    match i.audit.append(now(), event, result.clone()) {
        Ok(()) => result["audit_recorded"] = true.into(),
        Err(_) => {
            i.mutation_blocked = true;
            i.last_error = Some("network change committed but its audit append failed".into());
            result["audit_recorded"] = false.into();
            result["warning"] = "The network operation was saved, but its audit entry failed. Further policy changes are paused; inspect storage and audit health from the local console.".into();
        }
    }
    result
}

#[derive(Clone)]
pub struct Runtime {
    inner: Arc<Mutex<Inner>>,
    dir: Arc<PathBuf>,
    apply: bool,
    nft_binary: Arc<PathBuf>,
    pub started: u64,
    pub(crate) defense_wake: Arc<tokio::sync::Notify>,
    pub inference_gate: Arc<tokio::sync::Semaphore>,
    _writer_lock: Arc<storage::ExclusiveLock>,
}

pub fn initialize(dir: &Path) -> Result<()> {
    initialize_with_mode(dir, false)
}

pub fn initialize_with_mode(dir: &Path, autonomous: bool) -> Result<()> {
    storage::private_dir(dir)?;
    let lock = storage::private_file(&dir.join("writer.lock"), false)?;
    fs2::FileExt::try_lock_exclusive(&lock)
        .context("another AEGIS writer is using this state directory")?;
    let _writer_lock = storage::ExclusiveLock::from_locked(lock);
    initialize_locked(dir, autonomous)
}

fn initialize_locked(dir: &Path, autonomous: bool) -> Result<()> {
    let policy_path = dir.join("policy.json");
    if !policy_path.exists() {
        let mut policy = Policy::example();
        if autonomous && !dir.join("state.json").exists() {
            policy.ai.mode = "autonomous".into();
        }
        storage::atomic_json(&policy_path, &policy)?;
    }
    let state_path = dir.join("state.json");
    let mut legacy_policy_digest = None;
    if !state_path.exists() {
        let original = storage::read_bounded(&policy_path, 1024 * 1024)?;
        let mut value: Value = serde_json::from_slice(&original)?;
        let migrated = policy::migrate_legacy_ssh_policy(&mut value);
        let mut policy: Policy = serde_json::from_value(value)?;
        policy.validate().map_err(anyhow::Error::msg)?;
        if migrated {
            policy.revision = policy
                .revision
                .checked_add(1)
                .context("revision exhausted")?;
            legacy_policy_digest = Some(preserve_legacy_ssh_input(dir, "policy", &original)?);
        }
        storage::atomic_json(&state_path, &Snapshot::new(policy))?;
    }
    let token_path = dir.join("token");
    if !token_path.exists() {
        let bytes: [u8; 32] = rand::random();
        storage::atomic_bytes(&token_path, format!("{}\n", hex::encode(bytes)).as_bytes())?;
    }
    let token = read_token(dir)?;
    if token.len() < 64 {
        bail!("admin token is too short");
    }
    let mut audit = Audit::open(dir)?;
    if let Some(digest) = legacy_policy_digest {
        audit.append(
            now(),
            "legacy_ssh_flag_disabled",
            json!({
                "source":"policy.json", "original_sha256":digest,
                "reason":"legacy port admission had no managed SSH authentication policy"
            }),
        )?;
    }
    Ok(())
}

pub fn read_token(dir: &Path) -> Result<String> {
    let path = dir.join("token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&path)?.permissions().mode() & 0o077 != 0 {
            bail!("token permissions must be 0600 or more restrictive");
        }
    }
    let t = String::from_utf8(storage::read_bounded(&path, 256)?)?
        .trim()
        .to_string();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid admin token format");
    }
    Ok(t)
}

impl Runtime {
    pub fn open(dir: &Path, apply: bool, nft_binary: PathBuf) -> Result<Self> {
        storage::private_dir(dir)?;
        let writer_lock = storage::private_file(&dir.join("writer.lock"), false)?;
        fs2::FileExt::try_lock_exclusive(&writer_lock).context(
            "another AEGIS writer is using this state directory; use its authenticated API",
        )?;
        let writer_lock = storage::ExclusiveLock::from_locked(writer_lock);
        initialize_locked(dir, false)?;
        if apply {
            let marker = fs::read_to_string("/etc/aegis/appliance").unwrap_or_default();
            if marker.trim() != "AEGIS-DEDICATED-APPLIANCE" {
                bail!("live apply requires the dedicated appliance marker; never enable this on a workstation");
            }
            let status = fs::read_to_string("/proc/self/status")?;
            let euid = status
                .lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .unwrap_or("unknown");
            if euid != "0" {
                bail!("live apply requires root on the dedicated appliance");
            }
            if !nft_binary.is_absolute() || !nft_binary.is_file() {
                bail!("nft executable must be an existing absolute path");
            }
        }
        let original_state = storage::read_bounded(&dir.join("state.json"), storage::MAX_STATE)?;
        let mut persisted: Value = serde_json::from_slice(&original_state)?;
        let migrated_current = persisted
            .get_mut("policy")
            .is_some_and(policy::migrate_legacy_ssh_policy);
        let migrated_previous = persisted
            .pointer_mut("/pending_policy/previous")
            .is_some_and(policy::migrate_legacy_ssh_policy);
        let mut state: Snapshot = serde_json::from_value(persisted)?;
        if state.schema_version != 1 {
            bail!("unsupported state schema");
        }
        state.policy.validate().map_err(anyhow::Error::msg)?;
        state.adaptive_memory.validate()?;
        crate::routing::validate(&state.providers)?;
        for p in &state.providers {
            p.validate().map_err(anyhow::Error::msg)?;
        }
        if state.providers.len() > 8
            || state.evidence.len() > 512
            || state.active_actions.len() > 1024
            || state.proposals.len() > 128
            || state.feedback.len() > 128
        {
            bail!("state collection exceeds safety bounds");
        }
        // Credential/reference pruning is a separate private two-file
        // transaction. Resolve its exact persisted-state identity before any
        // startup rollback, migration or expiry changes that identity.
        let credentials_recovered =
            crate::provider_credentials::recover_and_reconcile(dir, &state)?;
        // A restart never silently confirms a disruptive configuration change.
        if let Some(pending) = state.pending_policy.take() {
            archive_policy(dir, &state.policy)?;
            let revision = state
                .policy
                .revision
                .checked_add(1)
                .context("revision exhausted")?;
            state.policy = pending.previous;
            state.policy.revision = revision;
            state.generation = state
                .generation
                .checked_add(1)
                .context("generation exhausted")?;
        }
        let legacy_state_digest = if migrated_current || migrated_previous {
            state.policy.revision = state
                .policy
                .revision
                .checked_add(1)
                .context("revision exhausted")?;
            state.generation = state
                .generation
                .checked_add(1)
                .context("generation exhausted")?;
            Some(preserve_legacy_ssh_input(dir, "state", &original_state)?)
        } else {
            None
        };
        // The rollback policy is persisted input too, and must satisfy current
        // authentication and service invariants before any native activation.
        state.policy.validate().map_err(anyhow::Error::msg)?;
        state.active_actions.retain(|a| a.expires_at > now());
        let rules =
            crate::extensions::compile_nft(dir, &state.policy, &state.active_actions, now())?;
        let mut audit = Audit::open(dir)?;
        if credentials_recovered {
            audit.append(
                now(),
                "provider_credentials_recovered",
                json!({"generation":state.generation}),
            )?;
        }
        if let Some(digest) = legacy_state_digest {
            audit.append(
                now(),
                "legacy_ssh_flag_disabled",
                json!({
                    "source":"state.json", "original_sha256":digest,
                    "current_policy_changed":migrated_current,
                    "rollback_policy_changed":migrated_previous,
                    "reason":"legacy port admission had no managed SSH authentication policy"
                }),
            )?;
        }
        audit.append(now(),"controller_start",json!({"live_apply":apply,"generation":state.generation,"policy_revision":state.policy.revision}))?;
        let rt = Self {
            inner: Arc::new(Mutex::new(Inner {
                behavior: crate::behavior::Tracker::open(dir, &state, now()),
                state,
                audit,
                last_error: None,
                mutation_blocked: false,
                local_response_error: false,
                telemetry: TelemetryHealth::default(),
                service_restarts: vec![],
                last_service_check: None,
            })),
            dir: Arc::new(dir.to_path_buf()),
            apply,
            nft_binary: Arc::new(nft_binary),
            started: now(),
            defense_wake: Arc::new(tokio::sync::Notify::new()),
            inference_gate: Arc::new(tokio::sync::Semaphore::new(1)),
            _writer_lock: Arc::new(writer_lock),
        };
        let initial = rt.snapshot()?;
        rt.apply_stack(&initial, None, &rules)?;
        storage::atomic_json(&dir.join("state.json"), &initial)?;
        rt.write_generated(&initial)?;
        Ok(rt)
    }
    pub fn snapshot(&self) -> Result<Snapshot> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?
            .state
            .clone())
    }
    pub fn is_live(&self) -> bool {
        self.apply
    }
    pub fn directory(&self) -> &Path {
        self.dir.as_ref()
    }
    pub fn note_security_event(&self, event: &str) -> Result<()> {
        if !["admin_password_change_requested", "admin_password_changed"].contains(&event) {
            bail!("unknown security audit event");
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if let Err(error) = i.audit.append(now(), event, json!({"username":"admin"})) {
            i.mutation_blocked = true;
            i.last_error = Some("security audit append failed".into());
            return Err(error);
        }
        Ok(())
    }

    pub fn network_status(&self) -> Result<Value> {
        crate::network::view(self.directory(), &self.snapshot()?.policy, self.apply)
    }

    /// Serialize a bounded appliance-management operation with policy changes.
    /// The closure is compiled code; it never comes from the network or a model.
    pub fn administrative<T>(
        &self,
        event: &str,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.administrative_with_policy(event, |_| operation())
    }

    /// Provide the current policy without re-entering the runtime mutex.
    /// The guards, audit append and operation remain in one serialized scope.
    /// The closure must not call another method that acquires `inner`.
    pub fn administrative_with_policy<T>(
        &self,
        event: &str,
        operation: impl FnOnce(&Policy) -> Result<T>,
    ) -> Result<T> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if i.mutation_blocked
            || i.state.pending_policy.is_some()
            || crate::network::has_pending(self.directory())?
        {
            bail!("complete the pending change or resolve recovery errors before this operation");
        }
        if event.starts_with("utm_ca_") && i.state.policy.utm.enabled {
            bail!("disable UTM and confirm before changing its inspection CA");
        }
        if event.starts_with("detection_") || event == "nic_offload_requested" {
            self.ensure_configuration_change_allowed()?;
        }
        network_audit_before(&mut i, event, json!({"username":"admin"}))?;
        operation(&i.state.policy)
    }

    fn ensure_configuration_change_allowed(&self) -> Result<()> {
        if crate::backup::restore_status(self.directory())?["pending"] == true {
            bail!("finish or cancel the configuration restore before changing configuration");
        }
        if self.apply
            && (crate::maintenance::operation_pending()
                || !crate::updates::Manager::open(self.directory(), true)?.status()?["pending"]
                    .is_null())
        {
            bail!("finish or cancel the image update before changing configuration");
        }
        Ok(())
    }

    /// Remove only an unselected database while configuration and recovery
    /// writers are excluded. A pending rollback may still need its old file.
    pub fn delete_geo_database(&self, digest: &str, expected_revision: u64) -> Result<Value> {
        if !crate::geo::valid_digest(digest) {
            bail!("invalid country database identity");
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_service_change_allowed(&i, expected_revision)?;
        if i.state.policy.geo.database_sha256.as_deref() == Some(digest)
            || i.state.policy.geo.ipv6_database_sha256.as_deref() == Some(digest)
        {
            bail!("the selected country database cannot be removed; select a replacement and confirm first");
        }
        network_audit_before(
            &mut i,
            "geo_database_removal_requested",
            json!({"sha256":digest}),
        )?;
        crate::geo::remove_database(self.directory(), digest)?;
        Ok(network_audit_after(
            &mut i,
            "geo_database_removed",
            json!({"removed":true,"sha256":digest}),
        ))
    }

    pub fn services_status(&self) -> Result<Value> {
        Ok(crate::services::status(
            &self.snapshot()?.policy,
            self.apply,
        ))
    }

    /// DNS and DHCP changes share the network manager's independently supervised
    /// restart and rollback. A policy-only nft transaction cannot activate them.
    pub fn configure_services(
        &self,
        dns: policy::DnsConfig,
        dhcp: Vec<policy::DhcpPool>,
        dhcp_reservations: Vec<policy::DhcpReservation>,
        expected_revision: u64,
    ) -> Result<Value> {
        self.configure_services_with_switch(dns, dhcp, dhcp_reservations, None, expected_revision)
    }

    pub fn configure_services_with_switch(
        &self,
        dns: policy::DnsConfig,
        dhcp: Vec<policy::DhcpPool>,
        dhcp_reservations: Vec<policy::DhcpReservation>,
        dhcpv4_enabled: Option<bool>,
        expected_revision: u64,
    ) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_service_change_allowed(&i, expected_revision)?;
        let mut candidate = i.state.policy.clone();
        candidate.dns = dns;
        if let Some(enabled) = dhcpv4_enabled {
            candidate.dhcpv4_enabled = Some(enabled);
        }
        candidate.dhcp = dhcp;
        candidate.dhcp_reservations = dhcp_reservations;
        if candidate.dns.local_domain != i.state.policy.dns.local_domain {
            let previous_name = format!(
                "{}.{}",
                i.state.policy.hostname, i.state.policy.dns.local_domain
            );
            let management_addresses = i
                .state
                .policy
                .effective_interfaces()
                .iter()
                .filter(|interface| interface.name == i.state.policy.management.interface)
                .flat_map(|interface| &interface.addresses)
                .filter_map(|address| address.parse::<ipnet::IpNet>().ok())
                .map(|net| net.addr())
                .collect::<Vec<_>>();
            // Move every managed address in place, preserving automatic PTR
            // precedence and both address families. Operator-owned names stay.
            let name = format!("{}.{}", candidate.hostname, candidate.dns.local_domain);
            let existing = candidate
                .dns
                .local_records
                .iter()
                .filter(|r| r.name.eq_ignore_ascii_case(&name))
                .filter_map(|r| r.address.parse::<std::net::IpAddr>().ok())
                .collect::<Vec<_>>();
            let mut moved = Vec::new();
            candidate.dns.local_records.retain_mut(|record| {
                let address = record.address.parse::<std::net::IpAddr>().ok();
                let managed = record.name.eq_ignore_ascii_case(&previous_name)
                    && address.is_some_and(|ip| management_addresses.contains(&ip));
                if managed {
                    let address = address.expect("managed address was parsed");
                    moved.push(address);
                    if existing.contains(&address) {
                        return false;
                    }
                    record.name = name.clone();
                }
                true
            });
            if !moved.is_empty() {
                let old_owner_retained = candidate
                    .dns
                    .local_records
                    .iter()
                    .any(|r| r.name.eq_ignore_ascii_case(&previous_name));
                // A remaining operator address makes the old name ambiguous:
                // leave its CNAME/SRV references attached to that explicit name.
                if !old_owner_retained {
                    for record in &mut candidate.dns.aliases {
                        if record.target.eq_ignore_ascii_case(&previous_name) {
                            record.target = name.clone();
                        }
                    }
                    for record in &mut candidate.dns.srv_records {
                        if record.target.eq_ignore_ascii_case(&previous_name) {
                            record.target = name.clone();
                        }
                    }
                }
                for record in &mut candidate.dns.ptr_records {
                    if record.target.eq_ignore_ascii_case(&previous_name)
                        && (!old_owner_retained
                            || record
                                .address
                                .parse::<std::net::IpAddr>()
                                .is_ok_and(|ip| moved.contains(&ip)))
                    {
                        record.target = name.clone();
                    }
                }
            }
        }
        candidate.validate().map_err(anyhow::Error::msg)?;
        if candidate == i.state.policy {
            return Ok(json!({"changed":false,"policy_revision":candidate.revision}));
        }
        let config = policy::compile_dnsmasq(&candidate).map_err(anyhow::Error::msg)?;
        let ipv6_config = policy::compile_dhcpv6(&candidate).map_err(anyhow::Error::msg)?;
        let system_config = policy::compile_system_dns(&candidate).map_err(anyhow::Error::msg)?;
        if self.apply {
            crate::services::validate_native_config(self.directory(), &config)?;
            crate::services::validate_native_config(self.directory(), &ipv6_config)?;
            crate::services::validate_native_config(self.directory(), &system_config)?;
        }
        let details = json!({"dns_enabled":candidate.dns.enabled,"system_dns_enabled":candidate.dns.system_resolver_enabled(),"dhcpv4_enabled":candidate.dhcpv4_server_enabled(),"dhcp_pools":candidate.dhcp.len(),"dhcp_reservations":candidate.dhcp_reservations.len()});
        self.stage_service_policy(&mut i, candidate, "services", details, true)
    }

    /// Kept for older clients; the typed inspection editor also configures
    /// interfaces, queue number and fail-open behavior using the same lifecycle.
    pub fn configure_sensor(&self, enabled: bool, expected_revision: u64) -> Result<Value> {
        let mut ips = self.snapshot()?.policy.ips;
        ips.enabled = enabled;
        self.configure_inspection(ips, expected_revision)
    }

    pub fn configure_advanced(
        &self,
        config: crate::advanced::AdvancedConfig,
        expected: u64,
    ) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_service_change_allowed(&i, expected)?;
        // Omitted fields in an older mutation retain the current service
        // switches. Legacy on-disk deserialization remains unchanged, but an
        // edited interface row cannot silently re-enable a disabled service.
        let mut config = config;
        if config.dhcpv6_enabled.is_none() {
            config.dhcpv6_enabled = Some(i.state.policy.advanced.dhcpv6_server_enabled());
        }
        if config.router_advertisements_enabled.is_none() {
            config.router_advertisements_enabled =
                Some(i.state.policy.advanced.router_advertisements_enabled());
        }
        let mut candidate = i.state.policy.clone();
        candidate.advanced = config;
        candidate.validate().map_err(anyhow::Error::msg)?;
        if candidate == i.state.policy {
            return Ok(json!({"changed":false,"policy_revision":candidate.revision}));
        }
        crate::extensions::hydrate_secrets(self.directory(), &candidate, self.apply)?;
        crate::advanced::preflight(
            &candidate.advanced,
            &candidate,
            &crate::extensions::advanced_paths(self.directory(), self.apply),
            self.apply,
        )?;
        if self.apply {
            crate::services::validate_native_config(
                self.directory(),
                &policy::compile_dnsmasq(&candidate).map_err(anyhow::Error::msg)?,
            )?;
            crate::services::validate_native_config(
                self.directory(),
                &policy::compile_dhcpv6(&candidate).map_err(anyhow::Error::msg)?,
            )?;
        }
        self.stage_service_policy(
            &mut i,
            candidate,
            "operational_services",
            json!({"controlled_restart":true}),
            false,
        )
    }

    pub fn configure_ssh(
        &self,
        enabled: bool,
        config: crate::ssh::SshConfig,
        expected: u64,
    ) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_service_change_allowed(&i, expected)?;
        let mut candidate = i.state.policy.clone();
        candidate.management.ssh_enabled = enabled;
        candidate.management.ssh = config;
        candidate.validate().map_err(anyhow::Error::msg)?;
        if candidate == i.state.policy {
            return Ok(json!({"changed":false,"policy_revision":candidate.revision}));
        }
        crate::extensions::hydrate_secrets(self.directory(), &candidate, self.apply)?;
        crate::advanced::preflight(
            &candidate.advanced,
            &candidate,
            &crate::extensions::advanced_paths(self.directory(), self.apply),
            self.apply,
        )?;
        let details = json!({
            "enabled":enabled,
            "authorized_key_count":candidate.management.ssh.authorized_keys.len(),
            "password_authentication":candidate.management.ssh.password_authentication,
            "controlled_restart":true
        });
        self.stage_service_policy(&mut i, candidate, "management_ssh", details, false)
    }

    pub fn configure_inspection(
        &self,
        ips: policy::IpsConfig,
        expected_revision: u64,
    ) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_service_change_allowed(&i, expected_revision)?;
        let mut candidate = i.state.policy.clone();
        candidate.ips = ips;
        candidate.validate().map_err(anyhow::Error::msg)?;
        if candidate == i.state.policy {
            return Ok(
                json!({"changed":false,"enabled":candidate.ips.enabled,"policy_revision":candidate.revision}),
            );
        }
        if candidate.ips.enabled {
            let rules = storage::read_bounded(
                &self.dir.join("sensor/local.rules"),
                crate::detection::MAX_RULE_BYTES as u64,
            )?;
            if rules.is_empty() {
                bail!("activate a validated ruleset before enabling inspection");
            }
            let status =
                crate::detection::DetectionStore::new(self.directory(), self.apply).status()?;
            if status["active_id"].is_null()
                || status["installed_file_drift"] == true
                || status["recovery_pending"] == true
            {
                bail!("activate a managed validated ruleset before enabling inspection");
            }
        }
        let enabled = candidate.ips.enabled;
        let details = serde_json::to_value(&candidate.ips)?;
        let mut result =
            self.stage_service_policy(&mut i, candidate, "inspection", details, false)?;
        result["enabled"] = json!(enabled);
        Ok(result)
    }

    fn ensure_service_change_allowed(&self, i: &Inner, expected_revision: u64) -> Result<()> {
        self.ensure_configuration_change_allowed()?;
        if i.mutation_blocked
            || i.state.pending_policy.is_some()
            || crate::network::has_pending(self.directory())?
        {
            bail!(
                "complete the pending change or resolve recovery errors before changing services"
            );
        }
        if i.state.policy.revision != expected_revision {
            bail!("policy revision conflict; reload before saving");
        }
        Ok(())
    }

    fn stage_service_policy(
        &self,
        i: &mut Inner,
        mut candidate: Policy,
        operation: &str,
        details: Value,
        synchronize_dhcp: bool,
    ) -> Result<Value> {
        candidate.revision = i
            .state
            .policy
            .revision
            .checked_add(1)
            .context("policy revision exhausted")?;
        // Validate the firewall side of DNS/DHCP listeners and inspection before
        // creating a durable restart transaction, including active AI actions.
        crate::extensions::compile_nft(
            self.directory(),
            &candidate,
            &i.state.active_actions,
            now(),
        )?;
        let _service_guard = if self.apply {
            let f = storage::private_file(Path::new("/run/aegis/network-service.guard"), false)?;
            fs2::FileExt::try_lock_exclusive(&f).context("another network operation is active")?;
            Some(f)
        } else {
            None
        };
        let view = crate::network::view(self.directory(), &i.state.policy, self.apply)?;
        let mut config: crate::network::NetworkConfig =
            serde_json::from_value(view["config"].clone())?;
        if synchronize_dhcp {
            for interface in &mut config.interfaces {
                let was_active = i
                    .state
                    .policy
                    .dhcp
                    .iter()
                    .any(|p| p.interface == interface.name);
                let will_be_active = candidate.dhcp.iter().any(|p| p.interface == interface.name);
                if was_active || will_be_active {
                    interface.dhcp_server = will_be_active;
                }
            }
            // A temporarily leased fallback LAN can have an inactive server
            // preference; a DNS-only save must not silently clear that flag.
        }
        network_audit_before(i, &format!("{operation}_change_requested"), details.clone())?;
        let mut result = crate::network::stage(
            self.directory(),
            &i.state.policy,
            config.clone(),
            config.revision,
            self.apply,
        )?;
        if synchronize_dhcp {
            if let Err(error) = crate::network::record_service_pools(self.directory(), &candidate) {
                let _ = crate::network::request_rollback(self.directory());
                return Err(error);
            }
        }
        let mut next = i.state.clone();
        next.policy = candidate;
        if let Err(error) = self.commit(
            i,
            next,
            &format!("{operation}_change_staged"),
            details,
            false,
        ) {
            let _ = crate::network::request_rollback(self.directory());
            return Err(error);
        }
        result["changed"] = json!(true);
        result["policy_revision"] = json!(i.state.policy.revision);
        result["confirmation_workspace"] = json!("interfaces");
        Ok(result)
    }

    pub fn stage_network(
        &self,
        config: crate::network::NetworkConfig,
        expected: u64,
    ) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_configuration_change_allowed()?;
        if i.mutation_blocked || i.state.pending_policy.is_some() {
            bail!("resolve the current policy confirmation or recovery condition before changing interfaces");
        }
        let preview = if self.apply {
            None
        } else {
            let mut policy =
                crate::network::preview_lab_policy(self.directory(), &i.state.policy, &config)?;
            if policy != i.state.policy {
                policy.revision = i
                    .state
                    .policy
                    .revision
                    .checked_add(1)
                    .context("policy revision exhausted")?;
                Some(policy)
            } else {
                None
            }
        };
        network_audit_before(
            &mut i,
            "network_stage_requested",
            json!({"expected_revision":expected}),
        )?;
        let mut result = crate::network::stage(
            self.directory(),
            &i.state.policy,
            config,
            expected,
            self.apply,
        )?;
        if let Some(policy) = preview {
            if let Err(error) = crate::network::record_lab_applied(self.directory(), &policy) {
                let _ = crate::network::request_rollback(self.directory());
                return Err(error);
            }
            let mut next = i.state.clone();
            next.policy = policy;
            // Match the appliance manager: an address/topology transition
            // invalidates temporary evidence scopes and needs fresh evidence.
            let withdrawn = next.active_actions.len();
            next.active_actions.clear();
            for proposal in &mut next.proposals {
                if proposal.status == "active" {
                    proposal.status = "withdrawn".into();
                    proposal.explanation =
                        "Network addressing or topology changed; fresh scoped evidence is required"
                            .into();
                }
            }
            if let Err(error) = self.commit(
                &mut i,
                next,
                "lab_network_policy_staged",
                json!({"temporary_actions_withdrawn":withdrawn}),
                false,
            ) {
                let _ = crate::network::request_rollback(self.directory());
                return Err(error);
            }
            result["policy_revision"] = json!(i.state.policy.revision);
        }
        Ok(network_audit_after(&mut i, "network_staged", result))
    }

    pub fn mark_network_ready(&self) -> Result<()> {
        if !self.apply {
            return Ok(());
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if i.mutation_blocked {
            bail!("controller recovery is incomplete");
        }
        if !crate::services::healthy(&i.state.policy) {
            bail!("configured DNS/DHCP service processes or sockets are not ready");
        }
        network_audit_before(&mut i, "network_readiness_checked", json!({}))?;
        if let Some(receipt) = crate::network::mark_ready(self.directory())? {
            network_audit_after(&mut i, "network_services_ready", receipt);
            if i.mutation_blocked {
                bail!("network readiness could not be audited");
            }
        }
        Ok(())
    }

    pub fn confirm_network(&self, id: &str) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if i.mutation_blocked {
            bail!("resolve audit or recovery errors before confirming; rollback remains available");
        }
        network_audit_before(&mut i, "network_confirmation_requested", json!({"id":id}))?;
        let result = crate::network::confirm(self.directory(), id)?;
        Ok(network_audit_after(&mut i, "network_confirmed", result))
    }

    pub fn rollback_network(&self) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let mut result = crate::network::request_rollback(self.directory())?;
        if !self.apply {
            if let Some(mut previous) = crate::network::pending_previous_policy(self.directory())? {
                previous.revision = i.state.policy.revision;
                if previous != i.state.policy {
                    previous.revision = previous
                        .revision
                        .checked_add(1)
                        .context("policy revision exhausted")?;
                    let mut next = i.state.clone();
                    next.policy = previous;
                    next.bounded();
                    next.generation = i
                        .state
                        .generation
                        .checked_add(1)
                        .context("generation exhausted")?;
                    // Recovery must remain available when audit storage failed.
                    // Only the transaction's previously durable policy can enter
                    // this path; normal mutation gates remain unchanged. The
                    // final network audit below reports any audit failure and
                    // keeps mutations blocked after the recovery write.
                    storage::atomic_json(&self.dir.join("state.json"), &next)?;
                    i.state = next;
                    let _ = fs::remove_file(self.dir.join("pending-state.json"));
                    match self.write_generated(&i.state) {
                        Ok(()) => result["generated_refreshed"] = true.into(),
                        Err(error) => {
                            i.last_error = Some(format!("rollback saved but generated configuration refresh failed: {error}"));
                            result["generated_refreshed"] = false.into();
                            result["warning"] = "The policy was restored, but its generated preview files could not be refreshed. Inspect storage health from the local console.".into();
                        }
                    }
                }
            }
            crate::network::rollback_lab(self.directory())?;
        }
        Ok(network_audit_after(
            &mut i,
            "network_rollback_requested",
            result,
        ))
    }

    /// Called with the controller stopped by the appliance's network manager.
    /// The exclusive writer lock is still held, and no shell text is accepted.
    pub(crate) fn install_network_policy(&self, mut policy: Policy, event: &str) -> Result<()> {
        if self.apply {
            bail!("network policy installation requires a stopped service");
        }
        policy.validate().map_err(anyhow::Error::msg)?;
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        policy.revision = i.state.policy.revision;
        if policy == i.state.policy {
            return Ok(());
        }
        policy.revision = policy
            .revision
            .checked_add(1)
            .context("revision exhausted")?;
        let mut next = i.state.clone();
        next.policy = policy;
        next.pending_policy = None;
        let withdrawn = next.active_actions.len();
        next.active_actions.clear();
        for p in &mut next.proposals {
            if p.status == "active" {
                p.status = "withdrawn".into();
                p.explanation =
                    "Network addressing or topology changed; fresh scoped evidence is required"
                        .into();
            }
        }
        self.commit(
            &mut i,
            next,
            event,
            json!({"temporary_actions_withdrawn":withdrawn}),
            false,
        )
    }

    /// Reader health is transient operational state, not evidence of sensor
    /// coverage or a model decision. It does not cause flash writes per poll.
    pub fn note_telemetry(
        &self,
        present: bool,
        backlog: u64,
        dropped: usize,
        last_source: u64,
        error: Option<String>,
        sensor: crate::telemetry::SensorHealthSnapshot,
    ) -> Result<()> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        i.telemetry.configured = true;
        i.telemetry.file_present = present;
        i.telemetry.last_poll_at = now();
        i.telemetry.backlog_bytes = backlog;
        i.telemetry.rejected_or_limited_records = i
            .telemetry
            .rejected_or_limited_records
            .saturating_add(dropped as u64);
        i.telemetry.last_source_event_at = i.telemetry.last_source_event_at.max(last_source);
        i.telemetry.last_error = error;
        i.telemetry.sensor = sensor;
        Ok(())
    }

    pub(crate) fn note_flow_sample(&self, health: FlowSampleHealth) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.telemetry.flow_sample = Some(health);
        }
    }

    pub fn status(&self) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        i.telemetry.sensor.refresh(now());
        // Boot-managed status is informational. Lab instances never read or
        // expose the host's appliance runtime files.
        let startup = if self.apply {
            storage::read_bounded(Path::new("/run/aegis/startup.json"), 16 * 1024)
                .ok()
                .and_then(|data| serde_json::from_slice::<ApplianceStartup>(&data).ok())
        } else {
            None
        };
        let installation = if self.apply {
            storage::read_bounded(Path::new("/run/aegis/install-status.json"), 16 * 1024)
                .ok()
                .and_then(|data| serde_json::from_slice::<InstallationStatus>(&data).ok())
        } else {
            None
        };
        Ok(
            json!({"autonomous_response":crate::autonomy::report(&i.state, now(), i.local_response_error),"behavior_cache":i.behavior.cache_status,"behavior":i.behavior.model.report(i.state.policy.adaptive.enabled, now()),"product":"AEGIS Network OS","version":crate::VERSION,"execution_mode":if self.apply{"appliance"}else{"lab"},"live_enforcement":self.apply,"sdwan":crate::sdwan_routes::status(self.apply),"startup":startup,"installation":installation,"uptime_seconds":now().saturating_sub(self.started),"generation":i.state.generation,"policy_revision":i.state.policy.revision,"autonomy_mode":i.state.policy.ai.mode,"frozen":i.state.frozen,"active_actions":i.state.active_actions.len(),"evidence_count":i.state.evidence.len(),"proposal_count":i.state.proposals.len(),"provider_count":i.state.providers.len(),"pending_policy":i.state.pending_policy,"last_error":i.last_error,"mutation_blocked":i.mutation_blocked,"telemetry":i.telemetry,"limits":{"max_evidence":512,"max_proposals":128,"max_provider_requests_per_hour":60,"eve_poll_seconds":2,"eve_bytes_per_poll":131072,"eve_events_per_poll":64},"capabilities":{"firewall_compiler":true,"ipv4":true,"ipv6":true,"live_nft_apply":self.apply,"dns_dhcp_config":true,"independent_system_dns_config":true,"typed_dns_records":true,"dhcp_classless_route_options":true,"static_routes_config":true,"bridge_vlan_config":true,"live_network_reconfiguration":self.apply,"automatic_weight_training":false,"behavioral_auto_containment":true,"adaptive_pattern_memory":true,"corroborated_content_containment":true,"geo_database_upload":true,"qos_htb_fq_codel":true,"squid_tls_icap":true,"clamav_full_object_scan":true,"redis_verdict_metadata":true,"dhcp_relay":true,"ipv6_ra_dhcpv6_pd":true,"nts_time":true,"wireguard":true,"dynamic_routing":true,"vrf":true,"ha_vrrp_conntrack":true,"managed_ssh":true,"bedrock_native":false}}),
        )
    }

    fn write_generated(&self, s: &Snapshot) -> Result<()> {
        let path = self.dir.join("generated");
        storage::private_dir(&path)?;
        storage::atomic_bytes(
            &path.join("firewall.nft"),
            crate::extensions::compile_nft(self.directory(), &s.policy, &s.active_actions, now())?
                .as_bytes(),
        )?;
        storage::atomic_bytes(
            &path.join("dnsmasq.conf"),
            policy::compile_dnsmasq(&s.policy)
                .map_err(anyhow::Error::msg)?
                .as_bytes(),
        )?;
        storage::atomic_bytes(
            &path.join("dhcpv6.conf"),
            policy::compile_dhcpv6(&s.policy)
                .map_err(anyhow::Error::msg)?
                .as_bytes(),
        )?;
        storage::atomic_bytes(
            &path.join("system-dns.conf"),
            policy::compile_system_dns(&s.policy)
                .map_err(anyhow::Error::msg)?
                .as_bytes(),
        )?;
        storage::atomic_json(&path.join("policy.json"), &s.policy)?;
        crate::extensions::write_generated(self.directory(), &s.policy)?;
        Ok(())
    }

    fn apply_nft(&self, rules: &str) -> Result<()> {
        if !self.apply {
            return Ok(());
        }
        let path = self.dir.join(".candidate.nft");
        storage::atomic_bytes(&path, rules.as_bytes())?;
        // Allow larger atomic nft transactions more time while bounding both passes.
        let budget = Duration::from_secs((8 + rules.len() as u64 / (4 * 1024 * 1024)).min(180));
        let result = (|| -> Result<()> {
            let candidate = path.to_str().context("invalid config path")?;
            run_bounded_command(&self.nft_binary, &["-c", "-f", candidate], &self.dir, budget)?;
            run_bounded_command(&self.nft_binary, &["-f", candidate], &self.dir, budget)
        })();
        let _ = fs::remove_file(path);
        result
    }

    fn apply_stack(&self, next: &Snapshot, previous: Option<&Policy>, rules: &str) -> Result<()> {
        if self.apply {
            crate::granular_firewall::native_preflight(&next.policy.granular_rules)?;
        }
        self.apply_nft(rules)?;
        crate::extensions::transition(
            self.directory(),
            previous,
            &next.policy,
            &next.active_actions,
            now(),
            self.apply,
        )
    }

    fn commit(
        &self,
        i: &mut Inner,
        mut next: Snapshot,
        event: &str,
        details: Value,
        network: bool,
    ) -> Result<()> {
        if i.mutation_blocked {
            bail!("mutations paused after an audit or recovery failure; use the recovery console");
        }
        next.bounded();
        next.generation = i
            .state
            .generation
            .checked_add(1)
            .context("generation exhausted")?;
        let data = serde_json::to_vec(&next)?;
        if data.len() as u64 > storage::MAX_STATE {
            bail!("state exceeds maximum size");
        }
        let candidate = self.dir.join("pending-state.json");
        storage::atomic_json(&candidate, &next)?;
        if next.policy != i.state.policy {
            archive_policy(&self.dir, &i.state.policy)?;
        }
        if let Err(e)=i.audit.append(now(),"prepare",json!({"operation":event,"generation":next.generation,"state_hash":storage::digest(&data),"details":details})) {i.mutation_blocked=true;i.last_error=Some(format!("audit prepare failed: {e}"));return Err(e);}
        if network {
            let rules = crate::extensions::compile_delta(
                self.directory(),
                &next.policy,
                &i.state.policy,
                &next.active_actions,
                now(),
            )?;
            if let Err(error) = self.apply_stack(&next, Some(&i.state.policy), &rules) {
                let restore = crate::extensions::compile_nft(
                    self.directory(),
                    &i.state.policy,
                    &i.state.active_actions,
                    now(),
                )
                .and_then(|rules| self.apply_stack(&i.state, None, &rules));
                if let Err(recovery) = restore {
                    i.mutation_blocked = true;
                    i.last_error = Some(format!("CRITICAL: enforcement failed ({error}); complete recovery failed ({recovery})"));
                    let _ = i.audit.append(now(), "enforcement_recovery_failed", json!({"operation":event,"reason":error.to_string(),"recovery":recovery.to_string()}));
                    bail!("enforcement outcome requires recovery; mutations paused: {recovery}");
                }
                i.last_error = Some(format!(
                    "enforcement rejected and prior policy restored: {error}"
                ));
                if let Err(audit_error) = i.audit.append(
                    now(),
                    "apply_rejected",
                    json!({"operation":event,"reason":error.to_string(),"recovered":true}),
                ) {
                    i.mutation_blocked = true;
                    return Err(audit_error);
                }
                let _ = fs::remove_file(candidate);
                return Err(error);
            }
        }
        let persist = (|| -> Result<()> {
            if event == "policy_stage" {
                if let Some(pending) = &mut next.pending_policy {
                    pending.deadline = now().saturating_add(90);
                }
                storage::atomic_json(&candidate, &next)?;
                if let Err(e)=i.audit.append(now(),"policy_enforcement_ready",json!({"generation":next.generation,"pending_policy":next.pending_policy.as_ref().map(|p|json!({"id":p.id,"deadline":p.deadline})),"state_hash":storage::digest(&serde_json::to_vec(&next)?)})) {i.mutation_blocked=true;return Err(e);}
            }
            storage::atomic_json(&self.dir.join("state.json"), &next)
        })();
        if let Err(error) = persist {
            if network {
                let restore = crate::extensions::compile_nft(
                    self.directory(),
                    &i.state.policy,
                    &i.state.active_actions,
                    now(),
                )
                .and_then(|rules| self.apply_stack(&i.state, None, &rules));
                if let Err(recovery) = restore {
                    i.mutation_blocked = true;
                    i.last_error = Some(format!(
                        "CRITICAL: persistence and enforcement recovery failed: {recovery}"
                    ));
                    bail!("state persistence failed and complete enforcement rollback failed; use recovery console");
                }
            }
            return Err(error.context("state persistence failed; prior enforcement restored"));
        }
        let configuration_changed = i.state.policy != next.policy;
        i.state = next;
        let _ = fs::remove_file(candidate);
        if configuration_changed {
            if let Err(e) = self.write_generated(&i.state) {
                i.last_error = Some(format!("generated configuration refresh failed: {e}"));
            }
        }
        if let Err(e) = i.audit.append(
            now(),
            "commit",
            json!({"operation":event,"generation":i.state.generation}),
        ) {
            i.mutation_blocked = true;
            i.last_error = Some(format!("audit commit failed: {e}"));
            bail!("state committed but audit completion failed; mutations paused for recovery");
        }
        Ok(())
    }

    pub fn ingest(&self, events: Vec<Evidence>) -> Result<Value> {
        if events.is_empty() || events.len() > 64 {
            bail!("submit 1..64 evidence events");
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let mut next = i.state.clone();
        let mut added = 0;
        let mut flows = Vec::new();
        for mut e in events {
            if self.apply && e.source == "lab_fixture" {
                bail!("lab fixtures cannot be ingested by a live appliance");
            }
            if e.timestamp == 0 {
                e.timestamp = now();
            }
            if e.id.is_empty() {
                e.id = new_id("ev");
            }
            e.validate().map_err(anyhow::Error::msg)?;
            if let Ok(ip) = e.src_ip.parse::<IpAddr>() {
                e.src_ip = ip.to_string();
            }
            if let Ok(ip) = e.dst_ip.parse::<IpAddr>() {
                e.dst_ip = ip.to_string();
            }
            if e.timestamp > now().saturating_add(15) {
                bail!("evidence timestamp is in the future");
            }
            if next.evidence.iter().any(|v| v.id == e.id) {
                continue;
            }
            if !e.src_ip.is_empty() {
                let index = next.baselines.iter().position(|b| b.address == e.src_ip);
                if index.is_none() {
                    next.baselines.push(DeviceBaseline {
                        address: e.src_ip.clone(),
                        first_seen: e.timestamp,
                        last_seen: e.timestamp,
                        event_count: 0,
                        alert_count: 0,
                        destinations: vec![],
                    });
                }
                let idx = index.unwrap_or(next.baselines.len() - 1);
                let b = &mut next.baselines[idx];
                b.last_seen = b.last_seen.max(e.timestamp);
                b.event_count = b.event_count.saturating_add(1);
                if e.severity >= 7 {
                    b.alert_count = b.alert_count.saturating_add(1);
                }
                if !e.dst_ip.is_empty()
                    && !b.destinations.contains(&e.dst_ip)
                    && b.destinations.len() < 32
                {
                    b.destinations.push(e.dst_ip.clone());
                }
            }
            next.adaptive_memory
                .observe(&next.policy.adaptive, &e, now());
            if next.policy.adaptive.enabled && e.source == "suricata" && e.kind == "flow"
                && !e.src_ip.is_empty() && !e.dst_ip.is_empty() {
                flows.push(e.clone());
            }
            next.evidence.push(e);
            added += 1;
        }
        if added == 0 {
            return Ok(json!({"accepted":0,"generation":i.state.generation}));
        }
        self.commit(
            &mut i,
            next,
            "evidence_ingest",
            json!({"count":added}),
            false,
        )?;
        let generation = i.state.generation;
        i.behavior.committed(self.directory(), &flows, generation, now());
        self.defense_wake.notify_one();
        Ok(json!({"accepted":added,"generation":generation}))
    }

    fn check_action(
        s: &Snapshot,
        p: &Proposal,
        at: u64,
        explicit_operator: bool,
        live: bool,
    ) -> Result<()> {
        if s.frozen {
            bail!("autonomous changes are frozen");
        }
        if s.pending_policy.is_some() {
            bail!("confirm or roll back the pending manual policy first");
        }
        if live
            && p.evidence_ids.iter().any(|id| {
                s.evidence
                    .iter()
                    .any(|e| &e.id == id && !e.can_authorize_live_action())
            })
        {
            bail!("live AI actions require native sensor evidence; imported observations cannot authorize enforcement");
        }
        if s.feedback.iter().any(|f| {
            f.label == "false_positive"
                && f.suppress_until > at
                && f.action == p.action
                && f.target.parse::<IpAddr>().ok() == p.target.parse::<IpAddr>().ok()
                && f.zone == p.zone
        }) {
            bail!("verified false-positive feedback suppresses this action");
        }
        let mut validation_policy = s.policy.clone();
        if s.policy.adaptive.enabled
            && p.evidence_ids.iter().any(|id| {
                s.evidence
                    .iter()
                    .find(|e| &e.id == id)
                    .and_then(|e| s.adaptive_memory.pattern(e))
                    .is_some_and(|pattern| pattern.suppress_until > at)
            })
        {
            bail!("operator-rejected learned pattern is in its temporary suppression window");
        }
        // Assist mode requires explicit operator activation. Validation of a
        // proposal may still use the same deterministic scope/evidence checks.
        if explicit_operator && validation_policy.ai.mode == "assist" {
            validation_policy.ai.mode = "defend".into();
        }
        policy::validate_proposal(&validation_policy, p, &s.evidence, &s.active_actions, at)
            .map_err(anyhow::Error::msg)
    }

    pub fn record_proposal(
        &self,
        p: Proposal,
        provider: Option<String>,
        apply: bool,
    ) -> Result<Value> {
        self.record_proposal_bound(p, provider, apply, None)
    }
    pub fn record_proposal_bound(
        &self,
        p: Proposal,
        provider: Option<String>,
        apply: bool,
        expected_provider_hash: Option<&str>,
    ) -> Result<Value> {
        self.record_proposal_bound_credential(p, provider, apply, expected_provider_hash, None)
    }
    pub fn record_proposal_bound_credential(
        &self,
        p: Proposal,
        provider: Option<String>,
        apply: bool,
        expected_provider_hash: Option<&str>,
        expected_credential_revision: Option<u64>,
    ) -> Result<Value> {
        self.record_inference_result(p, provider, apply, expected_provider_hash, expected_credential_revision, None)
    }

    pub(crate) fn record_inference_result(
        &self,
        mut p: Proposal,
        provider: Option<String>,
        apply: bool,
        expected_provider_hash: Option<&str>,
        expected_credential_revision: Option<u64>,
        automatic_evidence: Option<&[Evidence]>,
    ) -> Result<Value> {
        if serde_json::to_vec(&p)?.len() > 16384 {
            bail!("proposal too large");
        }
        if let Ok(ip) = p.target.parse::<IpAddr>() {
            p.target = ip.to_string();
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if let Some(expected) = expected_provider_hash {
            let current = i
                .state
                .providers
                .iter()
                .find(|v| Some(&v.id) == provider.as_ref())
                .context("provider was removed while inference was running")?;
            if let Some(events) = automatic_evidence {
                anyhow::ensure!(!i.state.frozen && i.state.policy.ai.mode == "autonomous"
                    && i.state.pending_policy.is_none()
                    && crate::routing::targets(&i.state).iter().any(|p| p.id == current.id)
                    && events.iter().all(|e| crate::routing::accepts(&i.state, current.task, e)),
                    "automatic assignment or authority changed during inference");
            }
            if storage::digest(&serde_json::to_vec(current)?) != expected {
                bail!("provider configuration changed while inference was running");
            }
            if let Some(revision) = expected_credential_revision {
                if crate::provider_credentials::revision_for(self.directory(), current)? != revision
                {
                    bail!("provider credential changed while inference was running");
                }
            }
        }
        if p.id.starts_with(crate::autonomy::PREFIX) {
            bail!("proposal ID prefix reserved for the local behavioral responder");
        }
        let recovered_provider = expected_provider_hash.and_then(|_| provider.as_ref())
            .map(|id| format!("AI provider {id}:"));
        let result = self.record_locked(&mut i, p, provider, apply, now())?;
        if recovered_provider.as_ref().is_some_and(|prefix|
            i.last_error.as_deref().is_some_and(|message| message.starts_with(prefix.as_str()))) {
            i.last_error = None;
        }
        Ok(result)
    }

    fn record_locked(&self, i: &mut Inner, p: Proposal, provider: Option<String>, apply: bool, at: u64) -> Result<Value> {
        if i.state.proposals.iter().any(|v| v.proposal.id == p.id) {
            bail!("proposal ID already exists");
        }
        let eligibility = Self::check_action(&i.state, &p, at, !apply, self.apply);
        let mut next = i.state.clone();
        let valid = eligibility.is_ok();
        let explanation = eligibility
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "Passed deterministic policy checks".into());
        let actual_apply = apply && valid;
        if actual_apply {
            self.ensure_configuration_change_allowed()?;
            if crate::network::has_pending(self.directory())? {
                bail!("network configuration is awaiting confirmation");
            }
        }
        let status = if actual_apply {
            "active"
        } else if valid {
            "proposed"
        } else {
            "rejected"
        };
        if actual_apply {
            next.active_actions.push(ActiveAction {
                created_at: at,
                expires_at: at
                    .checked_add(p.duration_seconds)
                    .context("expiry overflow")?,
                proposal: p.clone(),
            });
        }
        next.proposals.push(ProposalRecord {
            proposal: p.clone(),
            status: status.into(),
            created_at: now(),
            provider_id: provider,
            explanation: explanation.clone(),
        });
        self.commit(
            i,
            next,
            "proposal",
            json!({"id":p.id,"status":status}),
            actual_apply,
        )?;
        Ok(
            json!({"id":p.id,"status":status,"explanation":explanation,"live_enforcement":self.apply&&actual_apply}),
        )
    }

    pub fn activate(&self, id: &str) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let idx = i
            .state
            .proposals
            .iter()
            .position(|v| v.proposal.id == id)
            .context("proposal not found")?;
        if i.state.proposals[idx].status != "proposed" {
            bail!("only a pending proposal can be activated");
        }
        let p = i.state.proposals[idx].proposal.clone();
        let at = now();
        Self::check_action(&i.state, &p, at, true, self.apply)?;
        let mut next = i.state.clone();
        next.active_actions.push(ActiveAction {
            created_at: at,
            expires_at: at
                .checked_add(p.duration_seconds)
                .context("expiry overflow")?,
            proposal: p,
        });
        next.proposals[idx].status = "active".into();
        self.commit(&mut i, next, "action_activate", json!({"id":id}), true)?;
        Ok(json!({"id":id,"status":"active","live_enforcement":self.apply}))
    }

    pub fn withdraw(&self, id: &str) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if !i.state.active_actions.iter().any(|a| a.proposal.id == id) {
            bail!("active action not found");
        }
        let mut next = i.state.clone();
        next.active_actions.retain(|a| a.proposal.id != id);
        for p in &mut next.proposals {
            if p.proposal.id == id {
                p.status = "withdrawn".into();
            }
        }
        self.commit(&mut i, next, "action_withdraw", json!({"id":id}), true)?;
        Ok(json!({"id":id,"status":"withdrawn"}))
    }

    pub fn feedback(&self, id: &str, label: &str, note: &str) -> Result<Value> {
        if !["false_positive", "true_positive"].contains(&label) || note.len() > 1024 {
            bail!("invalid feedback label or note");
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let record = i
            .state
            .proposals
            .iter()
            .find(|v| v.proposal.id == id)
            .context("proposal not found")?;
        let positive_learning = matches!(record.status.as_str(), "proposed" | "active" | "expired");
        let p = record.proposal.clone();
        let mut next = i.state.clone();
        let remove = label == "false_positive";
        if remove {
            next.active_actions.retain(|a| a.proposal.id != id);
            for r in &mut next.proposals {
                if r.proposal.id == id {
                    r.status = "false_positive".into();
                }
            }
        }
        // Outcomes remain auditable even for rejected proposals, but such a
        // proposal never passed the evidence/authority guard and cannot teach
        // the system a positive mitigation preference.
        if remove || positive_learning {
            next.adaptive_memory
                .feedback(&p, label, &next.evidence, now());
        }
        let f = Feedback {
            id: new_id("fb"),
            action_id: id.into(),
            label: label.into(),
            note: note.into(),
            action: p.action,
            target: p.target,
            zone: p.zone,
            timestamp: now(),
            suppress_until: if remove { now() + 86400 } else { 0 },
        };
        next.feedback.push(f.clone());
        self.commit(
            &mut i,
            next,
            "operator_feedback",
            json!({"action_id":id,"label":label}),
            remove,
        )?;
        Ok(serde_json::to_value(f)?)
    }

    pub fn set_frozen(&self, frozen: bool) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let mut next = i.state.clone();
        next.frozen = frozen;
        self.commit(
            &mut i,
            next,
            "autonomy_freeze",
            json!({"frozen":frozen}),
            false,
        )?;
        Ok(json!({"frozen":frozen}))
    }

    pub fn replace_policy(&self, mut policy: Policy, expected: u64) -> Result<Value> {
        policy.validate().map_err(anyhow::Error::msg)?;
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_configuration_change_allowed()?;
        if i.state.policy.revision != expected {
            bail!("policy revision conflict; reload before saving");
        }
        if i.state.pending_policy.is_some() {
            bail!("a policy confirmation is already pending");
        }
        if crate::network::has_pending(self.directory())? {
            bail!(
                "confirm or roll back the pending interface change before editing firewall policy"
            );
        }
        if self.apply {
            // The firewall policy route owns nftables; service and topology
            // changes require the supervised restart/confirmation transaction.
            let old = &i.state.policy;
            if old.interfaces != policy.interfaces
                || old.dns != policy.dns
                || old.dhcp != policy.dhcp
                || old.dhcpv4_enabled != policy.dhcpv4_enabled
                || old.dhcp_reservations != policy.dhcp_reservations
                || old.management != policy.management
                || old.ips != policy.ips
                || old.advanced != policy.advanced
                || old.sdwan != policy.sdwan
            {
                bail!("use Network, Services or Packet inspection for controlled topology and service changes");
            }
        }
        policy.revision = expected.checked_add(1).context("revision exhausted")?;
        let mut next = i.state.clone();
        let id = new_id("commit");
        next.pending_policy = Some(PendingPolicy {
            id: id.clone(),
            previous: next.policy.clone(),
            deadline: now() + 90,
        });
        next.policy = policy;
        self.commit(
            &mut i,
            next,
            "policy_stage",
            json!({"commit_id":id,"deadline_seconds":90}),
            true,
        )?;
        Ok(json!({"commit_id":id,"revision":i.state.policy.revision,"confirm_within_seconds":90}))
    }

    pub fn confirm(&self, id: &str) -> Result<Value> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let p = i
            .state
            .pending_policy
            .as_ref()
            .context("no pending policy")?;
        if p.id != id || p.deadline <= now() {
            bail!("confirmation is stale or does not match");
        }
        let mut next = i.state.clone();
        next.pending_policy = None;
        self.commit(&mut i, next, "policy_confirm", json!({"id":id}), false)?;
        Ok(json!({"confirmed":true,"revision":i.state.policy.revision}))
    }

    pub fn tick(&self, at: u64) -> Result<()> {
        if !self.apply && crate::network::pending_action(self.directory())? == "rollback" {
            self.rollback_network()?;
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let mut next = i.state.clone();
        let count = next.active_actions.len();
        next.active_actions.retain(|a| a.expires_at > at);
        let mut changed = count != next.active_actions.len();
        for p in &mut next.proposals {
            if p.status == "active"
                && !next
                    .active_actions
                    .iter()
                    .any(|a| a.proposal.id == p.proposal.id)
            {
                p.status = "expired".into();
            }
        }
        if next
            .pending_policy
            .as_ref()
            .map(|p| p.deadline <= at)
            .unwrap_or(false)
        {
            let pending = next.pending_policy.take().unwrap();
            let revision = next
                .policy
                .revision
                .checked_add(1)
                .context("revision exhausted")?;
            next.policy = pending.previous;
            next.policy.revision = revision;
            changed = true;
        }
        if changed {
            self.commit(
                &mut i,
                next,
                "expiration_or_policy_rollback",
                json!({"at":at}),
                true,
            )?;
        }
        if self.apply {
            if let Some(event) = crate::sdwan_routes::tick(&i.state.policy)? {
                i.audit.append(at,"sdwan_health",event)?;
            }
        }
        Ok(())
    }

    pub fn set_providers(
        &self,
        providers: Vec<ProviderConfig>,
        expected_generation: u64,
    ) -> Result<Value> {
        if providers.len() > 8 {
            bail!("at most eight providers");
        }
        crate::routing::validate(&providers)?;
        let mut ids = std::collections::BTreeSet::new();
        for p in &providers {
            p.validate().map_err(anyhow::Error::msg)?;
            if !ids.insert(p.id.clone()) {
                bail!("provider IDs must be unique");
            }
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if i.state.generation != expected_generation {
            bail!("generation conflict; reload provider settings");
        }
        self.ensure_configuration_change_allowed()?;
        if i.mutation_blocked
            || i.state.pending_policy.is_some()
            || crate::network::has_pending(self.directory())?
        {
            bail!("complete the pending change or recovery before changing providers");
        }
        crate::provider_credentials::references(&providers)?;
        let _credential_lock = crate::provider_credentials::lock(self.directory())?;
        let mut next = i.state.clone();
        next.task_runs.retain(|task, run| providers.iter().any(|p| p.task == *task && p.id == run.provider));
        next.providers = providers;
        next.bounded();
        next.generation = i
            .state
            .generation
            .checked_add(1)
            .context("generation exhausted")?;
        network_audit_before(
            &mut i,
            "provider_configuration_requested",
            json!({"count":ids.len()}),
        )?;
        let credential_transaction = match crate::provider_credentials::begin_config_change(
            self.directory(),
            &i.state,
            &next,
        ) {
            Ok(transaction) => transaction,
            Err(error) => {
                // A journal rename may have succeeded even if its directory
                // fsync failed. Never let another Snapshot mutation invalidate
                // the exact before/after identity needed for recovery.
                if crate::provider_credentials::recovery_pending(self.directory()).unwrap_or(true) {
                    i.mutation_blocked = true;
                    i.last_error = Some("provider credential recovery requires attention".into());
                    bail!("provider credential transaction outcome is uncertain; further mutations are blocked until recovery");
                }
                return Err(error);
            }
        };
        let result = self.commit(
            &mut i,
            next,
            "provider_configuration",
            json!({"count":ids.len()}),
            false,
        );
        if let Some(transaction) = credential_transaction {
            if let Err(_) =
                crate::provider_credentials::finish_config_change(self.directory(), &transaction)
            {
                i.mutation_blocked = true;
                i.last_error = Some("provider credential recovery requires attention".into());
                bail!(
                    "provider credential recovery requires attention; preserve the private journal"
                );
            }
        }
        if result.is_err() {
            // commit() may report an error after state.json was replaced.
            // The private journal has been reconciled with the actual disk
            // state above; a fresh Runtime must re-read that same state before
            // accepting another mutation.
            i.mutation_blocked = true;
            i.last_error = Some("provider configuration commit requires recovery".into());
        }
        result?;
        Ok(json!({"generation":i.state.generation}))
    }

    pub fn provider_credentials_status(&self) -> Result<Value> {
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        crate::provider_credentials::load(self.directory())?
            .status(&i.state.providers, i.state.generation)
    }

    /// A value is never copied into Snapshot, audit details, responses or
    /// generated configuration. Removal persists a denial of env fallback.
    pub fn set_provider_credential(
        &self,
        reference: &str,
        value: Option<&str>,
        expected_generation: u64,
        expected_credential_revision: u64,
    ) -> Result<Value> {
        crate::ai::validate_credential_reference(reference).map_err(anyhow::Error::msg)?;
        if let Some(value) = value {
            crate::provider_credentials::validate_value(value)?;
        }
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        self.ensure_configuration_change_allowed()?;
        if i.mutation_blocked
            || i.state.pending_policy.is_some()
            || crate::network::has_pending(self.directory())?
        {
            bail!("complete the pending change or recovery before changing provider credentials");
        }
        if i.state.generation != expected_generation {
            bail!("generation conflict; reload provider settings");
        }
        if !crate::provider_credentials::references(&i.state.providers)?.contains(reference) {
            bail!("credential reference is not configured by a provider");
        }
        let _lock = crate::provider_credentials::lock(self.directory())?;
        let store = crate::provider_credentials::load(self.directory())?;
        if store.revision != expected_credential_revision {
            bail!("credential revision conflict; reload provider credentials");
        }
        let next = store.change(reference, value)?;
        let operation = if value.is_some() { "store" } else { "remove" };
        network_audit_before(
            &mut i,
            "provider_credential_change_requested",
            json!({"reference":reference,"operation":operation,"credential_revision":next.revision}),
        )?;
        if crate::provider_credentials::save(self.directory(), &next).is_err() {
            let readback =
                crate::provider_credentials::write_readback(self.directory(), &store, &next);
            i.mutation_blocked = true;
            i.last_error = Some("provider credential persistence outcome is uncertain".into());
            let _ = i.audit.append(now(), "provider_credential_change_uncertain", json!({"reference":reference,"operation":operation,"credential_revision":next.revision,"readback":readback}));
            // Do not revert: a removal may already be visible. Reporting its
            // old value as active would revive precisely what was revoked.
            bail!("provider credential persistence could not be confirmed; readback is {readback}; durability is uncertain and further mutations are blocked until recovery");
        }
        let mut result = next.status(&i.state.providers, i.state.generation)?;
        result["applied"] = true.into();
        match i.audit.append(now(), "provider_credential_changed", json!({"reference":reference,"operation":operation,"credential_revision":next.revision})) {
            Ok(()) => result["audit_recorded"] = true.into(),
            Err(_) => {
                i.mutation_blocked = true;
                i.last_error = Some("provider credential changed but its completion audit failed".into());
                result["audit_recorded"] = false.into();
                result["warning"] = "Credential change is durable, but its completion audit failed. Further mutations are paused; inspect storage and audit health.".into();
            }
        }
        Ok(result)
    }

    /// Qualification shares the durable request budget, but does not replace
    /// live evidence, last-analysis fingerprints, proposals or active actions.
    pub fn reserve_qualification(
        &self,
        provider: &ProviderConfig,
        policy: &Policy,
        case_id: &str,
    ) -> Result<()> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        if i.state.policy != *policy
            || i.state.pending_policy.is_some()
            || crate::network::has_pending(self.directory())?
        {
            bail!("policy or network changed during qualification");
        }
        let current = i
            .state
            .providers
            .iter()
            .find(|p| p.id == provider.id)
            .context("provider removed during qualification")?;
        if serde_json::to_vec(current)? != serde_json::to_vec(provider)? {
            bail!("provider changed during qualification");
        }
        if case_id.is_empty()
            || case_id.len() > 64
            || !case_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            bail!("invalid qualification case identity");
        }
        self.ensure_configuration_change_allowed()?;
        let time = now();
        let mut next = i.state.clone();
        next.inference_requests
            .retain(|t| time.saturating_sub(*t) < 3600);
        if next.inference_requests.len() >= 60 {
            bail!("provider request budget exhausted (60 per hour)");
        }
        next.inference_requests.push(time);
        self.commit(
            &mut i,
            next,
            "qualification_request_reserved",
            json!({"provider_id":provider.id,"case_id":case_id}),
            false,
        )
    }

    pub(crate) fn behavior_hints(&self, events: &[Evidence], at: u64) -> Result<Vec<crate::behavior::Hint>> {
        let inner = self.inner.lock().map_err(|_| anyhow!("state lock unavailable"))?;
        Ok(if inner.state.policy.adaptive.enabled {
            inner.behavior.model.hints(events, at)
        } else {
            Vec::new()
        })
    }

    pub fn reserve_inference(
        &self,
        provider_id: &str,
        automatic: bool,
    ) -> Result<(ProviderConfig, Policy, Vec<Evidence>)> {
        self.reserve_inference_ticket(provider_id, automatic)
            .map(|(provider, policy, evidence, _)| (provider, policy, evidence))
    }

    pub(crate) fn reserve_inference_ticket(
        &self, provider_id: &str, automatic: bool,
    ) -> Result<(ProviderConfig, Policy, Vec<Evidence>, Option<String>)> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        let provider = i
            .state
            .providers
            .iter()
            .find(|p| p.id == provider_id)
            .context("provider not found")?
            .clone();
        let time = now();
        if automatic
            && (i.state.frozen
                || i.state.policy.ai.mode != "autonomous"
                || i.state.pending_policy.is_some())
        {
            bail!("autonomous inference paused by policy");
        }
        if automatic && !crate::routing::targets(&i.state).iter().any(|p| p.id == provider_id) {
            bail!("provider is outside the configured automatic route");
        }
        // Partition before ranking or truncation, so an IDS burst cannot crowd
        // out malware evidence or disclose unrelated telemetry to its specialist.
        let observations = i.state.evidence.iter().filter(|e|
            !automatic || crate::routing::accepts(&i.state, provider.task, e));
        let mut evidence = select_analysis_evidence(
            &i.state.policy,
            &provider,
            observations,
            &i.behavior.model,
            time,
            automatic,
        );
        // Routine context must not spend the hourly budget or change the identity
        // of an unchanged high-priority incident. Manual analysis keeps the full selection.
        if automatic {
            let signals = if i.state.policy.adaptive.enabled { i.behavior.model.elevated_minutes(time) }
                else { BTreeMap::new() };
            evidence.retain(|e| e.can_authorize_live_action() &&
                (e.severity >= i.state.policy.ai.min_severity ||
                 (e.source == "suricata" && e.kind == "flow" && signals.get(&e.src_ip) == Some(&(e.timestamp / 60)))));
        }
        if evidence.is_empty() {
            bail!("no fresh qualifying evidence to analyze");
        }
        let mut ids: Vec<_> = evidence.iter().map(|e| &e.id).collect();
        ids.sort_unstable();
        let credential_revision = crate::provider_credentials::revision_for(self.directory(), &provider)?;
        let fingerprint = storage::digest(&serde_json::to_vec(&(
            &provider, credential_revision, i.state.policy.revision, ids
        ))?);
        let specialized = automatic && i.state.providers.iter().any(|p| p.task.specialist());
        let (prior, last_at) = if specialized {
            i.state.task_runs.get(&provider.task).map(|run| (run.fingerprint.as_str(), run.at))
                .unwrap_or(("", 0))
        } else {
            (i.state.last_analysis_fingerprint.as_str(), i.state.last_analysis_at)
        };
        let retry_allowed = automatic && prior == format!("retry-{fingerprint}");
        if automatic && (prior == fingerprint.as_str() || prior == format!("final-{fingerprint}")
            || time.saturating_sub(last_at) < 60) {
            bail!("no new evidence or automatic cadence not reached");
        }
        let ticket = (automatic && !retry_allowed).then(|| fingerprint.clone());
        let mut next = i.state.clone();
        next.inference_requests
            .retain(|t| time.saturating_sub(*t) < 3600);
        if next.inference_requests.len() >= 60 {
            bail!("provider request budget exhausted (60 per hour)");
        }
        next.inference_requests.push(time);
        next.last_analysis_at = time;
        next.last_analysis_fingerprint = if retry_allowed { format!("final-{fingerprint}") } else { fingerprint };
        if specialized {
            next.task_runs.insert(provider.task, crate::routing::TaskRun {
                at: time, fingerprint: next.last_analysis_fingerprint.clone(), provider: provider.id.clone()
            });
        }
        self.commit(
            &mut i,
            next,
            "inference_reserved",
            json!({"provider_id":provider_id,"automatic":automatic,"deadline_retry":retry_allowed,"task":provider.task}),
            false,
        )?;
        Ok((provider, i.state.policy.clone(), evidence, ticket))
    }

    pub(crate) fn allow_deadline_retry(&self, ticket: &str) -> Result<()> {
        let mut i = self.inner.lock().map_err(|_| anyhow!("state lock unavailable"))?;
        if i.state.last_analysis_fingerprint != ticket { return Ok(()); }
        let mut next = i.state.clone();
        next.last_analysis_fingerprint = format!("retry-{ticket}");
        for run in next.task_runs.values_mut().filter(|run| run.fingerprint == ticket) {
            run.fingerprint = next.last_analysis_fingerprint.clone();
        }
        self.commit(&mut i, next, "inference_deadline_retry_permitted", json!({}), false)
    }

    pub fn note_inference_error(&self, provider: &str, message: &str) -> Result<()> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow!("state lock unavailable"))?;
        i.last_error = Some(format!("AI provider {provider}: {message}"));
        let result = i.audit.append(
            now(),
            "inference_no_action",
            json!({"provider_id":provider,"reason":message}),
        );
        if result.is_err() {
            i.mutation_blocked = true;
        }
        result
    }

    /// Bounded local response remains available independently of remote models.
    /// Fresh packet evidence, content verdicts and learned operator outcomes all
    /// pass through the same scope, evidence, expiry and recovery broker.
    pub fn local_defense(&self) -> Result<usize> {
        let s = self.snapshot()?;
        let at = now();
        if s.frozen
            || s.pending_policy.is_some()
            || !["defend", "autonomous"].contains(&s.policy.ai.mode.as_str())
        {
            return Ok(0);
        }
        let required = s.policy.ai.required_evidence_count.max(2);
        let mut groups: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for e in s.evidence.iter().rev() {
            if e.source != "suricata"
                || e.kind != "alert"
                || e.severity < s.policy.ai.min_severity
                || e.timestamp > at
                || at.saturating_sub(e.timestamp) > s.policy.ai.evidence_max_age_seconds
                || s.adaptive_memory
                    .pattern(e)
                    .is_some_and(|p| p.suppress_until > at)
            {
                continue;
            }
            let Ok(ip) = e.src_ip.parse::<IpAddr>() else {
                continue;
            };
            if !seen.insert((
                e.src_ip.clone(),
                e.dst_ip.clone(),
                e.timestamp,
                e.summary.clone(),
            )) {
                continue;
            }
            let zone = s
                .policy
                .effective_interfaces()
                .iter()
                .find(|i| {
                    s.policy.ai.allowed_zones.contains(&i.zone)
                        && i.addresses.iter().any(|n| {
                            n.parse::<ipnet::IpNet>()
                                .map(|n| n.contains(&ip))
                                .unwrap_or(false)
                        })
                })
                .map(|i| i.zone.clone());
            if let Some(zone) = zone {
                let ids = groups
                    .entry((e.src_ip.clone(), e.dst_ip.clone(), zone))
                    .or_default();
                if ids.len() < required {
                    ids.push(e.id.clone());
                }
            }
        }
        let mut applied = self.behavioral_defense()?;
        let mut attempted = 0;
        for ((_src, target, zone), ids) in groups
            .into_iter()
            .filter(|(_, ids)| ids.len() >= required)
        {
            let id = format!(
                "reflex-{}",
                &storage::digest(serde_json::to_string(&ids)?.as_bytes())[..24]
            );
            if s.proposals.iter().any(|p| p.proposal.id == id) {
                continue;
            }
            if attempted == 8 { break; }
            attempted += 1;
            let p=Proposal{id,policy_revision:s.policy.revision,action:"block_destination".into(),target,zone,duration_seconds:s.policy.ai.max_duration_seconds.min(300),reason:"Local playbook: corroborated fresh high-severity Suricata alerts to this destination".into(),evidence_ids:ids};
            let outcome = self.record_proposal(p, None, true)?;
            if outcome["status"] == "active" {
                applied += 1;
            }
        }
        for proposal in crate::adaptive::unseen_proposals(&s.policy, &s.adaptive_memory, &s.evidence, at,
            |id| s.proposals.iter().any(|p| p.proposal.id == id)) {
            let outcome = self.record_proposal(proposal, None, true)?;
            if outcome["status"] == "active" {
                applied += 1;
            }
        }
        Ok(applied)
    }

    pub(crate) fn note_local_response_health(&self, failed: bool) {
        if let Ok(mut i) = self.inner.lock() { i.local_response_error = failed; }
    }

    fn behavioral_defense(&self) -> Result<usize> {
        let mut i = self.inner.lock().map_err(|_| anyhow!("state lock unavailable"))?;
        let at = now();
        let candidates = crate::autonomy::candidates(&i.state, &i.behavior.model, at);
        if candidates.is_empty() { return Ok(0); }
        let mut count = 0;
        for p in candidates {
            // Re-evaluate time before every transaction. A preceding native apply may have taken seconds.
            let current = now();
            if i.state.active_actions.iter().filter(|a| a.expires_at > current).count()
                >= i.state.policy.ai.max_active_actions { break; }
            if current != at {
                let Some(first) = i.state.evidence.iter().find(|e| e.id == p.evidence_ids[0]) else { continue };
                if current < at || i.behavior.model.elevated_minutes(current).get(&p.target)
                    != Some(&(first.timestamp / 60)) { continue; }
                let limit = i.state.policy.adaptive.corroboration_window_seconds;
                if p.evidence_ids.iter().any(|id| !i.state.evidence.iter().any(|e|
                    &e.id == id && e.timestamp <= current && current - e.timestamp <= limit)) { continue; }
            }
            if self.record_locked(&mut i, p, None, true, current)?["status"] == "active" { count += 1; }
        }
        Ok(count)
    }

    /// Bounded repair of owned service crashes. The data plane retains its
    /// deny/queue policy while an inspection engine is unavailable.
    pub fn reconcile_services(&self) -> Result<()> {
        if !self.apply {
            return Ok(());
        }
        let Ok(mut inner) = self.inner.try_lock() else {
            return Ok(());
        };
        let at = now();
        let checked = Instant::now();
        if inner.mutation_blocked
            || inner.state.pending_policy.is_some()
            || crate::network::has_pending(self.directory())?
            || inner.last_service_check.is_some_and(|last| {
                checked.saturating_duration_since(last) < Duration::from_secs(15)
            })
        {
            return Ok(());
        }
        inner.last_service_check = Some(checked);
        inner
            .service_restarts
            .retain(|t| checked.saturating_duration_since(*t) < Duration::from_secs(300));
        let core_degraded = !crate::services::healthy(&inner.state.policy);
        if !core_degraded
            && !crate::extensions::services_degraded(self.directory(), &inner.state.policy)?
        {
            if inner
                .last_error
                .as_deref()
                .is_some_and(|e| e.starts_with("Managed service recovery"))
            {
                inner.last_error = None;
            }
            return Ok(());
        }
        let attempt = if core_degraded {
            match crate::services::reserve_core_recovery(self.directory()) {
                Ok(Some(attempt)) => attempt,
                Ok(None) => {
                    inner.last_error = Some("Managed service recovery budget exhausted for core DNS/DHCP (3 attempts per 5 minutes, retained across controller restarts)".into());
                    return Ok(());
                }
                Err(error) => {
                    inner.last_error = Some("Managed service recovery blocked: core recovery allowance could not be safely established".into());
                    return Err(error);
                }
            }
        } else {
            if inner.service_restarts.len() >= 3 {
                inner.last_error = Some("Managed service recovery budget exhausted (3 attempts per 5 minutes); inspection remains fail-closed where configured".into());
                return Ok(());
            }
            inner.service_restarts.push(checked);
            inner.service_restarts.len()
        };
        if let Err(error) = inner.audit.append(
            at,
            "owned_service_recovery_started",
            json!({"attempt":attempt}),
        ) {
            inner.mutation_blocked = true;
            inner.last_error = Some(format!("Service recovery audit failed: {error}"));
            return Err(error);
        }
        if core_degraded {
            // The independently supervised network owner starts/stops the core
            // family engines. Never restart S40 synchronously from its own
            // actuator child or silently claim an extension apply repaired it.
            let request = storage::atomic_bytes(
                Path::new("/run/aegis/network-reconcile.request"),
                b"core DNS/DHCP readiness lost\n",
            );
            let audit = match &request {
                Ok(()) => inner.audit.append(
                    at,
                    "core_service_recovery_requested",
                    json!({"attempt":attempt}),
                ),
                Err(error) => inner.audit.append(
                    at,
                    "core_service_recovery_request_failed",
                    json!({"attempt":attempt,"reason":error.to_string()}),
                ),
            };
            if let Err(error) = audit {
                inner.mutation_blocked = true;
                inner.last_error = Some(format!("Service recovery audit failed: {error}"));
                return Err(error);
            }
            inner.last_error = Some(if request.is_ok() {
                "Managed service recovery requested for core DNS/DHCP".into()
            } else {
                "Managed service recovery request failed for core DNS/DHCP".into()
            });
            return request;
        }
        let state = inner.state.clone();
        let result = crate::extensions::compile_nft(
            self.directory(),
            &state.policy,
            &state.active_actions,
            at,
        )
        .and_then(|rules| self.apply_stack(&state, None, &rules));
        let audit = match &result {
            Ok(()) => inner.audit.append(
                now(),
                "owned_service_recovery_completed",
                json!({"policy_revision":state.policy.revision}),
            ),
            Err(error) => {
                inner.last_error = Some(format!("Managed service recovery failed: {error}"));
                inner.audit.append(
                    now(),
                    "owned_service_recovery_failed",
                    json!({"reason":error.to_string()}),
                )
            }
        };
        if let Err(error) = audit {
            inner.mutation_blocked = true;
            inner.last_error = Some(format!("Service recovery audit failed: {error}"));
            return Err(error);
        }
        if result.is_ok() {
            inner.last_error = None;
        }
        result
    }

    pub fn connections(&self) -> Result<Value> {
        if !self.apply {
            return Ok(
                json!({"available":false,"reason":"Lab mode does not inspect the host connection table","connections":[]}),
            );
        }
        let path = Path::new("/proc/net/nf_conntrack");
        if !path.exists() {
            return Ok(
                json!({"available":false,"reason":"Kernel connection-table export is unavailable in this image","connections":[]}),
            );
        }
        let mut text = String::new();
        fs::File::open(path)?
            .take(1024 * 1024)
            .read_to_string(&mut text)?;
        let mut records = vec![];
        for line in text.lines().take(512) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let mut fields = BTreeMap::new();
            for part in &words {
                if let Some((k, v)) = part.split_once('=') {
                    fields.entry(k).or_insert(v);
                }
            }
            let protocol = words
                .iter()
                .find(|w| {
                    [
                        "tcp", "udp", "icmp", "icmpv6", "sctp", "gre", "esp", "ah", "udplite",
                        "igmp", "ospf", "pim", "vrrp",
                    ]
                    .contains(w)
                })
                .copied()
                .unwrap_or("other");
            let state = words
                .iter()
                .map(|w| w.trim_matches(['[', ']']))
                .find(|w| {
                    [
                        "ESTABLISHED",
                        "SYN_SENT",
                        "SYN_RECV",
                        "TIME_WAIT",
                        "FIN_WAIT",
                        "CLOSE_WAIT",
                        "LAST_ACK",
                        "CLOSE",
                        "UNREPLIED",
                        "ASSURED",
                    ]
                    .contains(w)
                })
                .unwrap_or("tracked");
            records.push(json!({"protocol":protocol,"source":fields.get("src"),"destination":fields.get("dst"),"source_port":fields.get("sport"),"destination_port":fields.get("dport"),"state":state}));
        }
        Ok(json!({"available":true,"limit":512,"connections":records}))
    }

    pub fn export_nft(&self) -> Result<String> {
        let s = self.snapshot()?;
        crate::extensions::compile_nft(self.directory(), &s.policy, &s.active_actions, now())
    }
    pub fn audit_tail(&self) -> Result<Vec<Value>> {
        let p = self.dir.join("audit.jsonl");
        if !p.exists() {
            return Ok(vec![]);
        }
        let data = storage::read_bounded(&p, 16 * 1024 * 1024)?;
        let mut lines: Vec<Value> = data
            .split(|c| *c == b'\n')
            .filter(|l| !l.is_empty())
            .rev()
            .take(100)
            .map(serde_json::from_slice)
            .collect::<std::result::Result<_, _>>()?;
        lines.reverse();
        Ok(lines)
    }
}

fn select_analysis_evidence<'a>(
    policy: &Policy,
    provider: &ProviderConfig,
    observations: impl IntoIterator<Item = &'a Evidence>,
    model: &crate::behavior::Model,
    at: u64,
    native_only: bool,
) -> Vec<Evidence> {
    let mut evidence: Vec<_> = observations
        .into_iter()
        .filter(|e| {
            e.timestamp <= at
                && at.saturating_sub(e.timestamp) <= policy.ai.evidence_max_age_seconds
                && (!native_only || e.can_authorize_live_action())
        })
        .cloned()
        .collect();
    let signals = if policy.adaptive.enabled {
        model.elevated_minutes(at)
    } else {
        Default::default()
    };
    evidence.sort_by_key(|e| {
        let priority = if e.severity >= policy.ai.min_severity {
            0
        } else if e.source == "suricata" && e.kind == "flow"
            && signals.get(&e.src_ip) == Some(&(e.timestamp / 60))
        {
            1
        } else {
            2
        };
        (
            priority,
            std::cmp::Reverse(e.severity),
            std::cmp::Reverse(e.timestamp),
        )
    });
    evidence.truncate(provider.max_evidence_items.min(128));
    evidence
}

fn run_bounded_command(binary: &Path, args: &[&str], dir: &Path, budget: Duration) -> Result<()> {
    let error_path = dir.join(format!(".nft-error-{:016x}", rand::random::<u64>()));
    let error_file = storage::private_file(&error_path, true)?;
    let mut child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(error_file)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .spawn()
        .context("cannot start nftables")?;
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > budget {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&error_path);
            bail!("nftables operation timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut message = String::new();
    fs::File::open(&error_path)?
        .take(4096)
        .read_to_string(&mut message)?;
    let _ = fs::remove_file(error_path);
    if !status.success() {
        bail!("nftables rejected configuration: {}", message.trim());
    }
    Ok(())
}

#[cfg(test)]
mod evidence_authority_tests {
    use super::*;

    fn fixture(at: u64, source: &str) -> (Snapshot, Proposal) {
        let mut policy = Policy::example();
        policy.ai.mode = "defend".into();
        let mut snapshot = Snapshot::new(policy);
        snapshot.evidence = (0..2)
            .map(|n| Evidence {
                id: format!("provenance-{n}"),
                timestamp: at - n,
                source: source.into(),
                kind: "alert".into(),
                src_ip: "192.168.50.25".into(),
                dst_ip: "203.0.113.77".into(),
                severity: 9,
                summary: "Suricata signature 9000001: harmless authority fixture".into(),
            })
            .collect();
        let proposal = Proposal {
            id: "provenance-action".into(),
            policy_revision: snapshot.policy.revision,
            action: "block_host".into(),
            target: "192.168.50.25".into(),
            duration_seconds: 60,
            reason: "Harmless authority regression".into(),
            evidence_ids: snapshot.evidence.iter().map(|e| e.id.clone()).collect(),
            zone: "lan".into(),
        };
        (snapshot, proposal)
    }

    #[test]
    fn assigning_a_specialist_revokes_a_pending_general_response_for_that_task() {
        use crate::routing::Task;
        let directory = tempfile::tempdir().unwrap();
        let runtime = Runtime::open(directory.path(), false, "/unused/nft".into()).unwrap();
        let (mut snapshot, proposal) = fixture(now(), "suricata");
        snapshot.policy.ai.mode = "autonomous".into();
        let old = runtime.snapshot().unwrap();
        let staged = runtime.replace_policy(snapshot.policy, old.policy.revision).unwrap();
        runtime.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
        let general = ProviderConfig::example();
        let hash = storage::digest(&serde_json::to_vec(&general).unwrap());
        runtime.set_providers(vec![general.clone()], runtime.snapshot().unwrap().generation).unwrap();
        runtime.ingest(snapshot.evidence).unwrap();
        let (_, _, evidence) = runtime.reserve_inference(&general.id, true).unwrap();
        let mut specialist = general.clone();
        specialist.id = "ids-specialist".into();
        specialist.task = Task::Network;
        runtime.set_providers(vec![general.clone(), specialist], runtime.snapshot().unwrap().generation).unwrap();
        let error = runtime.record_inference_result(proposal, Some(general.id), false, Some(&hash),
            None, Some(&evidence)).unwrap_err();
        assert!(error.to_string().contains("assignment or authority changed"));
        assert!(runtime.snapshot().unwrap().proposals.is_empty());
    }

    #[test]
    fn live_action_guard_rejects_imported_sources_for_automatic_and_manual_activation() {
        for source in ["operator_import", "lab_fixture", "unrecognized_sensor"] {
            let (snapshot, proposal) = fixture(1000, source);
            // The unchanged lab path must remain useful for provider trials.
            Runtime::check_action(&snapshot, &proposal, 1000, false, false).unwrap();
            for explicit_operator in [false, true] {
                let error =
                    Runtime::check_action(&snapshot, &proposal, 1000, explicit_operator, true)
                        .unwrap_err();
                assert!(error.to_string().contains("native sensor evidence"));
            }
        }
        let (mut snapshot, proposal) = fixture(1000, "suricata");
        Runtime::check_action(&snapshot, &proposal, 1000, false, true).unwrap();
        snapshot.evidence[1].source = "operator_import".into();
        assert!(Runtime::check_action(&snapshot, &proposal, 1000, false, true).is_err());
    }

    #[test]
    fn automatic_live_analysis_filters_imports_before_ranking_and_limits() {
        let (snapshot, _) = fixture(1000, "suricata");
        let mut observations = snapshot.evidence.clone();
        let mut imported = observations[0].clone();
        imported.id = "imported-high-severity".into();
        imported.source = "operator_import".into();
        imported.severity = 10;
        observations.push(imported.clone());
        let mut stale = observations[0].clone();
        stale.id = "stale-native".into();
        stale.timestamp = 1;
        observations.push(stale);
        let mut future = observations[0].clone();
        future.id = "future-native".into();
        future.timestamp = 1001;
        observations.push(future);
        let mut scanner_error = imported;
        scanner_error.id = "scanner-operational-error".into();
        scanner_error.source = "clamav".into();
        scanner_error.kind = "scanner_unavailable".into();
        observations.push(scanner_error);
        let mut provider = ProviderConfig::example();
        provider.max_evidence_items = 2;
        assert_eq!(
            select_analysis_evidence(&snapshot.policy, &provider, &observations, &Default::default(), 1000, true),
            snapshot.evidence
        );
        let lab = select_analysis_evidence(&snapshot.policy, &provider, &observations, &Default::default(), 1000, false);
        assert_eq!(lab[0].source, "operator_import");
    }

    #[test]
    fn behavioral_priority_preserves_severe_alerts_and_raw_evidence() {
        let (snapshot, _) = fixture(1000, "suricata");
        let mut model = crate::behavior::Model::default();
        let mut flow = snapshot.evidence[0].clone();
        flow.kind = "flow".into();
        flow.severity = 1;
        for minute in 10..16 {
            flow.timestamp = minute * 60;
            model.observe(&flow, flow.timestamp);
        }
        flow.timestamp = 960;
        for n in 0..48 {
            flow.id = format!("flow-{n}");
            model.observe(&flow, 961);
        }
        let mut routine = flow.clone();
        routine.src_ip = "192.0.2.222".into();
        routine.id = "routine".into();
        routine.timestamp = 961;
        let mut severe = snapshot.evidence[0].clone();
        severe.timestamp = 960;
        severe.severity = 9;
        let mut provider = ProviderConfig::example();
        provider.max_evidence_items = 2;
        let selected = select_analysis_evidence(&snapshot.policy, &provider,
            &[routine, flow.clone(), severe.clone()], &model, 961, true);
        assert_eq!(selected, vec![severe, flow]);
    }

    #[test]
    fn rejected_subset_feedback_is_audited_without_positive_learning() {
        let temporary = tempfile::tempdir().unwrap();
        let runtime = Runtime::open(temporary.path(), false, "/unused/nft".into()).unwrap();
        let (snapshot, mut proposal) = fixture(now(), "suricata");
        let staged = runtime
            .replace_policy(snapshot.policy, runtime.snapshot().unwrap().policy.revision)
            .unwrap();
        runtime
            .confirm(staged["commit_id"].as_str().unwrap())
            .unwrap();
        runtime.ingest(snapshot.evidence).unwrap();
        proposal.policy_revision = runtime.snapshot().unwrap().policy.revision;
        assert_eq!(
            runtime
                .record_proposal(proposal.clone(), None, false)
                .unwrap()["status"],
            "proposed"
        );
        runtime
            .feedback(
                &proposal.id,
                "true_positive",
                "first accepted observation set",
            )
            .unwrap();
        proposal.id = "rejected-subset".into();
        proposal.evidence_ids.truncate(1);
        assert_eq!(
            runtime
                .record_proposal(proposal.clone(), None, false)
                .unwrap()["status"],
            "rejected"
        );
        runtime
            .feedback(
                &proposal.id,
                "true_positive",
                "does not add a qualifying incident",
            )
            .unwrap();
        let result = runtime.snapshot().unwrap();
        assert_eq!(result.feedback.len(), 2);
        assert_eq!(
            result.adaptive_memory.patterns[0].confirmed_incidents.len(),
            1
        );
        assert!(result.adaptive_memory.patterns[0]
            .preferred_action
            .is_none());
        assert!(result.active_actions.is_empty());
    }
}
