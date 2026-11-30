//! Bounded, administrator-owned Suricata rule lifecycle.
//!
//! Model output cannot call these operations. The authenticated control service
//! owns this store and the fixed sensor rule path. A tested candidate is not a
//! claim of detection quality, and requesting a reload is not proof it completed.
use crate::{runtime, storage};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, File},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

pub const MAX_RULE_BYTES: usize = 1024 * 1024;
pub const MAX_RULES: usize = 10_000;
pub const MAX_VERSIONS: usize = 4;
const MAX_SOURCES: usize = 8;
const MAX_INDEX: u64 = 512 * 1024;
const CONFIG: &str = "/etc/aegis/suricata.yaml";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleSource {
    pub id: String,
    pub label: String,
    pub url: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub allow_private: bool,
    /// A public trust anchor, never a private key or arbitrary file path.
    #[serde(default)]
    pub ca_pem: Option<String>,
}
impl RuleSource {
    fn validate(&self) -> Result<()> {
        identifier(&self.id, 48)?;
        text_field(&self.label, 100)?;
        if self.id == "manual" && self.url.is_some() {
            bail!("manual source cannot have a download URL");
        }
        if self.id != "manual" && self.url.is_none() {
            bail!("download sources require an HTTPS URL");
        }
        if let Some(raw) = &self.url {
            if raw.len() > 2048 {
                bail!("source URL exceeds limit");
            }
            let u = reqwest::Url::parse(raw)?;
            if u.scheme() != "https"
                || u.host_str().is_none()
                || !u.username().is_empty()
                || u.password().is_some()
                || u.query().is_some()
                || u.fragment().is_some()
            {
                bail!("source URL must be HTTPS without credentials, queries or fragments");
            }
            if let Some(h) = u.host_str() {
                if let Ok(ip) = h.trim_matches(['[', ']']).parse::<IpAddr>() {
                    allowed_source_ip(ip, self.allow_private)?;
                }
            }
        }
        if let Some(ca) = &self.ca_pem {
            if ca.is_empty() || ca.len() > 32 * 1024 || ca.contains("PRIVATE KEY") {
                bail!("source CA must be a bounded public PEM certificate");
            }
            reqwest::Certificate::from_pem(ca.as_bytes())
                .context("invalid source CA certificate")?;
        }
        Ok(())
    }
}
fn manual_source() -> RuleSource {
    RuleSource {
        id: "manual".into(),
        label: "Administrator upload".into(),
        url: None,
        enabled: true,
        allow_private: false,
        ca_pem: None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateInput {
    pub expected_revision: u64,
    pub source_id: String,
    pub label: String,
    pub rules: String,
    #[serde(default)]
    pub disabled_sids: Vec<u32>,
    #[serde(default)]
    pub disabled_categories: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchInput {
    pub expected_revision: u64,
    pub source_id: String,
    pub label: String,
    /// Independently obtained expected content digest; HTTPS alone is not a signature.
    pub expected_sha256: String,
    #[serde(default)]
    pub disabled_sids: Vec<u32>,
    #[serde(default)]
    pub disabled_categories: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesInput {
    pub expected_revision: u64,
    pub sources: Vec<RuleSource>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateInput {
    pub expected_revision: u64,
    pub candidate_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionInput {
    pub expected_revision: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationReport {
    pub engine: String,
    pub validated_at: u64,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleVersion {
    pub id: String,
    pub label: String,
    pub source_id: String,
    pub created_at: u64,
    pub sha256: String,
    pub source_sha256: String,
    pub bytes: usize,
    pub enabled_rules: usize,
    pub disabled_sids: Vec<u32>,
    #[serde(default)]
    pub disabled_categories: Vec<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    pub validation: ValidationReport,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    target: String,
    previous: Option<String>,
    previous_previous: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema_version: u32,
    revision: u64,
    sources: Vec<RuleSource>,
    versions: Vec<RuleVersion>,
    active: Option<String>,
    previous: Option<String>,
    candidate: Option<String>,
    pending: Option<Pending>,
    #[serde(default)]
    last_error: Option<String>,
}
impl Default for Index {
    fn default() -> Self {
        Self {
            schema_version: 1,
            revision: 1,
            sources: vec![manual_source()],
            versions: vec![],
            active: None,
            previous: None,
            candidate: None,
            pending: None,
            last_error: None,
        }
    }
}

/// A dependency boundary for a real target validator and explicit offline tests.
/// It is never selected from an API request.
pub trait RuleValidator: Send + Sync {
    fn validate(&self, path: &Path) -> Result<ValidationReport>;
}
struct NativeValidator {
    live: bool,
}
impl RuleValidator for NativeValidator {
    fn validate(&self, path: &Path) -> Result<ValidationReport> {
        if !self.live {
            return Ok(ValidationReport {
                engine: "structural_lab_only".into(),
                validated_at: runtime::now(),
                detail:
                    "Rule structure checked. No Suricata process or live enforcement in lab mode."
                        .into(),
            });
        }
        let marker = storage::read_bounded(Path::new("/etc/aegis/appliance"), 128)?;
        if marker != b"AEGIS-DEDICATED-APPLIANCE\n" && marker != b"AEGIS-DEDICATED-APPLIANCE" {
            bail!("dedicated appliance marker required for rule validation");
        }
        let binary = ["/usr/bin/suricata", "/usr/sbin/suricata"]
            .iter()
            .find(|p| Path::new(p).is_file())
            .context("Suricata is not installed in this image")?;
        let base = Path::new("/run/aegis-rule-validation");
        match fs::create_dir(base) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let metadata = fs::symlink_metadata(base)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != 0 {
                bail!("validator directory must be a root-owned real directory");
            }
            fs::set_permissions(base, fs::Permissions::from_mode(0o711))?;
        }
        let dir = base.join(format!("test-{:016x}", rand::random::<u64>()));
        storage::private_dir(&dir)?;
        let result = (|| -> Result<ValidationReport> {
            let copied = dir.join("candidate.rules");
            storage::atomic_bytes(
                &copied,
                &storage::read_bounded(path, MAX_RULE_BYTES as u64)?,
            )?;
            let engine_logs = dir.join("logs");
            storage::private_dir(&engine_logs)?;
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                use std::os::unix::fs::PermissionsExt;
                for (p, owner, mode) in [
                    (&dir, 0, 0o750),
                    (&copied, 0, 0o440),
                    (&engine_logs, 65533, 0o700),
                ] {
                    let name = std::ffi::CString::new(p.as_os_str().as_bytes())?;
                    if unsafe { libc::chown(name.as_ptr(), owner, 65533) } != 0 {
                        bail!("cannot assign isolated rule validator files");
                    }
                    fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
                }
            }
            let log = storage::private_file(&dir.join("validator.log"), true)?;
            let mut cmd = Command::new(binary);
            cmd.args(["-T", "-c", CONFIG, "-S"])
                .arg(&copied)
                .arg("-l")
                .arg(&engine_logs)
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .stdin(Stdio::null())
                .stdout(log.try_clone()?)
                .stderr(log);
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                unsafe {
                    cmd.pre_exec(|| {
                        for (resource, limit) in [
                            (libc::RLIMIT_CPU, 15),
                            (libc::RLIMIT_FSIZE, 262144),
                            (libc::RLIMIT_AS, 768 * 1024 * 1024),
                        ] {
                            let r = libc::rlimit {
                                rlim_cur: limit,
                                rlim_max: limit,
                            };
                            if libc::setrlimit(resource, &r) != 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                        }
                        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::setgroups(0, std::ptr::null()) != 0
                            || libc::setgid(65533) != 0
                            || libc::setuid(65533) != 0
                        {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }
            let mut child = cmd
                .spawn()
                .context("could not start bounded Suricata validation")?;
            let start = Instant::now();
            let status = loop {
                if let Some(s) = child.try_wait()? {
                    break s;
                }
                if start.elapsed() > Duration::from_secs(20) {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("Suricata validation timed out");
                }
                std::thread::sleep(Duration::from_millis(25));
            };
            let bytes =
                storage::read_bounded(&dir.join("validator.log"), 262144).unwrap_or_default();
            let diagnostic = String::from_utf8_lossy(&bytes);
            let detail: String = diagnostic
                .chars()
                .rev()
                .take(2048)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if !status.success() {
                bail!("Suricata rejected candidate: {}", detail.trim());
            }
            Ok(ValidationReport {engine:"suricata_test".into(),validated_at:runtime::now(),detail:"The installed Suricata engine accepted the candidate with the appliance configuration.".into()})
        })();
        let _ = fs::remove_dir_all(dir);
        result
    }
}

#[derive(Clone)]
pub struct DetectionStore {
    root: PathBuf,
    live: bool,
    validator: Arc<dyn RuleValidator>,
}
impl DetectionStore {
    pub fn new(state_dir: &Path, live: bool) -> Self {
        Self {
            root: state_dir.to_owned(),
            live,
            validator: Arc::new(NativeValidator { live }),
        }
    }
    pub fn with_validator(state_dir: &Path, validator: Arc<dyn RuleValidator>) -> Self {
        Self {
            root: state_dir.to_owned(),
            live: false,
            validator,
        }
    }
    fn dir(&self) -> PathBuf {
        self.root.join("detection")
    }
    fn version_path(&self, id: &str) -> Result<PathBuf> {
        version_id(id)?;
        Ok(self.dir().join("versions").join(format!("{id}.rules")))
    }
    fn source_path(&self, id: &str) -> Result<PathBuf> {
        version_id(id)?;
        Ok(self.dir().join("versions").join(format!("{id}.source")))
    }
    fn rules_path(&self) -> PathBuf {
        self.root.join("sensor/local.rules")
    }
    fn lock(&self) -> Result<File> {
        storage::private_dir(&self.root)?;
        storage::private_dir(&self.dir())?;
        storage::private_dir(&self.dir().join("versions"))?;
        let f = storage::private_file(&self.dir().join("writer.lock"), false)?;
        f.lock_exclusive()?;
        Ok(f)
    }
    fn load(&self) -> Result<Index> {
        let p = self.dir().join("index.json");
        let i: Index = if p.exists() {
            serde_json::from_slice(&storage::read_bounded(&p, MAX_INDEX)?)?
        } else {
            Index::default()
        };
        Self::validate_index(&i)?;
        Ok(i)
    }
    fn validate_index(i: &Index) -> Result<()> {
        if i.schema_version != 1
            || i.revision == 0
            || i.versions.len() > MAX_VERSIONS
            || i.sources.is_empty()
            || i.sources.len() > MAX_SOURCES
        {
            bail!("invalid detection state");
        }
        let mut ids = HashSet::new();
        for s in &i.sources {
            s.validate()?;
            if !ids.insert(&s.id) {
                bail!("duplicate source identity");
            }
        }
        if !i
            .sources
            .iter()
            .any(|s| s.id == "manual" && s.enabled && s.url.is_none())
        {
            bail!("enabled manual source is required");
        }
        ids.clear();
        for v in &i.versions {
            version_id(&v.id)?;
            hash_text(&v.sha256)?;
            hash_text(&v.source_sha256)?;
            text_field(&v.label, 100)?;
            identifier(&v.source_id, 48)?;
            if v.bytes == 0
                || v.bytes > MAX_RULE_BYTES
                || v.enabled_rules == 0
                || v.enabled_rules > MAX_RULES
                || v.disabled_sids.len() > MAX_RULES
                || v.disabled_categories.len() > 64
                || v.categories.len() > 128
                || v.validation.detail.len() > 4096
            {
                bail!("invalid rule version metadata");
            }
            if !["structural_lab_only", "suricata_test", "imported_existing"]
                .contains(&v.validation.engine.as_str())
            {
                bail!("unknown rule validation mode");
            }
            if !ids.insert(&v.id) {
                bail!("duplicate rule version");
            }
        }
        for id in [&i.active, &i.previous, &i.candidate].into_iter().flatten() {
            if !ids.contains(id) {
                bail!("missing referenced ruleset");
            }
        }
        if let Some(p) = &i.pending {
            for id in [
                Some(&p.target),
                p.previous.as_ref(),
                p.previous_previous.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if !ids.contains(id) {
                    bail!("missing pending ruleset");
                }
            }
        }
        if i.last_error.as_ref().is_some_and(|e| e.len() > 4096) {
            bail!("detection error exceeds metadata limit");
        }
        Ok(())
    }
    fn save(&self, i: &Index) -> Result<()> {
        let b = serde_json::to_vec_pretty(i)?;
        if b.len() as u64 > MAX_INDEX {
            bail!("detection metadata exceeds limit");
        }
        storage::atomic_bytes(&self.dir().join("index.json"), &b)
    }
    fn audit(&self, event: &str, details: Value) -> Result<()> {
        storage::Audit::open(&self.dir())?.append(runtime::now(), event, details)
    }
    fn check_revision(i: &Index, expected: u64) -> Result<()> {
        if i.revision != expected {
            bail!("detection revision changed; refresh before saving");
        }
        if i.pending.is_some() {
            bail!("detection activation recovery is pending");
        }
        Ok(())
    }
    fn get_version<'a>(i: &'a Index, id: &str) -> Result<&'a RuleVersion> {
        i.versions
            .iter()
            .find(|v| v.id == id)
            .context("unknown rule version")
    }
    fn verified_content(&self, i: &Index, id: &str) -> Result<Vec<u8>> {
        let v = Self::get_version(i, id)?;
        let data = storage::read_bounded(&self.version_path(id)?, MAX_RULE_BYTES as u64)?;
        if data.len() != v.bytes || storage::digest(&data) != v.sha256 {
            bail!("stored ruleset integrity check failed");
        }
        Ok(data)
    }
    fn prune(&self, i: &mut Index) -> Result<()> {
        while i.versions.len() > MAX_VERSIONS {
            let idx = i
                .versions
                .iter()
                .rposition(|v| {
                    Some(&v.id) != i.active.as_ref()
                        && Some(&v.id) != i.previous.as_ref()
                        && Some(&v.id) != i.candidate.as_ref()
                })
                .context("all retained rulesets are protected")?;
            let v = i.versions.remove(idx);
            let _ = fs::remove_file(self.version_path(&v.id)?);
            let _ = fs::remove_file(self.source_path(&v.id)?);
        }
        Ok(())
    }
    /// Resolve an interrupted file/index transaction before returning writable status.
    pub fn recover(&self) -> Result<bool> {
        let _lock = self.lock()?;
        let mut i = self.load()?;
        let Some(p) = i.pending.clone() else {
            return Ok(false);
        };
        storage::private_dir(&self.root.join("sensor"))?;
        if let Some(id) = &p.previous {
            let data = self.verified_content(&i, id)?;
            storage::atomic_bytes(&self.rules_path(), &data)?;
        } else if self.rules_path().exists() {
            fs::remove_file(self.rules_path())?;
            File::open(self.root.join("sensor"))?.sync_all()?;
        }
        i.active = p.previous;
        i.previous = p.previous_previous;
        i.pending = None;
        i.revision = i.revision.checked_add(1).context("revision exhausted")?;
        i.last_error =
            Some("Interrupted rule activation was restored to its previous file.".into());
        self.save(&i)?;
        if self.live {
            self.request_reload(&i)?;
        }
        self.audit(
            "detection.activation.recovered",
            json!({"active":i.active,"revision":i.revision}),
        )?;
        Ok(true)
    }
    pub fn validate_active_rules(&self) -> Result<ValidationReport> {
        let _lock = self.lock()?;
        let i = self.load()?;
        if i.pending.is_some() {
            bail!("recover interrupted rule activation before starting inspection");
        }
        let data = storage::read_bounded(&self.rules_path(), MAX_RULE_BYTES as u64)?;
        prepare_rules(
            std::str::from_utf8(&data).context("installed rules are not UTF-8")?,
            &[],
        )?;
        if let Some(id) = &i.active {
            let version = Self::get_version(&i, id)?;
            if storage::digest(&data) != version.sha256 {
                bail!("installed rules differ from their validated managed version");
            }
        }
        self.validator.validate(&self.rules_path())
    }
    /// Capture exact committed detection files while excluding audits, locks,
    /// unreferenced history, and any caller-selected filesystem paths.
    pub fn export_backup_files(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        let _lock = self.lock()?;
        let i = self.load()?;
        if i.pending.is_some() {
            bail!("recover interrupted rule activation before exporting a backup");
        }
        let mut files = BTreeMap::new();
        let index = self.dir().join("index.json");
        if index.exists() {
            files.insert(
                "detection/index.json".into(),
                storage::read_bounded(&index, MAX_INDEX)?,
            );
        }
        for v in &i.versions {
            for (suffix, path) in [
                ("rules", self.version_path(&v.id)?),
                ("source", self.source_path(&v.id)?),
            ] {
                files.insert(
                    format!("detection/versions/{}.{suffix}", v.id),
                    storage::read_bounded(&path, MAX_RULE_BYTES as u64)?,
                );
            }
        }
        if self.rules_path().exists() {
            files.insert(
                "sensor/local.rules".into(),
                storage::read_bounded(&self.rules_path(), MAX_RULE_BYTES as u64)?,
            );
        }
        validate_backup_files(&files, false)?;
        Ok(files)
    }
    pub fn status(&self) -> Result<Value> {
        let _lock = self.lock()?;
        let i = self.load()?;
        let observed = if self.live {
            storage::read_bounded(Path::new("/run/aegis/sensor-status.json"), 16384)
                .ok()
                .and_then(|d| serde_json::from_slice::<Value>(&d).ok())
        } else {
            None
        };
        let active = i
            .active
            .as_ref()
            .and_then(|id| i.versions.iter().find(|v| &v.id == id));
        let running_current = active.is_some_and(|v| {
            observed.as_ref().is_some_and(|o| {
                o["status"] == "running"
                    && o["hardening_verified"] == true
                    && o["rules_sha256"] == v.sha256
                    && o["checked_at"].as_u64().is_some_and(|t| {
                        t <= runtime::now().saturating_add(2)
                            && runtime::now().saturating_sub(t) <= 30
                    })
            })
        });
        let drift = if let Some(v) = active {
            storage::read_bounded(&self.rules_path(), MAX_RULE_BYTES as u64)
                .map(|d| storage::digest(&d) != v.sha256)
                .unwrap_or(true)
        } else {
            false
        };
        Ok(
            json!({"revision":i.revision,"sources":i.sources,"versions":i.versions,"active_id":i.active,"previous_id":i.previous,"candidate_id":i.candidate,"recovery_pending":i.pending.is_some(),"last_error":i.last_error,"live":self.live,"sensor":observed,"running_current_rules":running_current,"installed_file_drift":drift,"unmanaged_rules_present":active.is_none()&&self.rules_path().exists(),"limits":{"max_rule_bytes":MAX_RULE_BYTES,"max_rules":MAX_RULES,"retained_versions":MAX_VERSIONS,"max_sources":MAX_SOURCES},"note":if self.live{"A validated ruleset requires an enabled, healthy sensor to inspect traffic."}else{"Lab mode checks and stores rules without a live sensor or firewall change."}}),
        )
    }
    pub fn save_sources(&self, input: SourcesInput) -> Result<Value> {
        let _lock = self.lock()?;
        let mut i = self.load()?;
        Self::check_revision(&i, input.expected_revision)?;
        if input.sources.is_empty() || input.sources.len() > MAX_SOURCES {
            bail!("configure between one and eight rule sources");
        }
        let mut ids = HashSet::new();
        for s in &input.sources {
            s.validate()?;
            if !ids.insert(&s.id) {
                bail!("duplicate source id");
            }
        }
        if !input
            .sources
            .iter()
            .any(|s| s.id == "manual" && s.enabled && s.url.is_none())
        {
            bail!("enabled manual source must be retained");
        }
        self.audit(
            "detection.sources.intent",
            json!({"ids":ids,"revision":i.revision}),
        )?;
        i.sources = input.sources;
        i.revision = i.revision.checked_add(1).context("revision exhausted")?;
        self.save(&i)?;
        Ok(json!({"revision":i.revision,"sources":i.sources}))
    }
    pub fn stage(&self, input: CandidateInput) -> Result<Value> {
        self.stage_with_origin(input, None)
    }
    fn stage_with_origin(
        &self,
        input: CandidateInput,
        downloaded_hash: Option<&str>,
    ) -> Result<Value> {
        text_field(&input.label, 100)?;
        identifier(&input.source_id, 48)?;
        let (effective, count, disabled, categories) = prepare_rules_selected(
            &input.rules,
            &input.disabled_sids,
            &input.disabled_categories,
        )?;
        let _lock = self.lock()?;
        let mut i = self.load()?;
        Self::check_revision(&i, input.expected_revision)?;
        let source = i
            .sources
            .iter()
            .find(|s| s.id == input.source_id && s.enabled)
            .context("source is unknown or disabled")?;
        if source.url.is_some() && downloaded_hash.is_none() {
            bail!("HTTPS source candidates must be acquired through the checked fetch operation");
        }
        let source_hash = storage::digest(input.rules.as_bytes());
        if downloaded_hash.is_some_and(|h| h != source_hash) {
            bail!("downloaded source digest mismatch");
        }
        let hash = storage::digest(&effective);
        let id = format!(
            "r-{}",
            &storage::digest(format!("{}:{}:{}", hash, source_hash, source.id).as_bytes())
        );
        let path = self.version_path(&id)?;
        storage::atomic_bytes(&path, &effective)?;
        let validation = match self.validator.validate(&path) {
            Ok(v) => v,
            Err(e) => {
                if !i.versions.iter().any(|v| v.id == id) {
                    let _ = fs::remove_file(&path);
                }
                return Err(e);
            }
        };
        self.audit(
            "detection.candidate.validated",
            json!({"id":id,"source":input.source_id,"sha256":hash,"engine":validation.engine}),
        )?;
        storage::atomic_bytes(&self.source_path(&id)?, input.rules.as_bytes())?;
        let version = RuleVersion {
            id: id.clone(),
            label: input.label,
            source_id: input.source_id,
            created_at: runtime::now(),
            sha256: hash,
            source_sha256: source_hash,
            bytes: effective.len(),
            enabled_rules: count,
            disabled_sids: disabled,
            disabled_categories: input.disabled_categories,
            categories,
            validation,
        };
        i.versions.retain(|v| v.id != id);
        i.versions.insert(0, version.clone());
        i.candidate = Some(id);
        i.revision = i.revision.checked_add(1).context("revision exhausted")?;
        i.last_error = None;
        self.prune(&mut i)?;
        self.save(&i)?;
        Ok(json!({"revision":i.revision,"candidate":version,"activated":false}))
    }
    pub async fn fetch(&self, input: FetchInput) -> Result<Value> {
        hash_text(&input.expected_sha256)?;
        text_field(&input.label, 100)?;
        let source = {
            let _lock = self.lock()?;
            let i = self.load()?;
            Self::check_revision(&i, input.expected_revision)?;
            i.sources
                .iter()
                .find(|s| s.id == input.source_id && s.enabled && s.url.is_some())
                .cloned()
                .context("enabled HTTPS source required")?
        };
        let url = reqwest::Url::parse(source.url.as_ref().unwrap())?;
        let host = url
            .host_str()
            .context("missing source host")?
            .trim_matches(['[', ']']);
        let port = url.port_or_known_default().context("missing source port")?;
        let addresses: Vec<SocketAddr> = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .context("source DNS timed out")??
        .collect();
        if addresses.is_empty() || addresses.len() > 32 {
            bail!("source DNS returned no usable bounded address set");
        }
        for a in &addresses {
            allowed_source_ip(a.ip(), source.allow_private)?;
        }
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .resolve_to_addrs(host, &addresses);
        if let Some(ca) = &source.ca_pem {
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes())?);
        }
        let mut response = builder
            .build()?
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "text/plain")
            .send()
            .await
            .context("rule source request failed")?;
        if !response.status().is_success() {
            bail!("rule source returned HTTP {}", response.status().as_u16());
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RULE_BYTES as u64)
        {
            bail!("rule source exceeds byte limit");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > MAX_RULE_BYTES {
                bail!("rule source exceeds byte limit");
            }
            bytes.extend_from_slice(&chunk);
        }
        if storage::digest(&bytes) != input.expected_sha256 {
            bail!("downloaded rules do not match the expected SHA-256");
        }
        let rules = String::from_utf8(bytes)
            .context("rule source must contain UTF-8 plain text, not an archive")?;
        self.stage_with_origin(
            CandidateInput {
                expected_revision: input.expected_revision,
                source_id: input.source_id,
                label: input.label,
                rules,
                disabled_sids: input.disabled_sids,
                disabled_categories: input.disabled_categories,
            },
            Some(&input.expected_sha256),
        )
    }
    /// Activation installs the tested file; sensor acknowledgement is reported separately.
    pub fn activate(&self, input: ActivateInput) -> Result<Value> {
        version_id(&input.candidate_id)?;
        let _lock = self.lock()?;
        let mut i = self.load()?;
        Self::check_revision(&i, input.expected_revision)?;
        if i.candidate.as_deref() != Some(&input.candidate_id) {
            bail!("candidate changed; refresh before activation");
        }
        self.install(&mut i, &input.candidate_id, false)
    }
    pub fn rollback(&self, input: RevisionInput) -> Result<Value> {
        let _lock = self.lock()?;
        let mut i = self.load()?;
        Self::check_revision(&i, input.expected_revision)?;
        let target = i
            .previous
            .clone()
            .context("no previous managed ruleset is available")?;
        self.install(&mut i, &target, true)
    }
    fn install(&self, i: &mut Index, target: &str, rollback: bool) -> Result<Value> {
        let data = self.verified_content(i, target)?;
        self.validator.validate(&self.version_path(target)?)?;
        storage::private_dir(&self.root.join("sensor"))?;
        // Preserve any pre-existing operator rules before the first managed switch.
        if i.active.is_none() && self.rules_path().exists() {
            let old = storage::read_bounded(&self.rules_path(), MAX_RULE_BYTES as u64)?;
            let text = std::str::from_utf8(&old).context("existing rules are not UTF-8")?;
            let (_, count, _) = prepare_rules(text, &[])?;
            let hash = storage::digest(&old);
            let id = format!("r-{}", storage::digest(format!("legacy:{hash}").as_bytes()));
            storage::atomic_bytes(&self.version_path(&id)?, &old)?;
            storage::atomic_bytes(&self.source_path(&id)?, &old)?;
            i.versions.push(RuleVersion {
                id: id.clone(),
                label: "Previously installed operator rules".into(),
                source_id: "manual".into(),
                created_at: runtime::now(),
                sha256: hash.clone(),
                source_sha256: hash,
                bytes: old.len(),
                enabled_rules: count,
                disabled_sids: vec![],
                disabled_categories: vec![],
                categories: vec![],
                validation: ValidationReport {
                    engine: "imported_existing".into(),
                    validated_at: 0,
                    detail: "Preserved existing file; will be revalidated before rollback.".into(),
                },
            });
            i.active = Some(id);
        }
        self.audit(
            "detection.activation.intent",
            json!({"target":target,"previous":i.active,"rollback":rollback}),
        )?;
        i.pending = Some(Pending {
            target: target.into(),
            previous: i.active.clone(),
            previous_previous: i.previous.clone(),
        });
        self.prune(i)?;
        self.save(i)?;
        storage::atomic_bytes(&self.rules_path(), &data)?;
        let prior = i.active.replace(target.into());
        i.previous = prior;
        i.candidate = None;
        i.pending = None;
        i.last_error = None;
        i.revision = i.revision.checked_add(1).context("revision exhausted")?;
        self.save(i)?;
        let warning = if self.live {
            self.request_reload(i).err().map(|e|format!("Rules installed; sensor reload request failed: {e}. Restart the sensor through the local console."))
        } else {
            None
        };
        let audit_warning=self.audit("detection.activation.committed",json!({"active":i.active,"revision":i.revision,"reload_requested":self.live&&warning.is_none()})).err().map(|e|format!("Rules installed, but trailing detection audit failed: {e}"));
        Ok(
            json!({"revision":i.revision,"active_id":i.active,"previous_id":i.previous,"reload_requested":self.live&&warning.is_none(),"enforcement_confirmed":false,"warning":warning.or(audit_warning),"lab_only":!self.live}),
        )
    }
    fn request_reload(&self, i: &Index) -> Result<()> {
        let target = i
            .active
            .as_ref()
            .and_then(|id| i.versions.iter().find(|v| &v.id == id));
        storage::atomic_json(
            Path::new("/run/aegis/sensor-reload.request"),
            &json!({"schema_version":1,"revision":i.revision,"rules_sha256":target.map(|v|v.sha256.as_str()),"requested_at":runtime::now()}),
        )
    }
}
/// Recognized configuration-backup names relative to the controller directory.
/// This does not authorize arbitrary paths or include audit/temporary files.
pub fn backup_file_bound(name: &str) -> Option<u64> {
    match name {
        "detection/index.json" => Some(MAX_INDEX),
        "sensor/local.rules" => Some(MAX_RULE_BYTES as u64),
        _ => {
            let rest = name.strip_prefix("detection/versions/")?;
            let id = rest
                .strip_suffix(".rules")
                .or_else(|| rest.strip_suffix(".source"))?;
            version_id(id).ok()?;
            Some(MAX_RULE_BYTES as u64)
        }
    }
}
/// Validate a complete detection subset of an authenticated backup in memory.
/// Other configuration files are ignored. Native Suricata validation still runs
/// in the isolated validator before inspection starts on the restored appliance.
pub fn validate_backup_files(files: &BTreeMap<String, Vec<u8>>, require_rules: bool) -> Result<()> {
    let mut present = BTreeSet::new();
    for (name, data) in files
        .iter()
        .filter(|(n, _)| n.starts_with("detection/") || n.starts_with("sensor/"))
    {
        let limit = backup_file_bound(name).context("unknown detection backup path")?;
        if data.len() as u64 > limit {
            bail!("detection backup file exceeds its limit");
        }
        present.insert(name.as_str());
    }
    if present.len() > 2 + MAX_VERSIONS * 2 {
        bail!("detection backup has too many files");
    }
    let installed = files.get("sensor/local.rules");
    if require_rules && installed.is_none() {
        bail!("inspection-enabled backup is missing sensor/local.rules");
    }
    if let Some(data) = installed {
        prepare_rules(
            std::str::from_utf8(data).context("installed backup rules are not UTF-8")?,
            &[],
        )?;
    }
    let Some(raw) = files.get("detection/index.json") else {
        if present.iter().any(|n| n.starts_with("detection/")) {
            bail!("detection backup is missing its index");
        }
        return Ok(());
    };
    let index: Index = serde_json::from_slice(raw)?;
    DetectionStore::validate_index(&index)?;
    if index.pending.is_some() {
        bail!("detection backup contains an unfinished activation");
    }
    let mut expected = BTreeSet::from(["detection/index.json".to_owned()]);
    if installed.is_some() {
        expected.insert("sensor/local.rules".to_owned());
    }
    for v in &index.versions {
        let rules_name = format!("detection/versions/{}.rules", v.id);
        let source_name = format!("detection/versions/{}.source", v.id);
        let rules = files
            .get(&rules_name)
            .context("detection backup is missing a retained ruleset")?;
        let source = files
            .get(&source_name)
            .context("detection backup is missing original rule content")?;
        if rules.len() != v.bytes
            || storage::digest(rules) != v.sha256
            || storage::digest(source) != v.source_sha256
        {
            bail!("detection backup rule digest mismatch");
        }
        let (selected, count, disabled, categories) = prepare_rules_selected(
            std::str::from_utf8(source)?,
            &v.disabled_sids,
            &v.disabled_categories,
        )?;
        if count != v.enabled_rules || disabled != v.disabled_sids {
            bail!("detection backup selection metadata mismatch");
        }
        if v.validation.engine == "imported_existing" {
            if rules != source || !v.disabled_sids.is_empty() || !v.disabled_categories.is_empty() {
                bail!("legacy detection backup content mismatch");
            }
        } else if &selected != rules || categories != v.categories {
            bail!("detection backup selection does not reproduce the retained rules");
        }
        if index.active.as_deref() == Some(&v.id) && installed != Some(rules) {
            bail!("installed backup rules differ from the active managed version");
        }
        expected.insert(rules_name);
        expected.insert(source_name);
    }
    if present.len() != expected.len() || present.iter().any(|n| !expected.contains(*n)) {
        bail!("detection backup includes unreferenced rule files");
    }
    Ok(())
}
fn identifier(value: &str, max: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > max
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        bail!("invalid identifier");
    }
    Ok(())
}
fn text_field(value: &str, max: usize) -> Result<()> {
    if value.trim().is_empty() || value.len() > max || value.chars().any(char::is_control) {
        bail!("invalid label");
    }
    Ok(())
}
fn hash_text(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("expected a lowercase SHA-256 digest");
    }
    Ok(())
}
fn version_id(value: &str) -> Result<()> {
    hash_text(
        value
            .strip_prefix("r-")
            .context("invalid rule version id")?,
    )
}
fn allowed_source_ip(ip: IpAddr, allow_private: bool) -> Result<()> {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            if v.is_unspecified()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || o[0] == 0
                || o[0] >= 240
            {
                bail!("rule source address is reserved or local-only");
            }
            if v.is_private() && !allow_private {
                bail!("private rule sources require explicit permission");
            }
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return allowed_source_ip(IpAddr::V4(v4), allow_private);
            }
            let o = v.octets();
            if v.is_unspecified()
                || v.is_loopback()
                || v.is_multicast()
                || (o[0] == 0xfe && o[1] & 0xc0 == 0x80)
            {
                bail!("rule source address is reserved or local-only");
            }
            if o[0] & 0xfe == 0xfc && !allow_private {
                bail!("private rule sources require explicit permission");
            }
        }
    }
    Ok(())
}
/// A deliberately bounded single-line rule subset. The target Suricata engine
/// remains the syntax authority; unsafe file/script extensions are disallowed.
pub fn prepare_rules(raw: &str, disabled: &[u32]) -> Result<(Vec<u8>, usize, Vec<u32>)> {
    let (content, count, disabled, _) = prepare_rules_selected(raw, disabled, &[])?;
    Ok((content, count, disabled))
}
fn prepare_rules_selected(
    raw: &str,
    disabled: &[u32],
    disabled_categories: &[String],
) -> Result<(Vec<u8>, usize, Vec<u32>, Vec<String>)> {
    if raw.is_empty()
        || raw.len() > MAX_RULE_BYTES
        || raw.bytes().any(|b| b < 32 && !b"\n\r\t".contains(&b))
    {
        bail!("rules must be bounded UTF-8 text without control bytes");
    }
    if disabled.len() > MAX_RULES {
        bail!("disabled SID list exceeds limit");
    }
    let disabled_set: BTreeSet<u32> = disabled.iter().copied().collect();
    if disabled_set.len() != disabled.len() || disabled_set.contains(&0) {
        bail!("disabled SIDs must be unique nonzero integers");
    }
    let cats: BTreeSet<String> = disabled_categories.iter().cloned().collect();
    if cats.len() != disabled_categories.len() || cats.len() > 64 {
        bail!("disabled classifications must be unique and bounded");
    }
    for c in &cats {
        identifier(c, 64)?;
    }
    let mut available = BTreeSet::new();
    let mut seen = HashSet::new();
    let mut enabled = 0usize;
    let mut output = String::new();
    for (line_no, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > 16384 {
            bail!("rule line {} exceeds16KiB", line_no + 1);
        }
        let open = line
            .find('(')
            .context("each rule needs a parenthesized option list on one line")?;
        if !line.ends_with(')') {
            bail!("one complete rule per line is required");
        }
        let header: Vec<&str> = line[..open].split_whitespace().collect();
        if header.len() != 7
            || ![
                "alert",
                "drop",
                "pass",
                "reject",
                "rejectsrc",
                "rejectdst",
                "rejectboth",
            ]
            .contains(&header[0])
            || !["->", "<>"].contains(&header[4])
        {
            bail!("invalid rule header on line {}", line_no + 1);
        }
        let body = &line[open + 1..line.len() - 1];
        let mut quoted = false;
        let mut escaped = false;
        let mut start = 0;
        let mut sid = None;
        let mut category = None;
        for (idx, c) in body.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if c == '\\' && quoted {
                escaped = true;
                continue;
            }
            if c == '"' {
                quoted = !quoted;
                continue;
            }
            if !quoted && (c == '(' || c == ')') {
                bail!("unquoted nested rule options are unsupported");
            }
            if c == ';' && !quoted {
                let part = body[start..idx].trim();
                start = idx + 1;
                if part.is_empty() {
                    continue;
                }
                let (key, value) = part.split_once(':').unwrap_or((part, ""));
                let key = key.trim().to_ascii_lowercase();
                if key.starts_with("lua") || ["dataset", "datarep"].contains(&key.as_str()) {
                    bail!("file-backed and executable rule extensions are not permitted");
                }
                if key == "classtype" {
                    if category.is_some() {
                        bail!("duplicate classtype option");
                    }
                    let v = value.trim();
                    identifier(v, 64)?;
                    category = Some(v.to_owned());
                }
                if key == "sid" {
                    if sid.is_some() {
                        bail!("duplicate sid option");
                    }
                    let n = value
                        .trim()
                        .parse::<u32>()
                        .context("SID must be a nonzero32-bit integer")?;
                    if n == 0 {
                        bail!("SID zero is invalid");
                    }
                    sid = Some(n);
                }
            }
        }
        if quoted || escaped || !body[start..].trim().is_empty() {
            bail!("unterminated rule string or option list");
        }
        let sid = sid.context("every managed rule requires a sid")?;
        if !seen.insert(sid) {
            bail!("duplicate SID {sid}");
        }
        if seen.len() > MAX_RULES {
            bail!("rule count exceeds limit");
        }
        let category = category.unwrap_or_else(|| "unclassified".into());
        available.insert(category.clone());
        if available.len() > 128 {
            bail!("classification count exceeds limit");
        }
        if !disabled_set.contains(&sid) && !cats.contains(&category) {
            enabled += 1;
            output.push_str(line);
            output.push('\n');
        }
    }
    if seen.is_empty() || enabled == 0 {
        bail!("at least one enabled rule is required");
    }
    if disabled_set.iter().any(|id| !seen.contains(id)) {
        bail!("disabled SID does not exist in this ruleset");
    }
    if cats.iter().any(|c| !available.contains(c)) {
        bail!("disabled classification does not exist in this ruleset");
    }
    Ok((
        output.into_bytes(),
        enabled,
        disabled_set.into_iter().collect(),
        available.into_iter().collect(),
    ))
}
