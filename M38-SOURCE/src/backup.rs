//! Encrypted configuration snapshots and atomic, recoverable directory restore.
//! The passphrase is never persisted. A backup is an explicit allowlist of files,
//! not a tar archive or an instruction stream. Live restore requires the service
//! writer to be stopped; the previous complete directory remains available until
//! independent health confirmation.
use crate::{
    network::NetworkConfig,
    runtime::{self, Snapshot},
    storage,
    updates::{self, BootHealth},
};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, File},
    io::Write,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

pub const MAGIC: &[u8; 10] = b"AEGISBAK\0\x01";
// Two full Geo families, the previous non-Geo allowance and bounded JSON metadata.
const MAX_SOURCE: u64 = 2 * crate::geo::MAX_UPLOAD_BYTES as u64 + 104 * 1024 * 1024;
pub const MAX_BACKUP_BYTES: u64 = 2 * MAX_SOURCE + 8 * 1024 * 1024;
const ITERATIONS: u32 = 600_000;
const RESTORE_WINDOW: u64 = 120;
pub(crate) const RESTORE_STARTUP_WINDOW: u64 = 480;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    sha256: String,
    data_hex: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    schema_version: u32,
    product: String,
    created_at: u64,
    release: String,
    state_schema: u32,
    files: Vec<Entry>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub id: Option<String>,
    pub created_at: u64,
    pub release: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub includes_provider_secrets: bool,
    pub includes_management_certificate: bool,
    pub includes_detection_rules: bool,
    pub includes_administrator_credential: bool,
    #[serde(default)]
    pub includes_geo_database: bool,
    /// Authenticated archive generation before normalization to current state.
    /// Zero denotes an older pending-restore journal lacking this display field.
    #[serde(default)]
    pub source_state_schema: u32,
    #[serde(default)]
    pub includes_inspection_authority: bool,
    #[serde(default)]
    pub includes_vpn_secrets: bool,
    #[serde(default)]
    pub includes_ssh_host_identity: bool,
    #[serde(default)]
    pub legacy_ssh_flag_disabled: bool,
    pub temporary_actions_cleared: bool,
    pub phase: String,
    pub requires_restart: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Restore {
    schema_version: u32,
    id: String,
    phase: String,
    source_inode: u64,
    candidate_inode: u64,
    source_device: u64,
    source_credential_sha256: String,
    files_sha256: BTreeMap<String, String>,
    origin_boot_id: String,
    deadline_uptime: Option<u64>,
    // Older journals already started their health window at the exchange.
    // Default false preserves that deadline instead of extending recovery.
    #[serde(default)]
    awaiting_startup: bool,
    summary: Summary,
}

fn passphrase(value: &str) -> Result<()> {
    if !(12..=256).contains(&value.len()) || value.chars().any(char::is_control) {
        bail!("backup passphrase must contain 12–256 UTF-8 bytes without control characters");
    }
    Ok(())
}
fn derive(value: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).unwrap(),
        salt,
        value.as_bytes(),
        &mut key,
    );
    key
}
fn encrypted_buffer(password: &str, plain_size: usize, write: impl FnOnce(&mut Vec<u8>) -> Result<()>) -> Result<Vec<u8>> {
    passphrase(password)?;
    let random = SystemRandom::new();
    let mut salt = [0; 16];
    let mut nonce = [0; 12];
    random
        .fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("secure random failed"))?;
    random
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("secure random failed"))?;
    let mut header = Vec::from(MAGIC.as_slice());
    header.extend_from_slice(&ITERATIONS.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let mut derived = derive(password, &salt, ITERATIONS);
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &derived)
            .map_err(|_| anyhow::anyhow!("backup encryption key failed"))?,
    );
    derived.fill(0);
    let aad: [u8; 42] = header.as_slice().try_into()?;
    anyhow::ensure!(plain_size as u64 + 58 <= MAX_BACKUP_BYTES, "encrypted backup exceeds the size bound");
    header.try_reserve_exact(plain_size + 16).context("insufficient memory for encrypted archive")?;
    write(&mut header)?;
    anyhow::ensure!(header.len() == plain_size + 42, "archive length changed during encoding");
    let tag = key.seal_in_place_separate_tag(aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(&aad[..]), &mut header[42..])
        .map_err(|_| anyhow::anyhow!("backup encryption failed"))?;
    header.extend_from_slice(tag.as_ref());
    Ok(header)
}
fn open_archive(mut data: Vec<u8>, password: &str) -> Result<Vec<u8>> {
    passphrase(password)?;
    if data.len() < 58 || data.len() as u64 > MAX_BACKUP_BYTES || &data[..10] != MAGIC {
        bail!("invalid encrypted backup format or size");
    }
    let iterations = u32::from_be_bytes(data[10..14].try_into()?);
    // Do not allow hostile input to select unbounded CPU work or weak KDF settings.
    if iterations != ITERATIONS {
        bail!("unsupported backup key-derivation parameters");
    }
    let mut key_bytes = derive(password, &data[14..30], iterations);
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &key_bytes)
            .map_err(|_| anyhow::anyhow!("backup key failed"))?,
    );
    key_bytes.fill(0);
    let nonce: [u8; 12] = data[30..42].try_into()?;
    let aad: [u8; 42] = data[..42].try_into()?;
    let opened = key.open_within(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&aad[..]), &mut data, 42..)
        .map_err(|_| anyhow::anyhow!("backup authentication failed; passphrase is wrong or the file was modified"))?;
    let len = opened.len();
    data.truncate(len);
    Ok(data)
}
#[cfg(test)]
fn decrypt(data: &[u8], password: &str) -> Result<Vec<u8>> { open_archive(data.to_vec(), password) }
fn allowed(name: &str) -> bool {
    if crate::extensions::backup_bound(name).is_some() {
        return true;
    }
    if crate::detection::backup_file_bound(name).is_some() {
        return true;
    }
    matches!(
        name,
        "state.json"
            | "network.json"
            | "console-password.hash"
            | "admin-default-password"
            | "token"
            | "tls/server.crt"
            | "tls/server.key"
            | "tls/bootstrap-owned"
            | "provider-secrets.json"
    ) || name
        .strip_prefix("provider-ca/")
        .and_then(|v| v.strip_suffix(".pem"))
        .is_some_and(updates::identifier)
}
fn bound(name: &str) -> u64 {
    if let Some(bound) = crate::extensions::backup_bound(name) {
        return bound;
    }
    if let Some(bound) = crate::detection::backup_file_bound(name) {
        return bound;
    }
    match name {
        "state.json" | "network.json" => storage::MAX_STATE,
        "tls/server.crt" | "tls/server.key" => 524_288,
        "provider-secrets.json" => 65_536,
        "console-password.hash" | "token" | "admin-default-password" | "tls/bootstrap-owned" => 512,
        _ => 524_288,
    }
}
fn validate_file_lengths<'a>(lengths: impl IntoIterator<Item = (&'a str, u64)>) -> Result<u64> {
    let mut count = 0usize;
    let mut total = 0u64;
    for (name, length) in lengths {
        count += 1;
        if count > 4096 || !allowed(name) || length > bound(name) {
            bail!("normalized backup contains an unexpected or oversized file");
        }
        total = total
            .checked_add(length)
            .context("normalized backup size overflow")?;
        if total > MAX_SOURCE {
            bail!("normalized backup contents exceed size budget");
        }
    }
    Ok(total)
}
fn validate_normalized_files(files: &BTreeMap<String, Vec<u8>>) -> Result<u64> {
    validate_file_lengths(
        files
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.len() as u64)),
    )
}

fn credential(bytes: &[u8]) -> Result<()> {
    let s = std::str::from_utf8(bytes)?.trim();
    let p: Vec<_> = s.split('$').collect();
    if p.len() != 5
        || p[0] != ""
        || p[1] != "6"
        || p[2] != "rounds=100000"
        || p[3].is_empty()
        || p[3].len() > 16
        || p[4].len() != 86
        || !p[3..].iter().all(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./".contains(&b))
        })
    {
        bail!("backup administrator credential is invalid");
    }
    Ok(())
}
fn validate_snapshot(snapshot: &Snapshot) -> Result<()> {
    if snapshot.schema_version != 1
        || snapshot.providers.len() > 8
        || snapshot.evidence.len() > 512
        || snapshot.proposals.len() > 128
        || snapshot.feedback.len() > 128
        || snapshot.baselines.len() > 1024
        || snapshot.active_actions.len() > 1024
    {
        bail!("unsupported or oversized backup controller state");
    }
    snapshot.policy.validate().map_err(anyhow::Error::msg)?;
    crate::routing::validate(&snapshot.providers)?;
    snapshot.adaptive_memory.validate()?;
    for p in &snapshot.providers {
        p.validate().map_err(anyhow::Error::msg)?;
    }
    Ok(())
}
/// Installer discovery runs on read-only media before any controller writer starts.
pub fn inspect_saved_config(controller: &Path) -> Result<()> {
    let bytes = storage::read_bounded(&controller.join("state.json"), storage::MAX_STATE)?;
    let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
    validate_snapshot(&snapshot)?;
    crate::network::inspect_saved_config(controller)?;
    let path = controller.join("console-password.hash");
    if path.try_exists()? {
        credential(&storage::read_bounded(&path, 512)?)?;
    }
    Ok(())
}

fn validate_network(data: &[u8]) -> Result<Value> {
    let n: Value = serde_json::from_slice(data)?;
    let object = n.as_object().context("invalid network backup")?;
    if object.keys().any(|k| {
        !matches!(
            k.as_str(),
            "config" | "pending" | "applied" | "managed_protected" | "saved_dhcp"
        )
    }) || !n.get("pending").is_some_and(Value::is_null)
    {
        bail!("network changes must be confirmed before backup or restore");
    }
    let config: NetworkConfig = serde_json::from_value(n["config"].clone())?;
    config.validate()?;
    if let Some(saved) = n.get("saved_dhcp") {
        crate::network::validate_saved_dhcp_json(&config, saved)?;
    }
    if !n["applied"].is_null() {
        let applied: NetworkConfig = serde_json::from_value(n["applied"].clone())?;
        applied.validate()?;
    }
    if !n["managed_protected"].is_array() || n["managed_protected"].as_array().unwrap().len() > 128
    {
        bail!("invalid protected network records");
    }
    Ok(n)
}
fn validate_certificates(files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    if let (Some(cert), Some(key)) = (files.get("tls/server.crt"), files.get("tls/server.key")) {
        let certs = rustls_pemfile::certs(&mut std::io::Cursor::new(cert))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            bail!("management certificate contains no certificate");
        }
        let key = rustls_pemfile::private_key(&mut std::io::Cursor::new(key))?
            .context("management private key is missing")?;
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("management certificate and private key are invalid or do not match")?;
    }
    for (name, pem) in files.iter().filter(|(n, _)| n.starts_with("provider-ca/")) {
        let certificates = rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if certificates.is_empty() {
            bail!("provider CA contains no certificates: {name}");
        }
        let mut store = rustls::RootCertStore::empty();
        for cert in certificates {
            store.add(cert).context("invalid provider CA certificate")?;
        }
    }
    Ok(())
}
/// Returns only explicitly configured provider credential variables. Callers may
/// pass the selected value into an inference worker without mutating daemon env.
pub fn load_provider_secrets(controller: &Path) -> Result<BTreeMap<String, String>> {
    let snapshot: Snapshot = serde_json::from_slice(&updates::read_regular(
        &controller.join("state.json"),
        storage::MAX_STATE,
    )?)?;
    validate_snapshot(&snapshot)?;
    crate::provider_credentials::stored_values(controller, &snapshot.providers)
}

fn lock_file(path: &Path) -> Result<File> {
    let f = updates::open_file(path, true, false)?;
    f.try_lock_exclusive()
        .context("configuration is busy; retry after the current operation")?;
    Ok(f)
}
/// Capture committed configuration. Atomic state identity checks reject a mixed
/// export if a concurrent policy writer commits while files are being collected.
pub fn export_encrypted(controller: &Path, password: &str) -> Result<Vec<u8>> {
    passphrase(password)?;
    updates::check_dir(controller)?;
    let _network = lock_file(&controller.join("network.lock"))?;
    let _credentials = lock_file(&controller.join("console-password.lock"))?;
    let _provider_credentials = crate::provider_credentials::lock(controller)?;
    let raw = updates::read_regular(&controller.join("state.json"), storage::MAX_STATE)?;
    let mut snapshot: Snapshot = serde_json::from_slice(&raw)?;
    validate_snapshot(&snapshot)?;
    if snapshot.pending_policy.is_some() {
        bail!("confirm or roll back the pending firewall policy before backup");
    }
    snapshot.active_actions.clear();
    snapshot.pending_policy = None;
    snapshot.inference_requests.clear();
    snapshot.last_analysis_at = 0;
    snapshot.last_analysis_fingerprint.clear();
    snapshot.task_runs.clear();
    let mut files = BTreeMap::new();
    files.insert(
        "state.json".to_string(),
        serde_json::to_vec_pretty(&snapshot)?,
    );
    for name in [
        "network.json",
        "console-password.hash",
        "admin-default-password",
        "token",
        "tls/server.crt",
        "tls/server.key",
        "tls/bootstrap-owned",
    ] {
        let path = controller.join(name);
        if path.exists() {
            files.insert(name.to_owned(), updates::read_regular(&path, bound(name))?);
        }
    }
    if controller.join("detection/index.json").exists()
        || controller.join("sensor/local.rules").exists()
    {
        files.extend(
            crate::detection::DetectionStore::new(controller, false).export_backup_files()?,
        );
    }
    files.extend(crate::extensions::export_backup(
        controller,
        &snapshot.policy,
    )?);
    for provider in &snapshot.providers {
        if let Some(path) = &provider.ca_certificate {
            files.insert(
                format!("provider-ca/{}.pem", provider.id),
                updates::read_regular(Path::new(path), 524_288)?,
            );
        }
    }
    if let Some(bytes) = crate::provider_credentials::export_bytes(controller, &snapshot.providers)?
    {
        files.insert("provider-secrets.json".into(), bytes);
    }
    if updates::read_regular(&controller.join("state.json"), storage::MAX_STATE)? != raw {
        bail!("configuration changed during backup; retry");
    }
    validate_decoded_files(&mut files)?;
    let raw_bytes = validate_normalized_files(&files)?;
    let metadata = Archive { schema_version: 1, product: "aegis-network-os".into(),
        created_at: runtime::now(), release: crate::VERSION.into(),
        state_schema: updates::Release::current().state_schema, files: Vec::new() };
    let prefix = serde_json::to_vec(&metadata)?;
    let prefix = prefix.strip_suffix(b"[]}".as_slice()).context("archive schema changed")?;
    // Encode the original v1 JSON and hex directly into the encryption buffer.
    let mut entries = Vec::with_capacity(files.len());
    let mut length = prefix.len() + 3 + files.len().saturating_sub(1)
        + usize::try_from(raw_bytes.checked_mul(2).context("archive size overflow")?)?;
    for (name, data) in files {
        let empty = serde_json::to_vec(&Entry { name, sha256: storage::digest(&data), data_hex: String::new() })?;
        anyhow::ensure!(empty.ends_with(b"\"}"), "archive entry schema changed");
        length = length.checked_add(empty.len()).context("archive metadata overflow")?;
        entries.push((empty, data));
    }
    encrypted_buffer(password, length, |out| {
        out.extend_from_slice(prefix);
        out.push(b'[');
        let mut buffer = [0u8; 32 * 1024];
        for (index, (empty, data)) in entries.into_iter().enumerate() {
            if index != 0 { out.push(b','); }
            out.extend_from_slice(&empty[..empty.len()-2]);
            for chunk in data.chunks(buffer.len()/2) {
                let bytes = &mut buffer[..2*chunk.len()];
                hex::encode_to_slice(chunk, &mut *bytes)?;
                out.extend_from_slice(bytes);
            }
            out.extend_from_slice(b"\"}");
        }
        out.extend_from_slice(b"]}");
        Ok(())
    })
}
#[cfg(test)]
fn encrypt(plain: &[u8], password: &str) -> Result<Vec<u8>> {
    encrypted_buffer(password, plain.len(), |out| { out.extend_from_slice(plain); Ok(()) })
}
fn validate_archive(a: &mut Archive) -> Result<BTreeMap<String, Vec<u8>>> {
    if a.schema_version != 1
        || a.product != "aegis-network-os"
        || ![1, 2, 3, updates::Release::current().state_schema].contains(&a.state_schema)
        || a.release.len() > 64
        || a.files.is_empty()
        || a.files.len() > 4096
    {
        bail!("unsupported backup schema or file count");
    }
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    for entry in &mut a.files {
        if !allowed(&entry.name)
            || files.contains_key(&entry.name)
            || entry.data_hex.len() as u64 > bound(&entry.name) * 2
        {
            bail!("backup contains an unexpected, duplicate, or oversized file");
        }
        anyhow::ensure!(entry.data_hex.len() % 2 == 0 && (entry.data_hex.len()/2) as u64 <= MAX_SOURCE-total,
            "backup contents exceed size budget");
        let data = hex::decode(&entry.data_hex).context("invalid backup file encoding")?;
        if storage::digest(&data) != entry.sha256 {
            bail!("backup file integrity failed");
        }
        total = total
            .checked_add(data.len() as u64)
            .context("backup size overflow")?;
        if total > MAX_SOURCE {
            bail!("backup contents exceed size budget");
        }
        if entry.name != "state.json" { entry.data_hex = String::new(); }
        files.insert(entry.name.clone(), data);
    }
    validate_decoded_files(&mut files)?;
    Ok(files)
}
fn validate_decoded_files(files: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    validate_normalized_files(files)?;
    // Migration is permitted only after archive authentication, path bounds and
    // every original entry digest have succeeded. The historical flag opened
    // a firewall port; it must not silently activate a new managed SSH server.
    let mut raw_snapshot: Value = serde_json::from_slice(
        files
            .get("state.json")
            .context("backup has no controller configuration")?,
    )?;
    let legacy_ssh = crate::policy::migrate_legacy_ssh_policy(&mut raw_snapshot["policy"]);
    let snapshot: Snapshot = serde_json::from_value(raw_snapshot.clone())?;
    validate_snapshot(&snapshot)?;
    if legacy_ssh {
        files.insert(
            "state.json".into(),
            serde_json::to_vec_pretty(&raw_snapshot)?,
        );
    }
    credential(
        files
            .get("console-password.hash")
            .context("backup has no administrator credential")?,
    )?;
    let token =
        std::str::from_utf8(files.get("token").context("backup has no API credential")?)?.trim();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid backup API credential");
    }
    if snapshot.pending_policy.is_some() {
        bail!("pending firewall policies cannot be restored");
    }
    if let Some(n) = files.get("network.json") {
        validate_network(n)?;
    }
    if files.contains_key("tls/server.crt") != files.contains_key("tls/server.key") {
        bail!("backup certificate and private key must be present together");
    }
    if files.contains_key("tls/bootstrap-owned") && !files.contains_key("tls/server.crt") {
        bail!("bootstrap certificate marker has no certificate");
    }
    validate_certificates(&files)?;
    if let Some(data) = files.get("provider-secrets.json") {
        crate::provider_credentials::validate_backup(data, &snapshot.providers)?;
    }
    for provider in &snapshot.providers {
        let ca = format!("provider-ca/{}.pem", provider.id);
        if provider.ca_certificate.is_some() != files.contains_key(&ca) {
            bail!("backup provider CA is missing or inconsistent");
        }
    }
    if files
        .keys()
        .filter(|k| k.starts_with("provider-ca/"))
        .count()
        != snapshot
            .providers
            .iter()
            .filter(|p| p.ca_certificate.is_some())
            .count()
    {
        bail!("unexpected provider CA file");
    }
    if snapshot.policy.management.ssh_enabled
        && snapshot.policy.management.ssh.password_authentication
        && files.contains_key("admin-default-password")
    {
        bail!("password SSH backup still contains the bootstrap administrator credential marker");
    }
    crate::detection::validate_backup_files(&files, snapshot.policy.ips.enabled)?;
    crate::extensions::validate_backup(&files, &snapshot.policy)?;
    // Serialization and legacy normalization can grow authenticated inputs.
    // Enforce the same actual-byte bounds before accepting the normalized set.
    validate_normalized_files(files)?;
    Ok(())
}
#[cfg(test)]
fn decode(data: &[u8], password: &str) -> Result<(Archive, BTreeMap<String, Vec<u8>>)> { decode_owned(data.to_vec(), password) }
fn decode_owned(data: Vec<u8>, password: &str) -> Result<(Archive, BTreeMap<String, Vec<u8>>)> {
    let mut plain = open_archive(data, password)?;
    let result = serde_json::from_slice::<Archive>(&plain);
    plain.fill(0);
    drop(plain);
    let mut archive = result?;
    let files = validate_archive(&mut archive)?;
    Ok((archive, files))
}
fn summary(a: &Archive, files: &BTreeMap<String, Vec<u8>>) -> Summary {
    Summary {
        id: None,
        created_at: a.created_at,
        release: a.release.clone(),
        file_count: files.len(),
        total_bytes: files.values().map(|b| b.len() as u64).sum(),
        includes_provider_secrets: files.contains_key("provider-secrets.json"),
        includes_management_certificate: files.contains_key("tls/server.crt"),
        includes_detection_rules: files.contains_key("sensor/local.rules"),
        includes_administrator_credential: files.contains_key("console-password.hash"),
        includes_geo_database: files.keys().any(|p| p.starts_with("geo/databases/")),
        source_state_schema: a.state_schema,
        includes_inspection_authority: files.contains_key("utm-authority/ca/inspection-ca.key"),
        includes_vpn_secrets: files
            .keys()
            .any(|p| p.starts_with("advanced-authority/secrets/")),
        includes_ssh_host_identity: files.contains_key(crate::ssh::HOST_PRIVATE),
        legacy_ssh_flag_disabled: a
            .files
            .iter()
            .find(|entry| entry.name == "state.json")
            .and_then(|entry| hex::decode(&entry.data_hex).ok())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_some_and(|mut raw| crate::policy::migrate_legacy_ssh_policy(&mut raw["policy"])),
        temporary_actions_cleared: true,
        phase: "validated".into(),
        requires_restart: false,
    }
}
pub fn inspect_encrypted(data: &[u8], password: &str) -> Result<Summary> {
    inspect_owned(data.to_vec(), password)
}
pub(crate) fn inspect_owned(data: Vec<u8>, password: &str) -> Result<Summary> {
    let (a, files) = decode_owned(data, password)?;
    Ok(summary(&a, &files))
}
fn restore_path(controller: &Path) -> Result<PathBuf> {
    let parent = controller.parent().context("controller parent")?;
    let base = controller
        .file_name()
        .context("controller basename")?
        .to_str()
        .context("controller filename")?;
    if base.is_empty()
        || base.len() > 128
        || matches!(base, "." | "..")
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        bail!("controller directory name is invalid");
    }
    Ok(parent.join(format!(".{base}-restore")))
}
fn restore_root(controller: &Path) -> Result<PathBuf> {
    let root = restore_path(controller)?;
    updates::ensure_private(&root)?;
    Ok(root)
}
fn journal(root: &Path) -> Result<Option<Restore>> {
    let p = root.join("pending.json");
    if !p.exists() {
        return Ok(None);
    }
    let j: Restore = serde_json::from_slice(&updates::read_regular(&p, 65_536)?)?;
    if j.schema_version != 1
        || !updates::identifier(&j.id)
        || !matches!(
            j.phase.as_str(),
            "staged" | "swapping" | "pending_health" | "reverting" | "confirmed" | "rolled_back"
        )
    {
        bail!("invalid restore journal");
    }
    Ok(Some(j))
}
fn save_journal(root: &Path, j: &Restore) -> Result<()> {
    storage::atomic_json(&root.join("pending.json"), j)
}
fn inode(p: &Path) -> Result<(u64, u64)> {
    let m = fs::symlink_metadata(p)?;
    #[cfg(unix)]
    {
        Ok((m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        bail!("atomic restore requires Linux");
    }
}
fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap_or_default()
        .trim()
        .to_owned()
}
fn uptime() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.split('.').next())
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}
/// Decrypt and validate without altering the running configuration. `live`
/// additionally requires management interfaces to exist on this appliance.
pub fn stage_restore(
    controller: &Path,
    data: &[u8],
    password: &str,
    live: bool,
) -> Result<Summary> {
    stage_owned(controller, data.to_vec(), password, live)
}
pub(crate) fn stage_owned(controller: &Path, data: Vec<u8>, password: &str, live: bool) -> Result<Summary> {
    let (a, mut files) = decode_owned(data, password)?;
    updates::check_dir(controller)?;
    let root = restore_root(controller)?;
    let _lock = lock_file(&root.join("lock"))?;
    if journal(&root)?.is_some_and(|j| {
        matches!(
            j.phase.as_str(),
            "staged" | "swapping" | "pending_health" | "reverting"
        )
    }) {
        bail!("another restore is already pending");
    }
    let mut snapshot: Snapshot = serde_json::from_slice(&files["state.json"])?;
    snapshot.active_actions.clear();
    // A backup can originate in a lab or on a different appliance. Historical
    // observations must not become fresh native authority after restoration.
    snapshot.evidence.clear();
    for record in &mut snapshot.proposals {
        if matches!(record.status.as_str(), "active" | "proposed") {
            record.status = "expired".into();
            record.explanation = "Historical proposal restored; temporary actions and live observations were cleared".into();
        }
    }
    snapshot.pending_policy = None;
    snapshot.inference_requests.clear();
    snapshot.last_analysis_at = 0;
    snapshot.last_analysis_fingerprint.clear();
    snapshot.task_runs.clear();
    for provider in &mut snapshot.providers {
        if provider.ca_certificate.is_some() {
            provider.ca_certificate = Some(
                controller
                    .join("provider-ca")
                    .join(format!("{}.pem", provider.id))
                    .to_str()
                    .context("provider CA destination")?
                    .to_owned(),
            );
        }
    }
    files.insert("state.json".into(), serde_json::to_vec_pretty(&snapshot)?);
    if let Some(raw) = files.get("network.json") {
        let mut n = validate_network(raw)?;
        let config: NetworkConfig = serde_json::from_value(n["config"].clone())?;
        if live {
            crate::network::validate_restore_inventory(&config, &crate::network::inventory()?)?;
        }
        n["pending"] = Value::Null;
        n["applied"] = Value::Null;
        files.insert("network.json".into(), serde_json::to_vec_pretty(&n)?);
    }
    // Provider path rewriting and state/network sanitization happen after
    // import validation. Check their final bytes again before any candidate
    // file is written or the private bank can be exchanged.
    let normalized_bytes = validate_normalized_files(&files)?;
    updates::require_space(&root, normalized_bytes + 32 * 1024 * 1024)?;
    let id = updates::random_id()?;
    let area = root.join(&id);
    let candidate = area.join("candidate");
    updates::ensure_private(&candidate)?;
    let result = (|| -> Result<Summary> {
        for (name, bytes) in &files {
            let p = candidate.join(name);
            updates::ensure_private(p.parent().context("backup file parent")?)?;
            let mut f = updates::open_file(&p, true, true)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        if files.contains_key("sensor/local.rules") {
            crate::detection::DetectionStore::new(&candidate, live).validate_active_rules()?;
        }
        // A new audit chain records the restoration; the complete previous audit
        // remains in the exchanged directory until explicit cleanup.
        let mut audit = storage::Audit::open(&candidate)?;
        audit.append(
            runtime::now(),
            "configuration_restore_staged",
            json!({"id":id,"backup_created_at":a.created_at,"release":a.release}),
        )?;
        File::open(&candidate)?.sync_all()?;
        File::open(&area)?.sync_all()?;
        let (device, source_inode) = inode(controller)?;
        let (candidate_device, candidate_inode) = inode(&candidate)?;
        if device != candidate_device {
            bail!("restore requires one filesystem for atomic exchange");
        }
        let mut result = summary(&a, &files);
        result.id = Some(id.clone());
        result.phase = "staged".into();
        result.requires_restart = true;
        let record = Restore {
            schema_version: 1,
            id: id.clone(),
            phase: "staged".into(),
            source_inode,
            candidate_inode,
            source_device: device,
            source_credential_sha256: storage::digest(&updates::read_regular(
                &controller.join("console-password.hash"),
                512,
            )?),
            files_sha256: files
                .iter()
                .map(|(name, data)| (name.clone(), storage::digest(data)))
                .collect(),
            origin_boot_id: boot_id(),
            deadline_uptime: None,
            awaiting_startup: false,
            summary: result.clone(),
        };
        save_journal(&root, &record)?;
        Ok(result)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&area);
    }
    result
}
#[cfg(target_os = "linux")]
fn exchange(left: &Path, right: &Path) -> Result<()> {
    updates::check_dir(left)?;
    updates::check_dir(right)?;
    let l = CString::new(left.as_os_str().as_bytes())?;
    let r = CString::new(right.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            l.as_ptr(),
            libc::AT_FDCWD,
            r.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("atomic directory exchange failed; configuration was not replaced");
    }
    File::open(left.parent().context("restore parent")?)?.sync_all()?;
    File::open(right.parent().context("restore staging parent")?)?.sync_all()?;
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn exchange(_: &Path, _: &Path) -> Result<()> {
    bail!("atomic restore requires Linux renameat2");
}
/// Run only after all state writers have stopped. The writer lock is verified
/// here, so calling this against a running controller fails without any swap.
pub fn commit_restore(controller: &Path, id: &str) -> Result<Summary> {
    let root = restore_root(controller)?;
    let _lock = lock_file(&root.join("lock"))?;
    let mut j = journal(&root)?.context("no staged restore")?;
    if j.id != id || j.phase != "staged" {
        bail!("restore identifier or phase changed");
    }
    let candidate = root.join(&j.id).join("candidate");
    let _old_writer = lock_file(&controller.join("writer.lock"))?;
    let _new_writer = lock_file(&candidate.join("writer.lock"))?;
    let _old_network = lock_file(&controller.join("network.lock"))?;
    let _new_network = lock_file(&candidate.join("network.lock"))?;
    let _old_credentials = lock_file(&controller.join("console-password.lock"))?;
    let _new_credentials = lock_file(&candidate.join("console-password.lock"))?;
    if inode(controller)? != (j.source_device, j.source_inode)
        || inode(&candidate)? != (j.source_device, j.candidate_inode)
    {
        bail!("restore directory identity changed");
    }
    if storage::digest(&updates::read_regular(
        &controller.join("console-password.hash"),
        512,
    )?) != j.source_credential_sha256
    {
        bail!("administrator credentials changed after restore staging; stage a fresh restore");
    }
    // Re-validate durable candidate bytes immediately before installation.
    let mut captured = BTreeMap::new();
    if j.files_sha256.len() > 4096 {
        bail!("restore file list exceeds bound");
    }
    for (name, digest) in &j.files_sha256 {
        if !allowed(name) {
            bail!("invalid staged restore path");
        }
        let data = updates::read_regular(&candidate.join(name), bound(name))?;
        if storage::digest(&data) != *digest {
            bail!("staged restore contents changed; stage a fresh restore");
        }
        captured.insert(name.clone(), data);
    }
    validate_decoded_files(&mut captured)?;
    drop(captured);
    let state: Snapshot = serde_json::from_slice(&updates::read_regular(
        &candidate.join("state.json"),
        storage::MAX_STATE,
    )?)?;
    validate_snapshot(&state)?;
    credential(&updates::read_regular(
        &candidate.join("console-password.hash"),
        512,
    )?)?;
    j.phase = "swapping".into();
    j.origin_boot_id = boot_id();
    j.awaiting_startup = true;
    // Record the original bound before the exchange. Recovery after a crash
    // must not create a new startup allowance for the same candidate.
    j.deadline_uptime = Some(uptime().saturating_add(RESTORE_STARTUP_WINDOW));
    save_journal(&root, &j)?;
    exchange(controller, &candidate)?;
    j.phase = "pending_health".into();
    j.summary.phase = j.phase.clone();
    save_journal(&root, &j)?;
    Ok(j.summary)
}
fn prune_history(root: &Path, keep: &str) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name != keep
            && name.len() == 32
            && name.bytes().all(|b| b.is_ascii_hexdigit())
            && entry.file_type()?.is_dir()
        {
            updates::check_dir(&entry.path())?;
            fs::remove_dir_all(entry.path())?;
        }
    }
    File::open(root)?.sync_all()?;
    Ok(())
}
fn revert(controller: &Path, root: &Path, j: &mut Restore) -> Result<()> {
    let candidate = root.join(&j.id).join("candidate");
    let _current = lock_file(&controller.join("writer.lock"))?;
    let _previous = lock_file(&candidate.join("writer.lock"))?;
    let _current_network = lock_file(&controller.join("network.lock"))?;
    let _previous_network = lock_file(&candidate.join("network.lock"))?;
    let _current_credentials = lock_file(&controller.join("console-password.lock"))?;
    let _previous_credentials = lock_file(&candidate.join("console-password.lock"))?;
    if inode(controller)? != (j.source_device, j.candidate_inode)
        || inode(&candidate)? != (j.source_device, j.source_inode)
    {
        bail!("restore rollback directory identity changed");
    }
    // An administrator may have rotated the password after the restore. Recovery
    // must not silently reset that newer credential to the pre-restore value.
    let current_credential = updates::read_regular(&controller.join("console-password.hash"), 512)?;
    credential(&current_credential)?;
    if j.files_sha256.get("console-password.hash") != Some(&storage::digest(&current_credential)) {
        storage::atomic_bytes(
            &candidate.join("console-password.hash"),
            &current_credential,
        )?;
        let marker = controller.join("admin-default-password");
        if marker.exists() {
            storage::atomic_bytes(
                &candidate.join("admin-default-password"),
                &updates::read_regular(&marker, 512)?,
            )?;
        } else if candidate.join("admin-default-password").exists() {
            fs::remove_file(candidate.join("admin-default-password"))?;
        }
    }
    j.phase = "reverting".into();
    j.summary.phase = j.phase.clone();
    save_journal(root, j)?;
    exchange(controller, &candidate)?;
    complete_revert(root, j)
}
fn complete_revert(root: &Path, j: &mut Restore) -> Result<()> {
    j.phase = "rolled_back".into();
    j.awaiting_startup = false;
    j.summary.phase = j.phase.clone();
    j.summary.requires_restart = false;
    save_journal(root, j)?;
    prune_history(root, &j.id)
}
/// Called before opening Runtime on boot/service recovery. A journal determines
/// whether an interrupted exchange happened; a reboot before confirmation reverts.
pub fn recover_interrupted_restore(controller: &Path) -> Result<Value> {
    let root = restore_root(controller)?;
    let _lock = lock_file(&root.join("lock"))?;
    let Some(mut j) = journal(&root)? else {
        return Ok(json!({"pending":false}));
    };
    if j.phase == "reverting" {
        let candidate = root.join(&j.id).join("candidate");
        if inode(controller)? == (j.source_device, j.source_inode)
            && inode(&candidate)? == (j.source_device, j.candidate_inode)
        {
            complete_revert(&root, &mut j)?;
        } else if inode(controller)? == (j.source_device, j.candidate_inode)
            && inode(&candidate)? == (j.source_device, j.source_inode)
        {
            revert(controller, &root, &mut j)?;
        } else {
            bail!("cannot identify interrupted restore rollback; local recovery is required");
        }
    }
    if j.phase == "swapping" {
        if inode(controller)? == (j.source_device, j.source_inode) {
            j.phase = "staged".into();
            j.awaiting_startup = false;
            j.deadline_uptime = None;
            j.summary.phase = j.phase.clone();
            save_journal(&root, &j)?;
        } else if inode(controller)? == (j.source_device, j.candidate_inode) {
            j.phase = "pending_health".into();
            j.summary.phase = j.phase.clone();
            // Legacy interrupted swaps had no startup phase or deadline.
            // New transactions retain their pre-exchange absolute deadline.
            if !j.awaiting_startup && j.deadline_uptime.is_none() {
                j.deadline_uptime = Some(uptime().saturating_add(RESTORE_WINDOW));
            }
            save_journal(&root, &j)?;
        } else {
            bail!("cannot identify interrupted restore; local recovery is required");
        }
    }
    if j.phase == "pending_health"
        && (j.origin_boot_id != boot_id() || uptime() >= j.deadline_uptime.unwrap_or(0))
    {
        revert(controller, &root, &mut j)?;
    }
    Ok(
        json!({"pending":matches!(j.phase.as_str(),"staged"|"pending_health"|"reverting"),"restore":j.summary}),
    )
}
pub fn restore_status(controller: &Path) -> Result<Value> {
    let root = restore_path(controller)?;
    if !root.exists() {
        return Ok(json!({"pending":false}));
    }
    updates::check_dir(&root)?;
    // A process can stop after creating the private staging directory and before
    // creating its lock or transaction. Such an empty directory is not a
    // pending restore and must not block ordinary configuration changes.
    if !root.join("pending.json").exists() {
        return Ok(json!({"pending":false}));
    }
    let lock = updates::open_file(&root.join("lock"), false, false)?;
    FileExt::lock_shared(&lock)?;
    let Some(j) = journal(&root)? else {
        return Ok(json!({"pending":false}));
    };
    Ok(
        json!({"pending":matches!(j.phase.as_str(),"staged"|"swapping"|"pending_health"|"reverting"),"id":j.id,"phase":j.phase,"summary":j.summary,"awaiting_startup":j.awaiting_startup,"deadline_uptime":j.deadline_uptime,"startup_budget_seconds":RESTORE_STARTUP_WINDOW,"health_window_seconds":RESTORE_WINDOW,"rollback_required":j.phase=="reverting" || j.phase=="pending_health" && (j.origin_boot_id!=boot_id() || uptime()>=j.deadline_uptime.unwrap_or(0))}),
    )
}
/// Called only by the independent lifecycle owner after S40 has returned ready.
/// This starts one health window; retries and service restarts never renew it.
pub(crate) fn begin_restore_health(controller: &Path, id: &str) -> Result<()> {
    let root = restore_root(controller)?;
    let _lock = lock_file(&root.join("lock"))?;
    let mut j = journal(&root)?.context("no restore awaiting startup")?;
    if j.id != id
        || j.phase != "pending_health"
        || j.origin_boot_id != boot_id()
        || uptime() >= j.deadline_uptime.unwrap_or(0)
        || inode(controller)? != (j.source_device, j.candidate_inode)
    {
        bail!("restore startup identity or deadline changed; recovery is required");
    }
    if j.awaiting_startup {
        j.awaiting_startup = false;
        j.deadline_uptime = Some(uptime().saturating_add(RESTORE_WINDOW));
        save_journal(&root, &j)?;
    }
    Ok(())
}
pub fn confirm_restore(controller: &Path, id: &str, health: BootHealth) -> Result<Summary> {
    let root = restore_root(controller)?;
    let _lock = lock_file(&root.join("lock"))?;
    let mut j = journal(&root)?.context("no restore to confirm")?;
    if j.id != id
        || j.phase != "pending_health"
        || j.origin_boot_id != boot_id()
        || uptime() >= j.deadline_uptime.unwrap_or(0)
        || inode(controller)? != (j.source_device, j.candidate_inode)
        || !health.healthy()
    {
        bail!("restored configuration must be running and independently healthy");
    }
    j.phase = "confirmed".into();
    j.awaiting_startup = false;
    j.summary.phase = j.phase.clone();
    j.summary.requires_restart = false;
    save_journal(&root, &j)?;
    prune_history(&root, &j.id)?;
    Ok(j.summary)
}
pub fn rollback_restore(controller: &Path, id: &str) -> Result<Summary> {
    let root = restore_root(controller)?;
    let _lock = lock_file(&root.join("lock"))?;
    let mut j = journal(&root)?.context("no restore to roll back")?;
    if j.id != id || j.phase != "pending_health" {
        bail!("restore cannot be rolled back in this phase");
    }
    revert(controller, &root, &mut j)?;
    Ok(j.summary)
}
pub fn cancel_restore(controller: &Path, id: &str) -> Result<()> {
    let root = restore_root(controller)?;
    let _lock = lock_file(&root.join("lock"))?;
    let j = journal(&root)?.context("no staged restore")?;
    if j.id != id || j.phase != "staged" {
        bail!("only a staged restore can be cancelled without stopping services");
    }
    fs::remove_dir_all(root.join(&j.id))?;
    fs::remove_file(root.join("pending.json"))?;
    File::open(&root)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASSWORD: &str = "Backup secret for tests 2026";
    fn controller() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("controller");
        runtime::initialize(&p).unwrap();
        storage::atomic_bytes(
            &p.join("console-password.hash"),
            format!("$6$rounds=100000$abcdefgh${}\n", "x".repeat(86)).as_bytes(),
        )
        .unwrap();
        (tmp, p)
    }
    fn modified(data: &[u8], change: impl FnOnce(&mut Archive)) -> Vec<u8> {
        let mut a: Archive = serde_json::from_slice(&decrypt(data, PASSWORD).unwrap()).unwrap();
        change(&mut a);
        encrypt(&serde_json::to_vec(&a).unwrap(), PASSWORD).unwrap()
    }
    fn good() -> BootHealth {
        BootHealth {
            management: true,
            firewall: true,
            networking: true,
            state: true,
            services: true,
        }
    }
    #[test]
    fn customized_dhcp_cache_survives_encrypted_backup_and_restore() {
        let (_t, p) = controller();
        let rt = runtime::Runtime::open(&p, false, "/unused/nft".into()).unwrap();
        let view = rt.network_status().unwrap();
        let mut config: NetworkConfig = serde_json::from_value(view["config"].clone()).unwrap();
        let lan = config
            .interfaces
            .iter_mut()
            .find(|i| i.role == "lan")
            .unwrap();
        lan.ipv4_mode = "static".into();
        lan.addresses = vec!["192.168.50.1/24".into()];
        lan.fallback_address = None;
        let staged = rt.stage_network(config.clone(), config.revision).unwrap();
        rt.confirm_network(staged["commit_id"].as_str().unwrap())
            .unwrap();
        let before = rt.snapshot().unwrap().policy;
        let mut pools = before.dhcp.clone();
        pools[0].start = "192.168.50.120".into();
        pools[0].end = "192.168.50.160".into();
        let staged = rt
            .configure_services(before.dns, pools, vec![], before.revision)
            .unwrap();
        rt.confirm_network(staged["commit_id"].as_str().unwrap())
            .unwrap();
        drop(rt);
        let original: Value =
            serde_json::from_slice(&fs::read(p.join("network.json")).unwrap()).unwrap();
        assert_eq!(original["saved_dhcp"].as_array().unwrap().len(), 1);
        validate_network(&serde_json::to_vec(&original).unwrap()).unwrap();
        let mut invalid = original.clone();
        invalid["saved_dhcp"][0]["pool"]["unknown_option"] = true.into();
        assert!(validate_network(&serde_json::to_vec(&invalid).unwrap()).is_err());
        let encrypted = export_encrypted(&p, PASSWORD).unwrap();
        inspect_encrypted(&encrypted, PASSWORD).unwrap();
        let staged = stage_restore(&p, &encrypted, PASSWORD, false).unwrap();
        commit_restore(&p, staged.id.as_deref().unwrap()).unwrap();
        let restored: Value =
            serde_json::from_slice(&fs::read(p.join("network.json")).unwrap()).unwrap();
        assert_eq!(restored["saved_dhcp"], original["saved_dhcp"]);
        validate_network(&serde_json::to_vec(&restored).unwrap()).unwrap();
    }
    #[test]
    fn authenticated_encryption_round_trip_and_randomness() {
        let (_t, p) = controller();
        let one = export_encrypted(&p, PASSWORD).unwrap();
        let two = export_encrypted(&p, PASSWORD).unwrap();
        assert_ne!(one, two);
        assert!(!one
            .windows(PASSWORD.len())
            .any(|v| v == PASSWORD.as_bytes()));
        let summary = inspect_encrypted(&one, PASSWORD).unwrap();
        assert!(summary.includes_administrator_credential);
        assert_eq!(summary.file_count, 3);
        assert!(summary.temporary_actions_cleared);
    }
    #[test]
    #[ignore = "full 1 GiB Geo encrypted backup, inspection, stage and cold commit"]
    fn geo_one_gib_legacy_backup_restores_exact_bytes() {
        use std::io::{BufWriter, Seek, Write};
        let (_tmp, directory) = controller();
        let mut csv = tempfile::tempfile().unwrap();
        // 262144 ordinary 4096-byte records. The fifth IP2Location field is optional.
        {
            let mut writer = BufWriter::new(&mut csv);
            for address in 0..262144 {
                let mut row = format!("{address},{address},US,USA,").into_bytes();
                row.resize(4095, b'x');
                row.push(b'\n');
                writer.write_all(&row).unwrap();
            }
            writer.flush().unwrap();
        }
        csv.rewind().unwrap();
        let meta = crate::geo::import_csv_reader(&directory, &mut csv, Some(crate::geo::GeoFamily::Ipv4)).unwrap();
        assert_eq!(meta.bytes, 1 << 30);
        let rt = runtime::Runtime::open(&directory,false,"/unused/nft".into()).unwrap();
        let mut policy = rt.snapshot().unwrap().policy;
        policy.geo.database_sha256 = Some(meta.sha256.clone());
        policy.geo.enabled = true;
        policy.geo.blocked_countries = vec!["US".into()];
        policy.geo.scopes = vec![crate::geo::GeoScope { id:"qualify".into(), enabled:true,
            chain:crate::geo::GeoChain::Forward, direction:crate::geo::GeoDirection::Inbound,
            interfaces:vec![policy.interfaces[0].name.clone()] }];
        let change = rt.replace_policy(policy.clone(),policy.revision).unwrap();
        rt.confirm(change["commit_id"].as_str().unwrap()).unwrap();
        drop(rt);
        let encrypted = export_encrypted(&directory,PASSWORD).unwrap();
        assert!(encrypted.len() as u64 > 2*(1u64<<30));
        let (_tmp2,target) = controller();
        let staged = stage_owned(&target,encrypted,PASSWORD,false).unwrap();
        assert!(staged.includes_geo_database);
        commit_restore(&target,staged.id.as_deref().unwrap()).unwrap();
        assert_eq!(crate::geo::load_database(&target,&meta.sha256).unwrap().summary,meta);
    }
    #[test]
    fn normalized_backup_bytes_keep_per_file_and_aggregate_bounds() {
        assert_eq!(
            validate_file_lengths([("state.json", storage::MAX_STATE)]).unwrap(),
            storage::MAX_STATE
        );
        assert!(validate_file_lengths([("state.json", storage::MAX_STATE + 1)]).is_err());
        assert!(validate_file_lengths([("ssh-authority/arbitrary", 1)]).is_err());
        let geo_names =
            ["a", "b", "c"].map(|value| format!("geo/databases/{}.csv", value.repeat(64)));
        let per_family = crate::geo::MAX_UPLOAD_BYTES as u64;
        assert!(validate_file_lengths(geo_names[..2].iter().map(|n| (n.as_str(), per_family))).is_ok());
        assert!(validate_file_lengths(geo_names.iter().map(|n| (n.as_str(), per_family))).is_err());
        assert!(validate_file_lengths([(geo_names[0].as_str(), per_family+1)]).is_err());
        let mut files = BTreeMap::from([("token".into(), vec![b'a'; 512])]);
        validate_normalized_files(&files).unwrap();
        files.get_mut("token").unwrap().push(b'b');
        assert!(validate_normalized_files(&files).is_err());
    }

    #[test]
    fn ssh_host_identity_and_policy_survive_encrypted_restore() {
        let (_temporary, directory) = controller();
        crate::ssh::ensure_host_identity(&directory).unwrap();
        let private = fs::read(directory.join(crate::ssh::HOST_PRIVATE)).unwrap();
        let public = fs::read(directory.join(crate::ssh::HOST_PUBLIC)).unwrap();
        let rt = runtime::Runtime::open(&directory, false, "/unused/nft".into()).unwrap();
        let mut policy = rt.snapshot().unwrap().policy;
        policy.management.ssh_enabled = true;
        policy.management.ssh.authorized_keys =
            vec![String::from_utf8(public.clone()).unwrap().trim().into()];
        let staged = rt.replace_policy(policy.clone(), policy.revision).unwrap();
        rt.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
        drop(rt);
        let encrypted = export_encrypted(&directory, PASSWORD).unwrap();
        assert!(
            inspect_encrypted(&encrypted, PASSWORD)
                .unwrap()
                .includes_ssh_host_identity
        );
        assert!(!encrypted.windows(32).any(|window| window == &private[..32]));
        let poisoned = modified(&encrypted, |archive| {
            archive
                .files
                .retain(|entry| entry.name != crate::ssh::HOST_PUBLIC);
        });
        assert!(inspect_encrypted(&poisoned, PASSWORD).is_err());
        fs::remove_dir_all(directory.join("ssh-authority")).unwrap();
        crate::ssh::ensure_host_identity(&directory).unwrap();
        assert_ne!(
            fs::read(directory.join(crate::ssh::HOST_PRIVATE)).unwrap(),
            private
        );
        let staged = stage_restore(&directory, &encrypted, PASSWORD, false).unwrap();
        commit_restore(&directory, staged.id.as_deref().unwrap()).unwrap();
        assert_eq!(
            fs::read(directory.join(crate::ssh::HOST_PRIVATE)).unwrap(),
            private
        );
        assert_eq!(
            fs::read(directory.join(crate::ssh::HOST_PUBLIC)).unwrap(),
            public
        );
        let rt = runtime::Runtime::open(&directory, false, "/unused/nft".into()).unwrap();
        let restored = rt.snapshot().unwrap();
        assert!(restored.policy.management.ssh_enabled);
        assert_eq!(restored.policy.management.ssh, policy.management.ssh);
        assert!(
            crate::ssh::status(&directory, &restored.policy, false).unwrap()["host_key"]
                ["available"]
                .as_bool()
                .unwrap()
        );
    }

    #[test]
    fn legacy_firewall_only_ssh_flag_is_reported_and_disabled_on_restore() {
        let (_temporary, directory) = controller();
        let current = export_encrypted(&directory, PASSWORD).unwrap();
        let old = modified(&current, |archive| {
            let entry = archive
                .files
                .iter_mut()
                .find(|entry| entry.name == "state.json")
                .unwrap();
            let mut raw: Value =
                serde_json::from_slice(&hex::decode(&entry.data_hex).unwrap()).unwrap();
            raw["policy"]["management"]
                .as_object_mut()
                .unwrap()
                .remove("ssh");
            raw["policy"]["management"]["ssh_enabled"] = json!(true);
            let bytes = serde_json::to_vec(&raw).unwrap();
            entry.sha256 = storage::digest(&bytes);
            entry.data_hex = hex::encode(bytes);
        });
        let original_digest = storage::digest(&old);
        let summary = inspect_encrypted(&old, PASSWORD).unwrap();
        assert!(summary.legacy_ssh_flag_disabled && !summary.includes_ssh_host_identity);
        let staged = stage_restore(&directory, &old, PASSWORD, false).unwrap();
        assert!(staged.legacy_ssh_flag_disabled);
        commit_restore(&directory, staged.id.as_deref().unwrap()).unwrap();
        let raw: Value =
            serde_json::from_slice(&fs::read(directory.join("state.json")).unwrap()).unwrap();
        assert_eq!(raw["policy"]["management"]["ssh_enabled"], false);
        assert!(raw["policy"]["management"]["ssh"].is_object());
        assert!(!directory.join("ssh-authority").exists());
        assert_eq!(storage::digest(&old), original_digest);
        // A present typed configuration is never treated as a historical flag.
        let invalid_current = modified(&current, |archive| {
            let entry = archive
                .files
                .iter_mut()
                .find(|entry| entry.name == "state.json")
                .unwrap();
            let mut raw: Value =
                serde_json::from_slice(&hex::decode(&entry.data_hex).unwrap()).unwrap();
            raw["policy"]["management"]["ssh_enabled"] = json!(true);
            raw["policy"]["management"]["ssh"] = json!({});
            let bytes = serde_json::to_vec(&raw).unwrap();
            entry.sha256 = storage::digest(&bytes);
            entry.data_hex = hex::encode(bytes);
        });
        assert!(inspect_encrypted(&invalid_current, PASSWORD).is_err());
    }

    #[test]
    fn ssh_password_backup_cannot_restore_bootstrap_password_authority() {
        let (_temporary, directory) = controller();
        crate::ssh::ensure_host_identity(&directory).unwrap();
        let current = export_encrypted(&directory, PASSWORD).unwrap();
        let unsafe_password = modified(&current, |archive| {
            let entry = archive
                .files
                .iter_mut()
                .find(|entry| entry.name == "state.json")
                .unwrap();
            let mut raw: Value =
                serde_json::from_slice(&hex::decode(&entry.data_hex).unwrap()).unwrap();
            raw["policy"]["management"]["ssh_enabled"] = json!(true);
            raw["policy"]["management"]["ssh"]["password_authentication"] = json!(true);
            let bytes = serde_json::to_vec(&raw).unwrap();
            entry.sha256 = storage::digest(&bytes);
            entry.data_hex = hex::encode(bytes);
            archive
                .files
                .retain(|entry| entry.name != "admin-default-password");
            archive.files.push(Entry {
                name: "admin-default-password".into(),
                sha256: storage::digest(b"1\n"),
                data_hex: hex::encode(b"1\n"),
            });
        });
        let error = inspect_encrypted(&unsafe_password, PASSWORD).unwrap_err();
        assert!(error
            .to_string()
            .contains("bootstrap administrator credential"));
    }

    #[test]
    fn generation_three_backup_without_new_fields_migrates_with_disabled_extensions() {
        let (_temporary, directory) = controller();
        let current = export_encrypted(&directory, PASSWORD).unwrap();
        let old = modified(&current, |archive| {
            archive.state_schema = 3;
            archive.release = "0.5.0".into();
            let entry = archive
                .files
                .iter_mut()
                .find(|f| f.name == "state.json")
                .unwrap();
            let mut state: Value =
                serde_json::from_slice(&hex::decode(&entry.data_hex).unwrap()).unwrap();
            state.as_object_mut().unwrap().remove("adaptive_memory");
            for key in [
                "geo",
                "qos",
                "utm",
                "advanced",
                "adaptive",
                "granular_rules",
            ] {
                state["policy"].as_object_mut().unwrap().remove(key);
            }
            let bytes = serde_json::to_vec(&state).unwrap();
            entry.sha256 = storage::digest(&bytes);
            entry.data_hex = hex::encode(bytes);
        });
        inspect_encrypted(&old, PASSWORD).unwrap();
        let staged = stage_restore(&directory, &old, PASSWORD, false).unwrap();
        commit_restore(&directory, staged.id.as_deref().unwrap()).unwrap();
        let restored: Snapshot =
            serde_json::from_slice(&fs::read(directory.join("state.json")).unwrap()).unwrap();
        assert!(
            !restored.policy.geo.enabled
                && !restored.policy.qos.enabled
                && !restored.policy.utm.enabled
        );
        assert_eq!(
            restored.policy.advanced,
            crate::advanced::AdvancedConfig::default()
        );
        assert!(
            restored.policy.granular_rules.is_empty()
                && restored.adaptive_memory.patterns.is_empty()
        );
        restored.policy.validate().unwrap();
    }
    #[test]
    fn restored_history_cannot_recreate_actions_from_fresh_lab_observations() {
        let (_temporary, directory) = controller();
        let rt = runtime::Runtime::open(&directory, false, "/unused/nft".into()).unwrap();
        let mut policy = rt.snapshot().unwrap().policy;
        policy.ai.mode = "defend".into();
        let staged = rt.replace_policy(policy.clone(), policy.revision).unwrap();
        rt.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
        let events = (0..2)
            .map(|n| crate::policy::Evidence {
                id: format!("restored-lab-observation-{n}"),
                timestamp: runtime::now() - n,
                source: "suricata".into(),
                kind: "alert".into(),
                src_ip: "192.168.50.25".into(),
                dst_ip: "203.0.113.77".into(),
                severity: 9,
                summary: "Suricata signature 9000001: harmless restore fixture".into(),
            })
            .collect::<Vec<_>>();
        let mut proposal = crate::policy::Proposal {
            id: "restore-pending-history".into(),
            policy_revision: rt.snapshot().unwrap().policy.revision,
            action: "block_host".into(),
            target: "192.168.50.25".into(),
            duration_seconds: 60,
            reason: "Harmless restore regression".into(),
            evidence_ids: events.iter().map(|e| e.id.clone()).collect(),
            zone: "lan".into(),
        };
        rt.ingest(events).unwrap();
        assert_eq!(
            rt.record_proposal(proposal.clone(), None, false).unwrap()["status"],
            "proposed"
        );
        proposal.id = "restore-active-history".into();
        assert_eq!(
            rt.record_proposal(proposal, None, true).unwrap()["status"],
            "active"
        );
        assert_eq!(rt.snapshot().unwrap().active_actions.len(), 1);
        drop(rt);
        let encrypted = export_encrypted(&directory, PASSWORD).unwrap();
        let staged = stage_restore(&directory, &encrypted, PASSWORD, false).unwrap();
        commit_restore(&directory, staged.id.as_deref().unwrap()).unwrap();
        let restored = runtime::Runtime::open(&directory, false, "/unused/nft".into()).unwrap();
        let snapshot = restored.snapshot().unwrap();
        assert!(snapshot.evidence.is_empty() && snapshot.active_actions.is_empty());
        assert_eq!(snapshot.proposals.len(), 2);
        assert!(snapshot.proposals.iter().all(|p| p.status == "expired"));
        assert_eq!(snapshot.adaptive_memory.patterns.len(), 1);
        assert_eq!(restored.local_defense().unwrap(), 0);
    }

    #[test]
    fn security_material_and_learned_patterns_survive_encrypted_bank_restore() {
        let (_temporary, directory) = controller();
        let rt = runtime::Runtime::open(&directory, false, "/unused/nft".into()).unwrap();
        let csv = b"\"16777216\",\"16777471\",\"US\",\"United States\"\n";
        let database =
            crate::geo::import_csv(&directory, csv, Some(crate::geo::GeoFamily::Ipv4)).unwrap();
        let start = u128::from("2001:db8::".parse::<std::net::Ipv6Addr>().unwrap());
        let csv6 = format!("{start},{},US,United States\n", start + 255);
        let database6 = crate::geo::import_csv(
            &directory,
            csv6.as_bytes(),
            Some(crate::geo::GeoFamily::Ipv6),
        )
        .unwrap();
        let authority = crate::extensions::utm_authority(&directory);
        crate::utm::generate_ca(&authority, 30).unwrap();
        let ca_key = fs::read(authority.ca_key()).unwrap();
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        crate::advanced::store_secret(
            &crate::extensions::advanced_authority(&directory),
            "backup-vpn",
            key,
        )
        .unwrap();
        let mut policy = rt.snapshot().unwrap().policy;
        policy.geo.database_sha256 = Some(database.sha256.clone());
        policy.geo.ipv6_database_sha256 = Some(database6.sha256.clone());
        policy.geo.blocked_countries = vec!["US".into()];
        policy.advanced.wireguard.push(crate::advanced::WireGuard {
            name: "wg-backup".into(),
            zone: "vpn".into(),
            private_key_id: "backup-vpn".into(),
            listen_port: 51820,
            addresses: vec!["10.77.0.1/24".into()],
            mtu: 1420,
            peers: vec![],
            enabled: false,
        });
        let staged = rt.replace_policy(policy.clone(), policy.revision).unwrap();
        rt.confirm(staged["commit_id"].as_str().unwrap()).unwrap();
        rt.ingest(vec![crate::policy::Evidence {
            id: "persist-native-signature".into(),
            timestamp: runtime::now(),
            source: "suricata".into(),
            kind: "alert".into(),
            src_ip: "192.168.50.10".into(),
            dst_ip: "198.51.100.7".into(),
            severity: 9,
            summary: "Suricata signature 9000123: test signature".into(),
        }])
        .unwrap();
        let memory = rt.snapshot().unwrap().adaptive_memory;
        assert_eq!(memory.patterns.len(), 1);
        drop(rt);
        let encrypted = export_encrypted(&directory, PASSWORD).unwrap();
        let summary = inspect_encrypted(&encrypted, PASSWORD).unwrap();
        assert!(
            summary.includes_geo_database
                && summary.includes_inspection_authority
                && summary.includes_vpn_secrets
        );
        let (_, files) = decode(&encrypted, PASSWORD).unwrap();
        assert_eq!(
            files["advanced-authority/secrets/backup-vpn.key"],
            key.as_bytes()
        );
        assert_eq!(files["utm-authority/ca/inspection-ca.key"], ca_key);
        assert_eq!(
            files[&format!("geo/databases/{}.csv", database6.sha256)],
            csv6.as_bytes()
        );
        let poisoned = modified(&encrypted, |archive| {
            let row = archive
                .files
                .iter_mut()
                .find(|f| f.name.ends_with(".csv"))
                .unwrap();
            let bytes = b"\"16777216\",\"16777471\",\"GB\",\"United Kingdom\"\n";
            row.data_hex = hex::encode(bytes);
            row.sha256 = storage::digest(bytes);
        });
        assert!(inspect_encrypted(&poisoned, PASSWORD).is_err());
        let staged = stage_restore(&directory, &encrypted, PASSWORD, false).unwrap();
        commit_restore(&directory, staged.id.as_deref().unwrap()).unwrap();
        let restored = runtime::Runtime::open(&directory, false, "/unused/nft".into()).unwrap();
        assert!(restored.snapshot().unwrap().evidence.is_empty());
        assert_eq!(
            serde_json::to_value(restored.snapshot().unwrap().adaptive_memory).unwrap(),
            serde_json::to_value(memory).unwrap()
        );
        assert_eq!(fs::read(authority.ca_key()).unwrap(), ca_key);
        assert_eq!(
            crate::geo::load_database(&directory, &database.sha256)
                .unwrap()
                .summary,
            database
        );
        assert_eq!(
            crate::geo::load_database(&directory, &database6.sha256)
                .unwrap()
                .summary,
            database6
        );
        assert_eq!(
            restored.snapshot().unwrap().policy.geo.blocked_countries,
            vec!["US"]
        );
    }
    #[test]
    fn wrong_passphrase_and_tampered_ciphertext_fail() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        assert!(inspect_encrypted(&data, "The wrong backup password").is_err());
        let mut changed = data.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(inspect_encrypted(&changed, PASSWORD).is_err());
        assert!(inspect_encrypted(&data[..42], PASSWORD).is_err());
    }
    #[test]
    fn tampered_kdf_and_short_passphrase_are_rejected() {
        let (_t, p) = controller();
        assert!(export_encrypted(&p, "short").is_err());
        let mut data = export_encrypted(&p, PASSWORD).unwrap();
        data[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(inspect_encrypted(&data, PASSWORD).is_err());
    }
    #[test]
    fn archive_paths_duplicates_and_missing_credentials_are_rejected() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let bad = modified(&data, |a| a.files[0].name = "../../etc/shadow".into());
        assert!(inspect_encrypted(&bad, PASSWORD).is_err());
        let bad = modified(&data, |a| a.files.push(a.files[0].clone()));
        assert!(inspect_encrypted(&bad, PASSWORD).is_err());
        let bad = modified(&data, |a| {
            a.files.retain(|f| f.name != "console-password.hash")
        });
        assert!(inspect_encrypted(&bad, PASSWORD).is_err());
    }
    #[test]
    fn legacy_generation_one_backups_are_typed_and_migrate_into_current_storage() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let current: Archive = serde_json::from_slice(&decrypt(&data, PASSWORD).unwrap()).unwrap();
        assert_eq!(current.state_schema, 4);
        // A pre-extension physical-only snapshot is the supported legacy shape.
        let legacy = modified(&data, |a| {
            a.state_schema = 1;
            a.release = "0.3.1".into();
        });
        inspect_encrypted(&legacy, PASSWORD).unwrap();
        let staged = stage_restore(&p, &legacy, PASSWORD, false).unwrap();
        commit_restore(&p, staged.id.as_deref().unwrap()).unwrap();
        let snapshot: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        validate_snapshot(&snapshot).unwrap();
        let rejected = modified(&legacy, |a| {
            let entry = a.files.iter_mut().find(|f| f.name == "state.json").unwrap();
            let mut json: Value =
                serde_json::from_slice(&hex::decode(&entry.data_hex).unwrap()).unwrap();
            json["policy"]["unexpected_shell"] = "do-not-run".into();
            let bytes = serde_json::to_vec(&json).unwrap();
            entry.sha256 = storage::digest(&bytes);
            entry.data_hex = hex::encode(bytes);
        });
        assert!(inspect_encrypted(&rejected, PASSWORD).is_err());
    }
    #[test]
    fn generation_two_backup_is_validated_and_preserves_local_route_ownership() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let legacy = modified(&data, |a| {
            a.state_schema = 2;
            a.release = "0.4.0".into();
        });
        // Ownership describes local kernel side effects and must not be imported
        // from another appliance or removed by a configuration restore. Live
        // ownership lives in the private runtime tree outside this exchanged
        // controller bank; the separate temporary sibling models that boundary.
        let journal = p.parent().unwrap().join("routes-owned.json");
        let local_ownership = b"local route ownership sentinel";
        fs::write(&journal, local_ownership).unwrap();
        inspect_encrypted(&legacy, PASSWORD).unwrap();
        let staged = stage_restore(&p, &legacy, PASSWORD, false).unwrap();
        commit_restore(&p, staged.id.as_deref().unwrap()).unwrap();
        assert_eq!(fs::read(&journal).unwrap(), local_ownership);
        let exported: Archive = serde_json::from_slice(
            &decrypt(&export_encrypted(&p, PASSWORD).unwrap(), PASSWORD).unwrap(),
        )
        .unwrap();
        assert_eq!(exported.state_schema, 4);
        assert!(!exported.files.iter().any(|f| f.name == "routes-owned.json"));
    }
    #[test]
    fn m23_authenticated_generations_one_two_three_normalize_to_four_on_fresh_state() {
        for (generation, version) in [(1, "0.3.1"), (2, "0.4.0"), (3, "0.5.0")] {
            // Each migration gets an independent target; no old source disk
            // is adopted or modified. Only authenticated archives are used.
            let (_temp, target) = controller();
            let current = export_encrypted(&target, PASSWORD).unwrap();
            let legacy = modified(&current, |archive| {
                archive.state_schema = generation;
                archive.release = version.into();
            });
            let inspection = inspect_encrypted(&legacy, PASSWORD).unwrap();
            assert_eq!(inspection.source_state_schema, generation);
            let staged = stage_restore(&target, &legacy, PASSWORD, false).unwrap();
            assert_eq!(staged.source_state_schema, generation);
            commit_restore(&target, staged.id.as_deref().unwrap()).unwrap();
            let persisted: Snapshot = serde_json::from_slice(
                &fs::read(target.join("state.json")).unwrap()).unwrap();
            validate_snapshot(&persisted).unwrap();
            assert_eq!(persisted.schema_version, 1);
        }
    }

    #[test]
    fn m23_future_generation_cannot_enter_an_existing_restoration() {
        let (_temp, target) = controller();
        let before = fs::read(target.join("state.json")).unwrap();
        let encrypted = export_encrypted(&target, PASSWORD).unwrap();
        let future = modified(&encrypted, |archive| archive.state_schema = 5);
        assert!(inspect_encrypted(&future, PASSWORD).is_err());
        assert!(stage_restore(&target, &future, PASSWORD, false).is_err());
        assert_eq!(fs::read(target.join("state.json")).unwrap(), before);
    }

    #[test]
    fn unsupported_schema_is_rejected() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let bad = modified(&data, |a| a.state_schema = 5);
        assert!(inspect_encrypted(&bad, PASSWORD).is_err());
    }
    #[test]
    fn running_writer_blocks_restore_without_replacing_state() {
        let (_t, p) = controller();
        let original = fs::read(p.join("state.json")).unwrap();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let rt = runtime::Runtime::open(&p, false, PathBuf::from("/unused")).unwrap();
        assert!(commit_restore(&p, staged.id.as_deref().unwrap()).is_err());
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(p.join("state.json")).unwrap()).unwrap()
                ["policy"],
            serde_json::from_slice::<Value>(&original).unwrap()["policy"]
        );
        drop(rt);
        commit_restore(&p, staged.id.as_deref().unwrap()).unwrap();
        assert_eq!(restore_status(&p).unwrap()["phase"], "pending_health");
    }
    #[test]
    fn committed_restore_can_be_confirmed_or_rolled_back() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let original_credential = fs::read(p.join("console-password.hash")).unwrap();
        let mut current: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        current.policy.hostname = "before-restore".into();
        storage::atomic_json(&p.join("state.json"), &current).unwrap();
        let s = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = s.id.as_deref().unwrap();
        commit_restore(&p, id).unwrap();
        let restored: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        assert_ne!(restored.policy.hostname, "before-restore");
        assert!(confirm_restore(&p, id, BootHealth::default()).is_err());
        rollback_restore(&p, id).unwrap();
        let restored: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        assert_eq!(restored.policy.hostname, "before-restore");
        assert_eq!(
            fs::read(p.join("console-password.hash")).unwrap(),
            original_credential
        );
        let s = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = s.id.as_deref().unwrap();
        commit_restore(&p, id).unwrap();
        confirm_restore(&p, id, good()).unwrap();
        assert_eq!(restore_status(&p).unwrap()["phase"], "confirmed");
    }
    #[test]
    fn credential_change_after_staging_prevents_restore() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let s = stage_restore(&p, &data, PASSWORD, false).unwrap();
        storage::atomic_bytes(
            &p.join("console-password.hash"),
            format!("$6$rounds=100000$abcdefgh${}\n", "y".repeat(86)).as_bytes(),
        )
        .unwrap();
        assert!(commit_restore(&p, s.id.as_deref().unwrap()).is_err());
        assert!(
            String::from_utf8(fs::read(p.join("console-password.hash")).unwrap())
                .unwrap()
                .contains(&"y".repeat(86))
        );
    }
    #[test]
    fn reboot_before_restore_health_confirmation_reverts() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let original_inode = inode(&p).unwrap();
        let s = stage_restore(&p, &data, PASSWORD, false).unwrap();
        commit_restore(&p, s.id.as_deref().unwrap()).unwrap();
        let root = restore_root(&p).unwrap();
        let mut j = journal(&root).unwrap().unwrap();
        j.origin_boot_id = "different-boot".into();
        save_journal(&root, &j).unwrap();
        recover_interrupted_restore(&p).unwrap();
        assert_eq!(inode(&p).unwrap(), original_inode);
        assert_eq!(restore_status(&p).unwrap()["phase"], "rolled_back");
    }
    #[test]
    fn interrupted_exchange_is_identified_without_guessing() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let s = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let root = restore_root(&p).unwrap();
        let mut j = journal(&root).unwrap().unwrap();
        j.phase = "swapping".into();
        save_journal(&root, &j).unwrap();
        recover_interrupted_restore(&p).unwrap();
        assert_eq!(restore_status(&p).unwrap()["phase"], "staged");
        j = journal(&root).unwrap().unwrap();
        j.phase = "swapping".into();
        save_journal(&root, &j).unwrap();
        exchange(&p, &root.join(s.id.unwrap()).join("candidate")).unwrap();
        recover_interrupted_restore(&p).unwrap();
        assert_eq!(restore_status(&p).unwrap()["phase"], "pending_health");
    }
    #[test]
    fn interrupted_rollback_recovers_before_and_after_exchange() {
        for exchanged in [false, true] {
            let (_t, p) = controller();
            let original = inode(&p).unwrap();
            let data = export_encrypted(&p, PASSWORD).unwrap();
            let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
            commit_restore(&p, staged.id.as_deref().unwrap()).unwrap();
            let root = restore_root(&p).unwrap();
            let mut j = journal(&root).unwrap().unwrap();
            j.phase = "reverting".into();
            j.summary.phase = j.phase.clone();
            save_journal(&root, &j).unwrap();
            if exchanged {
                exchange(&p, &root.join(&j.id).join("candidate")).unwrap();
            }
            recover_interrupted_restore(&p).unwrap();
            assert_eq!(inode(&p).unwrap(), original);
            assert_eq!(restore_status(&p).unwrap()["phase"], "rolled_back");
        }
    }
    #[test]
    fn expired_restore_cannot_be_confirmed_by_stale_health() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = staged.id.as_deref().unwrap();
        commit_restore(&p, id).unwrap();
        let root = restore_root(&p).unwrap();
        let mut j = journal(&root).unwrap().unwrap();
        j.deadline_uptime = Some(0);
        save_journal(&root, &j).unwrap();
        assert!(confirm_restore(&p, id, good()).is_err());
        assert_eq!(restore_status(&p).unwrap()["rollback_required"], true);
    }
    #[test]
    fn cold_restore_gets_one_startup_budget_and_one_health_window() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = staged.id.as_deref().unwrap();
        let started = uptime();
        commit_restore(&p, id).unwrap();
        let root = restore_root(&p).unwrap();
        let j = journal(&root).unwrap().unwrap();
        assert!(j.awaiting_startup);
        assert!(j.deadline_uptime.unwrap() >= started + RESTORE_STARTUP_WINDOW);
        assert!(begin_restore_health(&p, &"0".repeat(32)).is_err());
        let ready = uptime();
        begin_restore_health(&p, id).unwrap();
        let mut j = journal(&root).unwrap().unwrap();
        assert!(!j.awaiting_startup);
        assert!(j.deadline_uptime.unwrap() >= ready + RESTORE_WINDOW);
        assert!(j.deadline_uptime.unwrap() <= uptime() + RESTORE_WINDOW);
        // Model a partly elapsed health window without sleeping. A later
        // service restart cannot turn it back into a fresh 120 seconds.
        let retained = uptime() + 47;
        j.deadline_uptime = Some(retained);
        save_journal(&root, &j).unwrap();
        begin_restore_health(&p, id).unwrap();
        assert_eq!(
            journal(&root).unwrap().unwrap().deadline_uptime,
            Some(retained)
        );
        assert_eq!(restore_status(&p).unwrap()["awaiting_startup"], false);
        confirm_restore(&p, id, good()).unwrap();
    }
    #[test]
    fn interrupted_swap_keeps_original_cold_start_deadline() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = staged.id.as_deref().unwrap();
        commit_restore(&p, id).unwrap();
        let root = restore_root(&p).unwrap();
        let mut j = journal(&root).unwrap().unwrap();
        j.phase = "swapping".into();
        j.summary.phase = j.phase.clone();
        let retained = uptime() + 37;
        j.deadline_uptime = Some(retained);
        save_journal(&root, &j).unwrap();
        recover_interrupted_restore(&p).unwrap();
        let j = journal(&root).unwrap().unwrap();
        assert_eq!(j.phase, "pending_health");
        assert!(j.awaiting_startup);
        assert_eq!(j.deadline_uptime, Some(retained));
    }
    #[test]
    fn expired_cold_start_cannot_renew_and_restores_original_directory() {
        let (_t, p) = controller();
        let original = inode(&p).unwrap();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = staged.id.as_deref().unwrap();
        commit_restore(&p, id).unwrap();
        let root = restore_root(&p).unwrap();
        let mut j = journal(&root).unwrap().unwrap();
        j.deadline_uptime = Some(0);
        save_journal(&root, &j).unwrap();
        assert!(begin_restore_health(&p, id).is_err());
        assert!(confirm_restore(&p, id, good()).is_err());
        recover_interrupted_restore(&p).unwrap();
        assert_eq!(inode(&p).unwrap(), original);
        assert_eq!(restore_status(&p).unwrap()["phase"], "rolled_back");
    }
    #[test]
    fn legacy_restore_journal_keeps_its_existing_health_deadline() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = staged.id.as_deref().unwrap();
        commit_restore(&p, id).unwrap();
        let root = restore_root(&p).unwrap();
        let mut legacy = serde_json::to_value(journal(&root).unwrap().unwrap()).unwrap();
        legacy.as_object_mut().unwrap().remove("awaiting_startup");
        let retained = uptime() + 37;
        legacy["deadline_uptime"] = json!(retained);
        storage::atomic_json(&root.join("pending.json"), &legacy).unwrap();
        assert!(!journal(&root).unwrap().unwrap().awaiting_startup);
        begin_restore_health(&p, id).unwrap();
        assert_eq!(
            journal(&root).unwrap().unwrap().deadline_uptime,
            Some(retained)
        );
    }
    #[test]
    fn dot_prefixed_controller_directories_support_readonly_status() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join(".state");
        assert_eq!(restore_status(&p).unwrap()["pending"], false);
        assert!(!restore_path(&p).unwrap().exists());
        assert!(restore_path(t.path()).is_ok());
        updates::ensure_private(&restore_path(&p).unwrap()).unwrap();
        assert_eq!(restore_status(&p).unwrap()["pending"], false);
        assert!(!restore_path(&p).unwrap().join("lock").exists());
    }
    #[test]
    fn status_does_not_create_restore_state_and_cancel_preserves_configuration() {
        let (_t, p) = controller();
        assert_eq!(restore_status(&p).unwrap()["pending"], false);
        assert!(!restore_path(&p).unwrap().exists());
        let original = fs::read(p.join("state.json")).unwrap();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let s = stage_restore(&p, &data, PASSWORD, false).unwrap();
        cancel_restore(&p, s.id.as_deref().unwrap()).unwrap();
        assert_eq!(fs::read(p.join("state.json")).unwrap(), original);
        assert_eq!(restore_status(&p).unwrap()["pending"], false);
    }
    #[test]
    fn backup_rejects_symlink_credentials() {
        let (_t, p) = controller();
        fs::remove_file(p.join("console-password.hash")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", p.join("console-password.hash")).unwrap();
        assert!(export_encrypted(&p, PASSWORD).is_err());
    }
    #[test]
    fn complete_network_secret_ca_and_certificate_restore() {
        let (_t, p) = controller();
        let mut snapshot: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        let mut provider = crate::ai::ProviderConfig::example();
        provider.api_key_env = Some("AEGIS_BACKUP_FIXTURE_KEY".into());
        provider.ca_certificate = Some(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/ai_test_ca.pem")
                .to_str()
                .unwrap()
                .into(),
        );
        snapshot.providers.push(provider);
        storage::atomic_json(&p.join("state.json"), &snapshot).unwrap();
        crate::network::view(&p, &snapshot.policy, false).unwrap();
        storage::atomic_json(
            &p.join("provider-secrets.json"),
            &json!({"AEGIS_BACKUP_FIXTURE_KEY":"explicit-test-secret"}),
        )
        .unwrap();
        updates::ensure_private(&p.join("tls")).unwrap();
        storage::atomic_bytes(
            &p.join("tls/server.crt"),
            include_bytes!("../tests/ai_test_server.pem"),
        )
        .unwrap();
        storage::atomic_bytes(
            &p.join("tls/server.key"),
            include_bytes!("../tests/ai_test_server.key"),
        )
        .unwrap();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let summary = inspect_encrypted(&data, PASSWORD).unwrap();
        assert!(summary.includes_provider_secrets && summary.includes_management_certificate);
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        commit_restore(&p, staged.id.as_deref().unwrap()).unwrap();
        let restored: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        let ca = restored.providers[0].ca_certificate.as_ref().unwrap();
        assert_eq!(Path::new(ca), p.join("provider-ca/local-ollama.pem"));
        assert_eq!(
            fs::read(ca).unwrap(),
            include_bytes!("../tests/ai_test_ca.pem")
        );
        assert_eq!(
            load_provider_secrets(&p).unwrap()["AEGIS_BACKUP_FIXTURE_KEY"],
            "explicit-test-secret"
        );
        assert!(p.join("network.json").is_file());
        assert_eq!(
            fs::read(p.join("tls/server.key")).unwrap(),
            include_bytes!("../tests/ai_test_server.key")
        );
    }
    #[test]
    fn provider_backup_uses_stored_first_and_preserves_removed_markers() {
        const REFERENCE: &str = "AEGIS_SYNTHETIC_BACKUP_PRECEDENCE_ONLY";
        let (_t, p) = controller();
        let rt = runtime::Runtime::open(&p, false, "/unused/nft".into()).unwrap();
        let mut provider = crate::ai::ProviderConfig::example();
        provider.api_key_env = Some(REFERENCE.into());
        rt.set_providers(vec![provider], rt.snapshot().unwrap().generation)
            .unwrap();
        let generation = rt.snapshot().unwrap().generation;
        rt.set_provider_credential(REFERENCE, Some("synthetic-new-stored-value"), generation, 0)
            .unwrap();
        std::env::set_var(REFERENCE, "synthetic-old-environment-value");
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                std::env::remove_var(REFERENCE);
            }
        }
        let _reset = Reset;
        let bytes = export_encrypted(&p, PASSWORD).unwrap();
        let (_, files) = decode(&bytes, PASSWORD).unwrap();
        let registry: Value = serde_json::from_slice(&files["provider-secrets.json"]).unwrap();
        assert_eq!(registry["schema_version"], 1);
        assert_eq!(registry["revision"], 1);
        assert_eq!(
            registry["entries"][REFERENCE]["value"],
            "synthetic-new-stored-value"
        );
        rt.set_provider_credential(REFERENCE, None, generation, 1)
            .unwrap();
        let bytes = export_encrypted(&p, PASSWORD).unwrap();
        let (_, files) = decode(&bytes, PASSWORD).unwrap();
        let registry: Value = serde_json::from_slice(&files["provider-secrets.json"]).unwrap();
        assert_eq!(registry["revision"], 2);
        assert_eq!(registry["entries"][REFERENCE], json!({"state":"removed"}));
        assert!(!String::from_utf8_lossy(&files["provider-secrets.json"])
            .contains("synthetic-old-environment-value"));
    }
    #[test]
    fn authenticated_backup_reserves_credential_history_before_restore() {
        const REFERENCE: &str = "AEGIS_SYNTHETIC_BACKUP_CAPACITY_ONLY";
        let (_t, p) = controller();
        let rt = runtime::Runtime::open(&p, false, "/unused/nft".into()).unwrap();
        let mut provider = crate::ai::ProviderConfig::example();
        provider.api_key_env = Some(REFERENCE.into());
        rt.set_providers(vec![provider], rt.snapshot().unwrap().generation)
            .unwrap();
        drop(rt);
        let encrypted = export_encrypted(&p, PASSWORD).unwrap();
        let with_history = |count: usize| {
            modified(&encrypted, |archive| {
                let entries: serde_json::Map<String, Value> = (0..count)
                    .map(|index| (format!("AEGIS_RETIRED_{index}"), json!({"state":"removed"})))
                    .collect();
                let data = serde_json::to_vec(&json!({
                    "schema_version":1,"revision":count,"entries":entries
                }))
                .unwrap();
                archive
                    .files
                    .retain(|entry| entry.name != "provider-secrets.json");
                archive.files.push(Entry {
                    name: "provider-secrets.json".into(),
                    sha256: storage::digest(&data),
                    data_hex: hex::encode(data),
                });
            })
        };
        let overcommitted = with_history(crate::provider_credentials::MAX_HISTORICAL_REFERENCES);
        let before_state = fs::read(p.join("state.json")).unwrap();
        let before_token = fs::read(p.join("token")).unwrap();
        assert!(inspect_encrypted(&overcommitted, PASSWORD)
            .unwrap_err()
            .to_string()
            .contains("cannot reserve all configured references"));
        assert!(stage_restore(&p, &overcommitted, PASSWORD, false)
            .unwrap_err()
            .to_string()
            .contains("cannot reserve all configured references"));
        assert_eq!(fs::read(p.join("state.json")).unwrap(), before_state);
        assert_eq!(fs::read(p.join("token")).unwrap(), before_token);
        assert!(!p.join("provider-secrets.json").exists());
        assert!(!restore_path(&p).unwrap().join("pending.json").exists());

        // One unused slot reserves the unset provider's future removal marker.
        // This valid boundary archive must remain usable after a real bank swap.
        let valid = with_history(crate::provider_credentials::MAX_HISTORICAL_REFERENCES - 1);
        assert!(
            inspect_encrypted(&valid, PASSWORD)
                .unwrap()
                .includes_provider_secrets
        );
        let staged = stage_restore(&p, &valid, PASSWORD, false).unwrap();
        let id = staged.id.unwrap();
        commit_restore(&p, &id).unwrap();
        confirm_restore(&p, &id, good()).unwrap();
        let rt = runtime::Runtime::open(&p, false, "/unused/nft".into()).unwrap();
        rt.set_providers(vec![], rt.snapshot().unwrap().generation)
            .unwrap();
        let registry: Value =
            serde_json::from_slice(&fs::read(p.join("provider-secrets.json")).unwrap()).unwrap();
        assert_eq!(
            registry["entries"].as_object().unwrap().len(),
            crate::provider_credentials::MAX_HISTORICAL_REFERENCES
        );
        assert_eq!(registry["entries"][REFERENCE], json!({"state":"removed"}));
        assert!(registry["entries"]
            .as_object()
            .unwrap()
            .values()
            .all(|entry| entry == &json!({"state":"removed"})));
    }
    #[test]
    fn authenticated_legacy_provider_map_backup_still_restores_without_plaintext_disclosure() {
        const REFERENCE: &str = "AEGIS_SYNTHETIC_LEGACY_ARCHIVE";
        let (_t, p) = controller();
        let rt = runtime::Runtime::open(&p, false, "/unused/nft".into()).unwrap();
        let mut provider = crate::ai::ProviderConfig::example();
        provider.api_key_env = Some(REFERENCE.into());
        rt.set_providers(vec![provider.clone()], rt.snapshot().unwrap().generation)
            .unwrap();
        let generation = rt.snapshot().unwrap().generation;
        rt.set_provider_credential(
            REFERENCE,
            Some("synthetic-legacy-archive-value"),
            generation,
            0,
        )
        .unwrap();
        drop(rt);
        let encrypted = export_encrypted(&p, PASSWORD).unwrap();
        let legacy = modified(&encrypted, |archive| {
            let entry = archive
                .files
                .iter_mut()
                .find(|entry| entry.name == "provider-secrets.json")
                .unwrap();
            let bytes =
                serde_json::to_vec(&json!({REFERENCE:"synthetic-legacy-archive-value"})).unwrap();
            entry.sha256 = storage::digest(&bytes);
            entry.data_hex = hex::encode(bytes);
        });
        assert!(
            inspect_encrypted(&legacy, PASSWORD)
                .unwrap()
                .includes_provider_secrets
        );
        let staged = stage_restore(&p, &legacy, PASSWORD, false).unwrap();
        let id = staged.id.unwrap();
        commit_restore(&p, &id).unwrap();
        confirm_restore(&p, &id, good()).unwrap();
        let rt = runtime::Runtime::open(&p, false, "/unused/nft".into()).unwrap();
        assert_eq!(
            crate::provider_credentials::resolve(&p, &provider)
                .unwrap()
                .value
                .as_deref(),
            Some("synthetic-legacy-archive-value")
        );
        assert_eq!(
            rt.provider_credentials_status().unwrap()["credential_revision"],
            0
        );
        for name in ["state.json", "audit.jsonl"] {
            assert!(!fs::read_to_string(p.join(name))
                .unwrap()
                .contains("synthetic-legacy-archive-value"));
        }
    }
    #[test]
    fn certificate_key_mismatch_is_rejected() {
        let (_t, p) = controller();
        updates::ensure_private(&p.join("tls")).unwrap();
        storage::atomic_bytes(
            &p.join("tls/server.crt"),
            include_bytes!("../tests/ai_test_ca.pem"),
        )
        .unwrap();
        storage::atomic_bytes(
            &p.join("tls/server.key"),
            include_bytes!("../tests/ai_test_server.key"),
        )
        .unwrap();
        assert!(export_encrypted(&p, PASSWORD).is_err());
    }
    #[test]
    fn candidate_bytes_cannot_change_after_restore_staging() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = staged.id.as_deref().unwrap();
        let candidate = restore_root(&p).unwrap().join(id).join("candidate");
        storage::atomic_bytes(&candidate.join("token"), "a".repeat(64).as_bytes()).unwrap();
        assert!(commit_restore(&p, id).is_err());
        assert_eq!(restore_status(&p).unwrap()["phase"], "staged");
    }
    #[test]
    fn pending_network_is_not_captured_as_committed_configuration() {
        let (_t, p) = controller();
        let snapshot: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        crate::network::view(&p, &snapshot.policy, false).unwrap();
        let mut n: Value =
            serde_json::from_slice(&fs::read(p.join("network.json")).unwrap()).unwrap();
        n["pending"] = json!({"unconfirmed":true});
        storage::atomic_json(&p.join("network.json"), &n).unwrap();
        assert!(export_encrypted(&p, PASSWORD).is_err());
    }
    #[test]
    fn unconfigured_provider_secret_is_rejected() {
        let (_t, p) = controller();
        storage::atomic_json(
            &p.join("provider-secrets.json"),
            &json!({"PATH":"/untrusted"}),
        )
        .unwrap();
        assert!(load_provider_secrets(&p).is_err());
        assert!(export_encrypted(&p, PASSWORD).is_err());
    }
    #[test]
    fn recovery_preserves_password_rotated_after_restore() {
        let (_t, p) = controller();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        let s = stage_restore(&p, &data, PASSWORD, false).unwrap();
        let id = s.id.as_deref().unwrap();
        commit_restore(&p, id).unwrap();
        let new = format!("$6$rounds=100000$abcdefgh${}\n", "z".repeat(86));
        storage::atomic_bytes(&p.join("console-password.hash"), new.as_bytes()).unwrap();
        rollback_restore(&p, id).unwrap();
        assert_eq!(
            fs::read(p.join("console-password.hash")).unwrap(),
            new.as_bytes()
        );
    }
    #[test]
    fn ips_rules_sources_and_previous_version_survive_restore() {
        let (_t, p) = controller();
        let store = crate::detection::DetectionStore::new(&p, false);
        let make = |revision, sid| {
            crate::detection::CandidateInput{expected_revision:revision,source_id:"manual".into(),label:"Backup rule fixture".into(),rules:format!("alert tcp any any -> any any (msg:\"backup fixture\"; content:\"AEGIS_BACKUP_MARKER\"; sid:{sid}; rev:1;)\n"),disabled_sids:vec![],disabled_categories:vec![]}
        };
        let first = store.stage(make(1, 9910001)).unwrap();
        let first_id = first["candidate"]["id"].as_str().unwrap().to_owned();
        let first = store
            .activate(crate::detection::ActivateInput {
                expected_revision: first["revision"].as_u64().unwrap(),
                candidate_id: first_id.clone(),
            })
            .unwrap();
        let second = store
            .stage(make(first["revision"].as_u64().unwrap(), 9910002))
            .unwrap();
        let second_id = second["candidate"]["id"].as_str().unwrap().to_owned();
        store
            .activate(crate::detection::ActivateInput {
                expected_revision: second["revision"].as_u64().unwrap(),
                candidate_id: second_id.clone(),
            })
            .unwrap();
        let mut snapshot: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        snapshot.policy.ips.enabled = true;
        storage::atomic_json(&p.join("state.json"), &snapshot).unwrap();
        let original = fs::read(p.join("sensor/local.rules")).unwrap();
        let data = export_encrypted(&p, PASSWORD).unwrap();
        assert!(
            inspect_encrypted(&data, PASSWORD)
                .unwrap()
                .includes_detection_rules
        );
        let missing = modified(&data, |a| {
            a.files.retain(|f| f.name != "sensor/local.rules")
        });
        assert!(inspect_encrypted(&missing, PASSWORD).is_err());
        let staged = stage_restore(&p, &data, PASSWORD, false).unwrap();
        commit_restore(&p, staged.id.as_deref().unwrap()).unwrap();
        let restored: Snapshot =
            serde_json::from_slice(&fs::read(p.join("state.json")).unwrap()).unwrap();
        assert!(restored.policy.ips.enabled);
        let status = crate::detection::DetectionStore::new(&p, false)
            .status()
            .unwrap();
        assert_eq!(status["active_id"], second_id);
        assert_eq!(status["previous_id"], first_id);
        assert_eq!(fs::read(p.join("sensor/local.rules")).unwrap(), original);
    }
}
