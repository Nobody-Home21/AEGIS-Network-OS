//! Authenticated, bounded A/B image updates. Only the privileged local broker
//! may create this manager in appliance mode. Paths never come from an HTTP
//! request. A signature authorizes payload bytes, not executable update hooks.
use crate::storage;
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const MAGIC: &[u8; 10] = b"AEGISUPD\0\x01";
pub const MAX_MANIFEST: usize = 65_536;
pub const MAX_UPLOAD: u64 = 1024 * 1024 * 1024;
pub const MAX_CHUNK: usize = 262_144;
pub const COMPATIBILITY: &str = "aegis-x86_64-grub-v1";
const HEALTH_WINDOW: u64 = 180;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema_version: u32,
    pub product: String,
    pub architecture: String,
    pub compatibility: String,
    pub version: String,
    pub sequence: u64,
    pub state_schema: u32,
}
impl Release {
    pub fn current() -> Self {
        Self {
            schema_version: 1,
            product: "aegis-network-os".into(),
            architecture: "x86_64".into(),
            compatibility: COMPATIBILITY.into(),
            version: crate::VERSION.into(),
            sequence: 604,
            state_schema: 4,
        }
    }
    fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || self.product != "aegis-network-os"
            || self.architecture != "x86_64"
            || self.compatibility != COMPATIBILITY
            || self.state_schema != Self::current().state_schema
            || self.sequence == 0
            || self.version.is_empty()
            || self.version.len() > 64
            || !self
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
        {
            bail!("unsupported release identity or state schema");
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub key_id: String,
    pub release: Release,
    pub minimum_source_sequence: u64,
    pub payloads: Vec<Payload>,
}
impl Manifest {
    fn validate(&self, installed: &Release, floor: u64) -> Result<u64> {
        self.release.validate()?;
        if self.schema_version != 1
            || !identifier(&self.key_id)
            || self.release.sequence <= floor
            || self.minimum_source_sequence > installed.sequence
            || self.release.state_schema != installed.state_schema
        {
            bail!("release is incompatible, too old, or requires an unsupported migration");
        }
        if self.payloads.len() < 2 || self.payloads.len() > 3 {
            bail!("update requires kernel and initramfs payloads");
        }
        let mut names = BTreeSet::new();
        let mut total = 0u64;
        for p in &self.payloads {
            if !matches!(
                p.name.as_str(),
                "vmlinuz" | "initramfs.gz" | "rootfs.squashfs"
            ) || !names.insert(p.name.as_str())
                || p.bytes == 0
                || p.bytes > MAX_UPLOAD / 2
                || p.sha256.len() != 64
                || !p
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                bail!("invalid, duplicated, or oversized payload");
            }
            total = total
                .checked_add(p.bytes)
                .context("payload size overflow")?;
        }
        if !names.contains("vmlinuz")
            || !names.contains("initramfs.gz")
            || (self.release.state_schema >= 4 && !names.contains("rootfs.squashfs"))
            || total > MAX_UPLOAD - MAX_MANIFEST as u64 - 78
        {
            bail!("invalid total update size");
        }
        Ok(total)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub id: String,
    pub public_key_hex: String,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub minimum_sequence: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub schema_version: u32,
    pub keys: Vec<TrustedKey>,
}
impl Trust {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 || self.keys.is_empty() || self.keys.len() > 16 {
            bail!("invalid update trust store");
        }
        let mut ids = BTreeSet::new();
        for k in &self.keys {
            if !identifier(&k.id)
                || !ids.insert(&k.id)
                || hex::decode(&k.public_key_hex)
                    .map(|v| v.len() != 32)
                    .unwrap_or(true)
            {
                bail!("invalid update signing key");
            }
        }
        Ok(())
    }
    fn verify(&self, manifest: &Manifest, raw: &[u8], sig: &[u8]) -> Result<()> {
        self.validate()?;
        let key = self
            .keys
            .iter()
            .find(|k| {
                k.id == manifest.key_id
                    && !k.revoked
                    && manifest.release.sequence >= k.minimum_sequence
            })
            .context("update signer is not trusted")?;
        signature::UnparsedPublicKey::new(&signature::ED25519, hex::decode(&key.public_key_hex)?)
            .verify(raw, sig)
            .map_err(|_| anyhow::anyhow!("update signature verification failed"))
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    B,
}
impl Slot {
    pub fn name(self) -> &'static str {
        if self == Self::A {
            "a"
        } else {
            "b"
        }
    }
    fn other(self) -> Self {
        if self == Self::A {
            Self::B
        } else {
            Self::A
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Staged,
    Arming,
    Armed,
    Booted,
    Confirming,
    RollbackRequired,
    Confirmed,
    RolledBack,
    Cancelled,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    pub id: String,
    pub phase: Phase,
    pub target: Slot,
    pub previous: Slot,
    pub manifest: Manifest,
    pub created_at: u64,
    pub origin_boot_id: String,
    pub candidate_deadline_uptime: Option<u64>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema_version: u32,
    generation: u64,
    sequence_floor: u64,
    pending: Option<Transaction>,
    last_result: Option<Transaction>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    id: String,
    expected_bytes: u64,
    #[serde(default)]
    backup: bool,
    created_at: u64,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootHealth {
    pub management: bool,
    pub firewall: bool,
    pub networking: bool,
    pub state: bool,
    pub services: bool,
}
impl BootHealth {
    pub fn healthy(self) -> bool {
        self.management && self.firewall && self.networking && self.state && self.services
    }
}

#[derive(Clone)]
pub struct Manager {
    directory: PathBuf,
    boot: PathBuf,
    trust: PathBuf,
    installed: Release,
    live: bool,
    helper: PathBuf,
}
impl Manager {
    pub fn open(controller: &Path, live: bool) -> Result<Self> {
        let directory = if live {
            controller
                .parent()
                .context("controller parent")?
                .join("updates")
        } else {
            controller.join("updates")
        };
        let boot = if live {
            PathBuf::from("/run/aegis/boot")
        } else {
            directory.join("lab-boot")
        };
        let trust = if live && !directory.join("trust.json").exists() {
            PathBuf::from("/etc/aegis/update-trust.json")
        } else {
            directory.join("trust.json")
        };
        let installed = if live {
            serde_json::from_slice(&read_regular(Path::new("/etc/aegis/release.json"), 16_384)?)?
        } else {
            Release::current()
        };
        Self::with_paths(
            directory,
            boot,
            trust,
            installed,
            live,
            PathBuf::from("/usr/sbin/aegis-boot-slot"),
        )
    }
    /// Paths are selected by the trusted daemon/CLI, never by request data.
    pub fn with_paths(
        directory: PathBuf,
        boot: PathBuf,
        trust: PathBuf,
        installed: Release,
        live: bool,
        helper: PathBuf,
    ) -> Result<Self> {
        installed.validate()?;
        ensure_private(&directory)?;
        ensure_private(&directory.join("inbox"))?;
        if !live {
            ensure_private(&boot)?;
            ensure_private(&boot.join("slots"))?;
        }
        Ok(Self {
            directory,
            boot,
            trust,
            installed,
            live,
            helper,
        })
    }
    fn lock(&self) -> Result<File> {
        let p = self.directory.join("lock");
        let f = open_file(&p, true, false)?;
        f.lock_exclusive()?;
        Ok(f)
    }
    fn load(&self) -> Result<State> {
        let p = self.directory.join("state.json");
        if !p.exists() {
            return Ok(State {
                schema_version: 1,
                generation: 1,
                sequence_floor: self.installed.sequence,
                pending: None,
                last_result: None,
            });
        }
        let mut s: State = serde_json::from_slice(&read_regular(&p, MAX_MANIFEST as u64 * 4)?)?;
        if s.schema_version != 1 || s.generation == 0 {
            bail!("update state is incompatible");
        }
        // A newer trusted factory image may reuse an older persistent state disk.
        s.sequence_floor = s.sequence_floor.max(self.installed.sequence);
        if let Some(t) = &s.pending {
            if !identifier(&t.id) || t.target == t.previous {
                bail!("invalid update transaction");
            }
        }
        Ok(s)
    }
    fn save(&self, s: &mut State) -> Result<()> {
        s.generation = s
            .generation
            .checked_add(1)
            .context("update generation exhausted")?;
        storage::atomic_json(&self.directory.join("state.json"), s)
    }
    fn read_trust(&self) -> Result<Trust> {
        let t: Trust = serde_json::from_slice(&read_regular(&self.trust, 65_536)?)?;
        t.validate()?;
        Ok(t)
    }
    fn running_slot(&self) -> Result<Slot> {
        if !self.live {
            let p = self.directory.join("lab-slot");
            return Ok(if p.exists() && read_regular(&p, 1)? == b"b" {
                Slot::B
            } else {
                Slot::A
            });
        }
        let cmdline = fs::read_to_string("/proc/cmdline")?;
        match cmdline
            .split_whitespace()
            .find_map(|v| v.strip_prefix("aegis.slot="))
        {
            Some("a") => Ok(Slot::A),
            Some("b") => Ok(Slot::B),
            _ => bail!("A/B updates require an installed AEGIS slot"),
        }
    }
    fn confirmed_slot(&self) -> Result<Slot> {
        if !self.live {
            let p = self.directory.join("lab-confirmed-slot");
            return Ok(if p.exists() && read_regular(&p, 1)? == b"b" {
                Slot::B
            } else {
                Slot::A
            });
        }
        let bytes = read_regular(&self.boot.join("grub/good.env"), 4096)?;
        if !bytes.starts_with(b"# GRUB Environment Block\n") {
            bail!("confirmed boot selector is invalid");
        }
        let text = std::str::from_utf8(&bytes).context("confirmed boot selector encoding")?;
        let slots = text
            .lines()
            .filter_map(|l| l.strip_prefix("aegis_good="))
            .collect::<Vec<_>>();
        match slots.as_slice() {
            ["a"] => Ok(Slot::A),
            ["b"] => Ok(Slot::B),
            _ => bail!("confirmed boot selector is missing or ambiguous"),
        }
    }
    fn boot_id(&self) -> String {
        if !self.live {
            if let Ok(v) = read_regular(&self.directory.join("lab-boot-id"), 128) {
                return String::from_utf8_lossy(&v).into_owned();
            }
            return "lab-initial-boot".into();
        }
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap_or_default()
            .trim()
            .to_owned()
    }
    fn boot_supported(&self) -> Result<()> {
        self.running_slot()?;
        self.confirmed_slot()?;
        if self.live {
            let mount = self.boot.to_str().context("invalid boot path")?;
            if !fs::read_to_string("/proc/self/mountinfo")?
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some(mount))
            {
                bail!("AEGIS boot filesystem is not mounted");
            }
        }
        check_dir(&self.boot)?;
        check_dir(&self.boot.join("slots"))?;
        Ok(())
    }
    fn status_of(&self, s: &State) -> Value {
        let support = self.boot_supported();
        let trust = self.read_trust();
        json!({"generation":s.generation,"supported":support.is_ok(),"mode":if self.live{"appliance"}else{"lab"},"installed":self.installed,"sequence_floor":s.sequence_floor,"running_slot":self.running_slot().ok(),"pending":s.pending,"last_result":s.last_result,"trusted_signers":trust.as_ref().map(|t|t.keys.iter().filter(|k|!k.revoked).map(|k|k.id.clone()).collect::<Vec<_>>()).unwrap_or_default(),"reason":support.err().map(|e|e.to_string()).or_else(||trust.err().map(|_|"No usable update trust store is installed".into())),"maximum_upload_bytes":MAX_UPLOAD,"maximum_backup_bytes":crate::backup::MAX_BACKUP_BYTES,"chunk_bytes":MAX_CHUNK})
    }
    pub fn status(&self) -> Result<Value> {
        let _lock = self.lock()?;
        Ok(self.status_of(&self.load()?))
    }
    pub fn begin_upload(&self, expected_bytes: u64) -> Result<Value> {
        self.open_transfer(expected_bytes, false)
    }
    pub fn open_transfer(&self, expected_bytes: u64, backup: bool) -> Result<Value> {
        let _lock = self.lock()?;
        let maximum = if backup { crate::backup::MAX_BACKUP_BYTES } else { MAX_UPLOAD };
        if expected_bytes == 0 || expected_bytes > maximum {
            bail!("upload size is outside the supported bound");
        }
        let inbox = self.directory.join("inbox");
        let mut count = 0;
        for entry in fs::read_dir(&inbox)? {
            let p = entry?.path();
            if p.extension().is_some_and(|s| s == "json") {
                let u: Upload = serde_json::from_slice(&read_regular(&p, 4096)?)?;
                anyhow::ensure!(identifier(&u.id), "invalid transfer identity");
                let payload = inbox.join(format!("{}.bin", u.id));
                let last_write = fs::symlink_metadata(&payload).ok().and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t| t.as_secs()).unwrap_or(u.created_at);
                let ttl = if u.backup { 24 * 3600 } else { 1800 };
                if crate::runtime::now().saturating_sub(last_write.max(u.created_at)) > ttl {
                    self.delete_upload_unlocked(&u.id)?;
                } else {
                    count += 1;
                }
            }
        }
        if count >= 2 {
            bail!("two uploads are already pending; finish or cancel one");
        }
        require_space(&inbox, expected_bytes.saturating_add(32 * 1024 * 1024))?;
        let id = random_id()?;
        let u = Upload {
            id: id.clone(),
            expected_bytes,
            backup,
            created_at: crate::runtime::now(),
        };
        let f = open_file(&inbox.join(format!("{id}.bin")), true, true)?;
        f.sync_all()?;
        storage::atomic_json(&inbox.join(format!("{id}.json")), &u)?;
        Ok(json!({"id":id,"offset":0,"expected_bytes":expected_bytes,"max_chunk_bytes":MAX_CHUNK}))
    }
    fn upload(&self, id: &str) -> Result<(Upload, PathBuf)> {
        if !identifier(id) {
            bail!("invalid upload identifier");
        }
        let d = self.directory.join("inbox");
        let u: Upload =
            serde_json::from_slice(&read_regular(&d.join(format!("{id}.json")), 4096)?)?;
        let maximum = if u.backup { crate::backup::MAX_BACKUP_BYTES } else { MAX_UPLOAD };
        if u.id != id || u.expected_bytes == 0 || u.expected_bytes > maximum {
            bail!("invalid upload metadata");
        }
        Ok((u, d.join(format!("{id}.bin"))))
    }
    pub fn append_upload(&self, id: &str, offset: u64, data: &[u8]) -> Result<Value> {
        let _lock = self.lock()?;
        let (u, path) = self.upload(id)?;
        if data.is_empty()
            || data.len() > MAX_CHUNK
            || offset
                .checked_add(data.len() as u64)
                .is_none_or(|n| n > u.expected_bytes)
        {
            bail!("invalid upload chunk");
        }
        let mut f = open_file(&path, true, false)?;
        let size = f.metadata()?.len();
        if offset < size && offset + data.len() as u64 <= size {
            f.seek(SeekFrom::Start(offset))?;
            let mut old = vec![0; data.len()];
            f.read_exact(&mut old)?;
            if old == data {
                return Ok(json!({"id":id,"offset":size,"complete":size==u.expected_bytes}));
            }
        }
        if size != offset {
            bail!("upload offset does not match durable bytes");
        }
        require_space(&self.directory, data.len() as u64 + 32 * 1024 * 1024)?;
        f.seek(SeekFrom::End(0))?;
        f.write_all(data)?;
        f.sync_data()?;
        let size = f.metadata()?.len();
        Ok(json!({"id":id,"offset":size,"complete":size==u.expected_bytes}))
    }
    /// Retain the inbox lock while a bounded, already-complete upload is parsed.
    /// The callback receives the verified open file, never an arbitrary client
    /// path. This prevents races with chunk writes/removal and avoids a 1 GiB
    /// allocation for Geo CSV inspection.
    pub fn with_completed_upload<T>(
        &self,
        id: &str,
        maximum: u64,
        parse: impl FnOnce(&mut File) -> Result<T>,
    ) -> Result<T> {
        let _lock = self.lock()?;
        let (upload, path) = self.upload(id)?;
        if upload.expected_bytes > maximum {
            bail!("upload exceeds the operation size bound");
        }
        let mut file = open_file(&path, false, false)?;
        if file.metadata()?.len() != upload.expected_bytes {
            bail!("upload is incomplete");
        }
        parse(&mut file)
    }

    pub fn read_upload(&self, id: &str, maximum: u64) -> Result<Vec<u8>> {
        let _lock = self.lock()?;
        let (u, p) = self.upload(id)?;
        let data = read_regular(&p, maximum)?;
        if data.len() as u64 != u.expected_bytes {
            bail!("upload is incomplete");
        }
        Ok(data)
    }
    pub fn store_download(&self, data: &[u8]) -> Result<Value> {
        let upload = self.open_transfer(data.len() as u64, true)?;
        let id = upload["id"].as_str().context("upload identifier")?;
        let result = (|| -> Result<Value> {
            let _lock = self.lock()?;
            let (_, path) = self.upload(id)?;
            let mut file = open_file(&path, true, false)?;
            file.write_all(data)?;
            file.sync_all()?;
            Ok(json!({"id":id,"bytes":data.len(),"chunk_bytes":MAX_CHUNK}))
        })();
        if result.is_err() {
            let _ = self.delete_upload(id);
        }
        result
    }
    pub fn download_chunk(&self, id: &str, offset: u64) -> Result<Value> {
        let _lock = self.lock()?;
        let (u, path) = self.upload(id)?;
        let mut file = open_file(&path, false, false)?;
        if file.metadata()?.len() != u.expected_bytes || offset > u.expected_bytes {
            bail!("download is incomplete or offset is invalid");
        }
        file.seek(SeekFrom::Start(offset))?;
        let size = (u.expected_bytes - offset).min(MAX_CHUNK as u64) as usize;
        let mut data = vec![0; size];
        file.read_exact(&mut data)?;
        Ok(
            json!({"id":id,"offset":offset,"next_offset":offset+size as u64,"complete":offset+size as u64==u.expected_bytes,"data_hex":hex::encode(data)}),
        )
    }
    fn delete_upload_unlocked(&self, id: &str) -> Result<()> {
        if !identifier(id) {
            bail!("invalid upload identifier");
        }
        for ext in ["bin", "json"] {
            let p = self.directory.join("inbox").join(format!("{id}.{ext}"));
            if p.exists() {
                fs::remove_file(p)?;
            }
        }
        Ok(())
    }
    pub fn delete_upload(&self, id: &str) -> Result<()> {
        let _lock = self.lock()?;
        self.delete_upload_unlocked(id)
    }
    fn expected(s: &State, expected: u64) -> Result<()> {
        if s.generation != expected {
            bail!("update generation changed; refresh before retrying");
        }
        Ok(())
    }
    /// Called only under the exclusive transaction lock, with no pending
    /// update and the currently running slot already verified as last-good.
    /// Generated staging directories are never named by the boot selector.
    fn cleanup_interrupted_staging(&self) -> Result<()> {
        let slots = self.boot.join("slots");
        check_dir(&slots)?;
        let mut obsolete = Vec::new();
        for (index, entry) in fs::read_dir(&slots)?.enumerate() {
            if index >= 64 {
                bail!("boot slot directory exceeds recovery scan bound");
            }
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(id) = name
                .strip_prefix(".stage-")
                .or_else(|| name.strip_prefix(".old-"))
            else {
                continue;
            };
            if id.len() != 32
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                continue;
            }
            let directory = entry.path();
            check_dir(&directory)?;
            let mut files = Vec::new();
            for (index, file) in fs::read_dir(&directory)?.enumerate() {
                if index >= 16 {
                    bail!("orphan staging directory exceeds recovery scan bound");
                }
                let path = file?.path();
                // This checks no-follow, regular-file type, owner, permissions
                // and link count without reading payload bytes. Unknown
                // directories and symlinks fail the preflight without deletion.
                open_file(&path, false, false)?;
                files.push(path);
            }
            obsolete.push((directory, files));
        }
        // Validate every candidate before deleting any. Never recurse through
        // arbitrary entries, and leave a/b and non-generated names untouched.
        for (directory, files) in obsolete {
            for path in files {
                fs::remove_file(path)?;
            }
            fs::remove_dir(directory)?;
        }
        File::open(&slots)?.sync_all()?;
        Ok(())
    }
    pub fn stage(&self, upload_id: &str, expected_generation: u64) -> Result<Value> {
        let _lock = self.lock()?;
        self.boot_supported()?;
        let mut s = self.load()?;
        Self::expected(&s, expected_generation)?;
        if s.pending.is_some() {
            bail!("another update is pending");
        }
        let (u, path) = self.upload(upload_id)?;
        let mut source = open_file(&path, false, false)?;
        if source.metadata()?.len() != u.expected_bytes {
            bail!("update upload is incomplete");
        }
        let verified = verify_bundle(
            &mut source,
            &self.read_trust()?,
            &self.installed,
            s.sequence_floor,
        )?;
        let previous = self.running_slot()?;
        if self.confirmed_slot()? != previous {
            bail!("boot the confirmed image before staging another update");
        }
        self.cleanup_interrupted_staging()?;
        let target = previous.other();
        let id = random_id()?;
        let slots = self.boot.join("slots");
        require_space(
            &slots,
            verified
                .manifest
                .payloads
                .iter()
                .map(|p| p.bytes)
                .sum::<u64>()
                + 1024 * 1024,
        )?;
        let temporary = slots.join(format!(".stage-{id}"));
        ensure_private(&temporary)?;
        let result = (|| -> Result<()> {
            source.seek(SeekFrom::Start(verified.payload_offset))?;
            for payload in &verified.manifest.payloads {
                let mut out = open_file(&temporary.join(&payload.name), true, true)?;
                copy_payload(&mut source, Some(&mut out), payload)?;
                out.sync_all()?;
            }
            storage::atomic_bytes(&temporary.join("release.json"), &verified.raw)?;
            storage::atomic_bytes(&temporary.join("release.sig"), &verified.signature)?;
            File::open(&temporary)?.sync_all()?;
            let dest = slots.join(target.name());
            let old = slots.join(format!(".old-{id}"));
            if dest.exists() {
                check_dir(&dest)?;
                fs::rename(&dest, &old)?;
            }
            if let Err(e) = fs::rename(&temporary, &dest) {
                if old.exists() {
                    let _ = fs::rename(&old, &dest);
                }
                return Err(e.into());
            }
            File::open(&slots)?.sync_all()?;
            if old.exists() {
                fs::remove_dir_all(&old)?;
            }
            Ok(())
        })();
        if temporary.exists() {
            let _ = fs::remove_dir_all(&temporary);
        }
        result?;
        s.sequence_floor = verified.manifest.release.sequence;
        s.pending = Some(Transaction {
            id: id.clone(),
            phase: Phase::Staged,
            target,
            previous,
            manifest: verified.manifest,
            created_at: crate::runtime::now(),
            origin_boot_id: self.boot_id(),
            candidate_deadline_uptime: None,
            error: None,
        });
        self.save(&mut s)?;
        self.delete_upload_unlocked(upload_id)?;
        Ok(self.status_of(&s))
    }
    fn verify_slot(&self, t: &Transaction) -> Result<()> {
        let dir = self.boot.join("slots").join(t.target.name());
        check_dir(&dir)?;
        let raw = read_regular(&dir.join("release.json"), MAX_MANIFEST as u64)?;
        let sig = read_regular(&dir.join("release.sig"), 64)?;
        let m: Manifest = serde_json::from_slice(&raw)?;
        // Compare to durable intent as well as current signer trust.
        if serde_json::to_vec(&m)? != serde_json::to_vec(&t.manifest)? {
            bail!("staged manifest no longer matches the update transaction");
        }
        self.read_trust()?.verify(&m, &raw, &sig)?;
        for p in &m.payloads {
            let mut f = open_file(&dir.join(&p.name), false, false)?;
            if f.metadata()?.len() != p.bytes {
                bail!("staged payload size changed");
            }
            copy_payload(&mut f, None, p)?;
        }
        Ok(())
    }
    fn boot_control(&self, operation: &str, slot: Option<Slot>) -> Result<()> {
        if !matches!(operation, "arm" | "confirm" | "clear") {
            bail!("unsupported boot operation");
        }
        if !self.live {
            if operation == "confirm" {
                storage::atomic_bytes(
                    &self.directory.join("lab-confirmed-slot"),
                    slot.context("confirmed slot")?.name().as_bytes(),
                )?;
            }
            storage::atomic_json(
                &self.directory.join("lab-boot-control.json"),
                &json!({"operation":operation,"slot":slot}),
            )?;
            return Ok(());
        }
        let mut c = Command::new(&self.helper);
        c.arg(operation);
        if let Some(slot) = slot {
            c.arg(slot.name());
        }
        let mut child = c
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("boot selector helper could not start")?;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    bail!("boot selector operation failed");
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("boot selector operation timed out");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    pub fn activate(&self, id: &str, expected_generation: u64) -> Result<Value> {
        let _lock = self.lock()?;
        self.boot_supported()?;
        let mut s = self.load()?;
        Self::expected(&s, expected_generation)?;
        let t = s.pending.as_mut().context("no staged update")?;
        if t.id != id || t.phase != Phase::Staged || self.running_slot()? != t.previous {
            bail!("update cannot be activated in its current state");
        }
        self.verify_slot(t)?;
        t.phase = Phase::Arming;
        t.origin_boot_id = self.boot_id();
        let target = t.target;
        self.save(&mut s)?;
        if let Err(e) = self.boot_control("arm", Some(target)) {
            if self.boot_control("clear", None).is_ok() {
                let t = s.pending.as_mut().unwrap();
                t.phase = Phase::Staged;
                t.error = Some("Boot selection failed; no reboot was requested".into());
                self.save(&mut s)?;
            }
            return Err(e);
        }
        s.pending.as_mut().unwrap().phase = Phase::Armed;
        self.save(&mut s)?;
        let mut v = self.status_of(&s);
        v["requires_reboot"] = json!(true);
        Ok(v)
    }
    /// The privileged daemon supplies independently measured health. HTTP callers
    /// must not be allowed to supply these booleans.
    pub fn confirm(&self, id: &str, expected_generation: u64, health: BootHealth) -> Result<Value> {
        let _lock = self.lock()?;
        let mut s = self.load()?;
        Self::expected(&s, expected_generation)?;
        let t = s.pending.as_ref().context("no candidate update")?;
        if t.id != id
            || !matches!(
                t.phase,
                Phase::Armed | Phase::Booted | Phase::Arming | Phase::Confirming
            )
            || self.running_slot()? != t.target
            || self.boot_id() == t.origin_boot_id
            || !health.healthy()
            || (self.live && self.installed != t.manifest.release)
        {
            bail!("candidate identity must match the signed release and all independent health checks must pass");
        }
        self.verify_slot(t)?;
        let target = t.target;
        s.pending.as_mut().unwrap().phase = Phase::Confirming;
        self.save(&mut s)?;
        self.boot_control("confirm", Some(target))?;
        let mut t = s.pending.take().unwrap();
        t.phase = Phase::Confirmed;
        t.error = None;
        s.last_result = Some(t);
        self.save(&mut s)?;
        Ok(self.status_of(&s))
    }
    pub fn cancel(&self, id: &str, expected_generation: u64) -> Result<Value> {
        let _lock = self.lock()?;
        let mut s = self.load()?;
        Self::expected(&s, expected_generation)?;
        let t = s.pending.as_ref().context("no pending update")?;
        if t.id != id {
            bail!("update identifier changed");
        }
        if t.phase == Phase::Confirming && self.confirmed_slot()? == t.target {
            bail!("the boot selector already confirmed this update; refresh its status");
        }
        self.boot_control("clear", None)?;
        let reboot = self.running_slot()? == t.target && self.boot_id() != t.origin_boot_id;
        if reboot {
            s.pending.as_mut().unwrap().phase = Phase::RollbackRequired;
        } else {
            let mut t = s.pending.take().unwrap();
            t.phase = Phase::Cancelled;
            s.last_result = Some(t);
        }
        self.save(&mut s)?;
        let mut v = self.status_of(&s);
        v["requires_reboot"] = json!(reboot);
        Ok(v)
    }
    /// Observe actual boot identity. On a failed candidate this requests a reboot
    /// only after clearing its trial selection; the stable good slot is untouched.
    pub fn reconcile(&self, health: BootHealth) -> Result<Value> {
        let _lock = self.lock()?;
        let mut s = self.load()?;
        let running = self.running_slot()?;
        let boot = self.boot_id();
        let age = uptime();
        let mut reboot = false;
        // The boot selector and transaction journal are separate filesystems.
        // Record intent before committing the selector, then reconcile a crash
        // after that commit from the authoritative last-good slot. Do not ask a
        // now-confirmed image to roll back because its trailing journal write
        // or a later health observation failed.
        if s.pending
            .as_ref()
            .is_some_and(|t| t.phase == Phase::Confirming)
        {
            let t = s.pending.as_ref().unwrap();
            if self.confirmed_slot()? == t.target {
                if running != t.target
                    || t.origin_boot_id == boot
                    || (self.live && self.installed != t.manifest.release)
                {
                    bail!("committed boot confirmation disagrees with the running image");
                }
                self.verify_slot(t)?;
                self.boot_control("clear", None)?;
                let mut t = s.pending.take().unwrap();
                t.phase = Phase::Confirmed;
                t.error = None;
                s.last_result = Some(t);
                self.save(&mut s)?;
            }
        }
        if let Some(t) = s.pending.as_mut() {
            if t.origin_boot_id != boot
                && matches!(
                    t.phase,
                    Phase::Arming
                        | Phase::Armed
                        | Phase::Booted
                        | Phase::Confirming
                        | Phase::RollbackRequired
                )
            {
                if running == t.previous {
                    self.boot_control("clear", None)?;
                    let mut old = s.pending.take().unwrap();
                    old.phase = Phase::RolledBack;
                    old.error = Some(
                        "Candidate did not become the confirmed boot; previous image is running"
                            .into(),
                    );
                    s.last_result = Some(old);
                    self.save(&mut s)?;
                } else if running == t.target {
                    if t.phase == Phase::RollbackRequired {
                        reboot = true;
                    } else {
                        if t.phase != Phase::Booted {
                            t.phase = Phase::Booted;
                            t.candidate_deadline_uptime = Some(age.saturating_add(HEALTH_WINDOW));
                            self.save(&mut s)?;
                        }
                        let t = s.pending.as_ref().unwrap();
                        if health.healthy() && age >= 15 {
                            let valid_identity = !self.live || self.installed == t.manifest.release;
                            if !valid_identity || self.verify_slot(t).is_err() {
                                self.boot_control("clear", None)?;
                                let t = s.pending.as_mut().unwrap();
                                t.phase = Phase::RollbackRequired;
                                t.error=Some("Candidate release identity or staged integrity failed verification".into());
                                self.save(&mut s)?;
                                reboot = true;
                            } else {
                                let target = t.target;
                                s.pending.as_mut().unwrap().phase = Phase::Confirming;
                                self.save(&mut s)?;
                                self.boot_control("confirm", Some(target))?;
                                let mut t = s.pending.take().unwrap();
                                t.phase = Phase::Confirmed;
                                s.last_result = Some(t);
                                self.save(&mut s)?;
                            }
                        } else if age >= t.candidate_deadline_uptime.unwrap_or(0) {
                            self.boot_control("clear", None)?;
                            let t = s.pending.as_mut().unwrap();
                            t.phase = Phase::RollbackRequired;
                            t.error=Some("Candidate health deadline expired; restart into the previous image".into());
                            self.save(&mut s)?;
                            reboot = true;
                        }
                    }
                }
            }
        }
        let mut v = self.status_of(&s);
        v["requires_reboot"] = json!(reboot);
        Ok(v)
    }
}
struct Verified {
    manifest: Manifest,
    raw: Vec<u8>,
    signature: Vec<u8>,
    payload_offset: u64,
}
fn verify_bundle(
    source: &mut File,
    trust: &Trust,
    installed: &Release,
    floor: u64,
) -> Result<Verified> {
    let size = source.metadata()?.len();
    if size > MAX_UPLOAD || size < 78 {
        bail!("invalid update bundle size");
    }
    source.seek(SeekFrom::Start(0))?;
    let mut magic = [0; 10];
    source.read_exact(&mut magic)?;
    if &magic != MAGIC {
        bail!("invalid update bundle format");
    }
    let mut n = [0; 4];
    source.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n == 0 || n > MAX_MANIFEST {
        bail!("update manifest exceeds the bound");
    }
    let mut raw = vec![0; n];
    source.read_exact(&mut raw)?;
    let mut sig = vec![0; 64];
    source.read_exact(&mut sig)?;
    let manifest: Manifest = serde_json::from_slice(&raw).context("invalid update manifest")?;
    let total = manifest.validate(installed, floor)?;
    trust.verify(&manifest, &raw, &sig)?;
    let offset = 78 + n as u64;
    if size != offset + total {
        bail!("bundle has missing or trailing payload bytes");
    }
    for p in &manifest.payloads {
        copy_payload(source, None, p)?;
    }
    if manifest.release.state_schema >= 4 {
        let root = manifest
            .payloads
            .iter()
            .find(|p| p.name == "rootfs.squashfs")
            .context("immutable update has no root filesystem")?;
        let mut position = offset;
        for p in &manifest.payloads {
            if p.name == "initramfs.gz" {
                source.seek(SeekFrom::Start(position))?;
                let compressed = std::io::Read::by_ref(source).take(p.bytes);
                let mut expanded = Vec::new();
                flate2::read::MultiGzDecoder::new(compressed)
                    .take(64 * 1024 * 1024 + 1)
                    .read_to_end(&mut expanded)
                    .context("invalid early-boot gzip payload")?;
                if expanded.len() > 64 * 1024 * 1024 {
                    bail!("early-boot image exceeds 64 MiB expansion bound");
                }
                verify_root_pin(&expanded, &root.sha256)?;
            }
            position = position
                .checked_add(p.bytes)
                .context("payload offset overflow")?;
        }
    }
    Ok(Verified {
        manifest,
        raw,
        signature: sig,
        payload_offset: offset,
    })
}
/// Inspect newc bytes without extracting any path. The signed early image must
/// pin the exact rootfs in this same bundle; concatenated archives, duplicate
/// pins and symlink pins cannot replace the verified value at boot.
fn verify_root_pin(data: &[u8], expected: &str) -> Result<()> {
    let mut offset = 0usize;
    let mut pin = None;
    let mut names = BTreeSet::new();
    let mut trailer = false;
    for _ in 0..100_000 {
        let header = data
            .get(offset..offset.checked_add(110).context("cpio offset overflow")?)
            .context("truncated early-boot archive")?;
        if &header[..6] != b"070701" {
            bail!("early-boot archive must use newc format");
        }
        let field = |start: usize| -> Result<usize> {
            Ok(usize::from_str_radix(
                std::str::from_utf8(&header[start..start + 8])?,
                16,
            )?)
        };
        let mode = field(14)?;
        let links = field(38)?;
        let size = field(54)?;
        let name_size = field(94)?;
        if name_size == 0 || name_size > 4096 {
            bail!("invalid early-boot pathname");
        }
        let name_end = offset
            .checked_add(110)
            .and_then(|n| n.checked_add(name_size))
            .context("cpio name overflow")?;
        let name = data
            .get(offset + 110..name_end)
            .context("truncated early-boot pathname")?;
        if name.last() != Some(&0) || name[..name.len() - 1].contains(&0) {
            bail!("invalid early-boot pathname terminator");
        }
        let name = std::str::from_utf8(&name[..name.len() - 1])?;
        let name = name.strip_prefix("./").unwrap_or(name);
        if name.starts_with('/')
            || Path::new(name)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("early-boot archive path escapes root");
        }
        let begin = name_end.checked_add(3).context("cpio alignment overflow")? & !3;
        let end = begin.checked_add(size).context("cpio content overflow")?;
        let bytes = data.get(begin..end).context("truncated early-boot file")?;
        offset = end.checked_add(3).context("cpio alignment overflow")? & !3;
        if name == "TRAILER!!!" {
            if size != 0
                || data
                    .get(offset..)
                    .is_none_or(|tail| tail.iter().any(|b| *b != 0))
            {
                bail!("unexpected data after early-boot archive");
            }
            trailer = true;
            break;
        }
        if !names.insert(name) {
            bail!("duplicate early-boot archive path");
        }
        if name == "etc/aegis/rootfs.sha256" {
            if mode & 0o170000 != 0o100000 || links != 1 || !matches!(size, 64 | 65) {
                bail!("root digest pin must be a regular single-link file");
            }
            let value = std::str::from_utf8(bytes)?.trim_end_matches('\n');
            if !crate::geo::valid_digest(value) {
                bail!("invalid embedded root digest");
            }
            pin = Some(value);
        }
    }
    if !trailer || pin != Some(expected) {
        bail!("early-boot root digest does not match the signed rootfs payload");
    }
    Ok(())
}
fn copy_payload(source: &mut File, mut output: Option<&mut File>, payload: &Payload) -> Result<()> {
    let mut remaining = payload.bytes;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    while remaining > 0 {
        let n = remaining.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        if let Some(out) = output.as_mut() {
            out.write_all(&buffer[..n])?;
        }
        remaining -= n as u64;
    }
    if hex::encode(hash.finalize()) != payload.sha256 {
        bail!("payload checksum verification failed: {}", payload.name);
    }
    Ok(())
}
pub(crate) fn identifier(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub(crate) fn random_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("secure random source failed"))?;
    Ok(hex::encode(bytes))
}
fn no_symlinks(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for part in path.components() {
        if matches!(part, Component::ParentDir) {
            bail!("parent path components are forbidden");
        }
        current.push(part);
        if let Ok(m) = fs::symlink_metadata(&current) {
            if m.file_type().is_symlink() {
                bail!("symlink path is forbidden");
            }
        }
    }
    Ok(())
}
pub(crate) fn check_dir(path: &Path) -> Result<()> {
    no_symlinks(path)?;
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() {
        bail!("expected a directory");
    }
    #[cfg(unix)]
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        bail!("directory is not privately controlled by the service owner");
    }
    Ok(())
}
pub(crate) fn ensure_private(path: &Path) -> Result<()> {
    no_symlinks(path)?;
    fs::create_dir_all(path)?;
    check_dir(path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
pub(crate) fn open_file(path: &Path, write: bool, new: bool) -> Result<File> {
    no_symlinks(path)?;
    let mut o = OpenOptions::new();
    o.read(true).write(write);
    if new {
        o.create_new(true);
    } else if write {
        o.create(true);
    }
    #[cfg(unix)]
    o.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let f = o.open(path)?;
    let m = f.metadata()?;
    if !m.is_file() {
        bail!("expected a regular file");
    }
    #[cfg(unix)]
    if m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        bail!("file ownership, write permissions, or link count is unsafe");
    }
    Ok(f)
}
pub(crate) fn read_regular(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = open_file(path, false, false)?;
    if f.metadata()?.len() > max {
        bail!("file exceeds the size bound");
    }
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        bail!("file exceeds the size bound");
    }
    Ok(b)
}
pub(crate) fn require_space(path: &Path, needed: u64) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let p = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(p.as_ptr(), &mut stat) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("cannot inspect available storage");
        }
        let available = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
        if available < needed {
            bail!("insufficient free storage while retaining the recovery reserve");
        }
    }
    Ok(())
}
fn uptime() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|v| {
            v.split_whitespace()
                .next()
                .and_then(|s| s.split('.').next())
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;
    struct Fixture {
        _temp: tempfile::TempDir,
        manager: Manager,
        key: signature::Ed25519KeyPair,
    }
    #[test]
    fn compiled_release_matches_factory_identity() {
        let factory: Release = serde_json::from_str(include_str!(
            "../appliance/buildroot/board/x86_64/overlay/etc/aegis/release.json"
        ))
        .unwrap();
        assert_eq!(Release::current(), factory);
    }
    fn fixture() -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("updates");
        let boot = temp.path().join("boot");
        let trust = temp.path().join("trust.json");
        let key = signature::Ed25519KeyPair::from_pkcs8(
            signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        storage::atomic_json(
            &trust,
            &Trust {
                schema_version: 1,
                keys: vec![TrustedKey {
                    id: "test-release-key".into(),
                    public_key_hex: hex::encode(key.public_key().as_ref()),
                    revoked: false,
                    minimum_sequence: Release::current().sequence,
                }],
            },
        )
        .unwrap();
        let manager = Manager::with_paths(
            dir,
            boot,
            trust,
            Release::current(),
            false,
            PathBuf::from("/never-used"),
        )
        .unwrap();
        for slot in ["a", "b"] {
            let p = manager.boot.join("slots").join(slot);
            ensure_private(&p).unwrap();
            storage::atomic_bytes(&p.join("vmlinuz"), format!("old-{slot}").as_bytes()).unwrap();
        }
        Fixture {
            _temp: temp,
            manager,
            key,
        }
    }
    fn cpio_record(name: &str, data: &[u8], mode: u32) -> Vec<u8> {
        let fields = [
            1,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ];
        let mut out = b"070701".to_vec();
        for field in fields {
            out.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }
    fn pinned_initramfs(digest: &str) -> Vec<u8> {
        let mut raw = cpio_record(
            "etc/aegis/rootfs.sha256",
            format!("{digest}\n").as_bytes(),
            0o100600,
        );
        raw.extend(cpio_record("TRAILER!!!", &[], 0));
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&raw).unwrap();
        encoder.finish().unwrap()
    }
    #[test]
    fn immutable_root_binding_rejects_mismatch_duplicate_pin_and_symlink() {
        let digest = storage::digest(b"root");
        let mut raw = cpio_record("etc/aegis/rootfs.sha256", digest.as_bytes(), 0o100600);
        raw.extend(cpio_record("TRAILER!!!", &[], 0));
        verify_root_pin(&raw, &digest).unwrap();
        assert!(verify_root_pin(&raw, &storage::digest(b"other")).is_err());
        let mut bad = cpio_record("etc/aegis/rootfs.sha256", digest.as_bytes(), 0o120777);
        bad.extend(cpio_record("TRAILER!!!", &[], 0));
        assert!(verify_root_pin(&bad, &digest).is_err());
        let mut duplicate = cpio_record("etc/aegis/rootfs.sha256", digest.as_bytes(), 0o100600);
        duplicate.extend(raw);
        assert!(verify_root_pin(&duplicate, &digest).is_err());
    }
    fn manifest() -> (Manifest, Vec<Vec<u8>>) {
        let root = b"test-squashfs-content".to_vec();
        let parts = vec![
            b"test-kernel-content".to_vec(),
            pinned_initramfs(&storage::digest(&root)),
            root,
        ];
        let mut release = Release::current();
        release.sequence += 1;
        release.version = format!("{}-test.1", crate::VERSION);
        (
            Manifest {
                schema_version: 1,
                key_id: "test-release-key".into(),
                release,
                minimum_source_sequence: Release::current().sequence,
                payloads: vec![
                    Payload {
                        name: "vmlinuz".into(),
                        bytes: parts[0].len() as u64,
                        sha256: storage::digest(&parts[0]),
                    },
                    Payload {
                        name: "initramfs.gz".into(),
                        bytes: parts[1].len() as u64,
                        sha256: storage::digest(&parts[1]),
                    },
                    Payload {
                        name: "rootfs.squashfs".into(),
                        bytes: parts[2].len() as u64,
                        sha256: storage::digest(&parts[2]),
                    },
                ],
            },
            parts,
        )
    }
    fn bundle(f: &Fixture, m: &Manifest, parts: &[Vec<u8>]) -> Vec<u8> {
        let raw = serde_json::to_vec(m).unwrap();
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        out.extend_from_slice(&raw);
        out.extend_from_slice(f.key.sign(&raw).as_ref());
        for p in parts {
            out.extend_from_slice(p);
        }
        out
    }
    fn upload(f: &Fixture, data: &[u8]) -> String {
        let v = f.manager.store_download(data).unwrap();
        v["id"].as_str().unwrap().to_owned()
    }
    fn staged(f: &Fixture) -> Value {
        let (m, p) = manifest();
        let id = upload(f, &bundle(f, &m, &p));
        f.manager.stage(&id, 1).unwrap()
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
    fn boot(f: &Fixture, slot: &str) {
        storage::atomic_bytes(&f.manager.directory.join("lab-slot"), slot.as_bytes()).unwrap();
        storage::atomic_bytes(&f.manager.directory.join("lab-boot-id"), b"next-boot").unwrap();
    }
    #[test]
    fn signed_stage_activate_and_confirm_after_candidate_boot() {
        let f = fixture();
        let v = staged(&f);
        assert_eq!(v["pending"]["target"], "b");
        assert_eq!(
            fs::read(f.manager.boot.join("slots/a/vmlinuz")).unwrap(),
            b"old-a"
        );
        let id = v["pending"]["id"].as_str().unwrap();
        let v = f
            .manager
            .activate(id, v["generation"].as_u64().unwrap())
            .unwrap();
        assert!(v["requires_reboot"].as_bool().unwrap());
        assert!(f
            .manager
            .confirm(id, v["generation"].as_u64().unwrap(), good())
            .is_err());
        boot(&f, "b");
        let v = f
            .manager
            .confirm(id, v["generation"].as_u64().unwrap(), good())
            .unwrap();
        assert_eq!(v["last_result"]["phase"], "confirmed");
        assert!(v["pending"].is_null());
    }
    #[test]
    fn committed_boot_confirmation_survives_a_missing_journal_write() {
        let f = fixture();
        let v = staged(&f);
        let id = v["pending"]["id"].as_str().unwrap();
        f.manager
            .activate(id, v["generation"].as_u64().unwrap())
            .unwrap();
        boot(&f, "b");
        let mut state = f.manager.load().unwrap();
        state.pending.as_mut().unwrap().phase = Phase::Confirming;
        f.manager.save(&mut state).unwrap();
        f.manager.boot_control("confirm", Some(Slot::B)).unwrap();
        let mut failed = good();
        failed.management = false;
        let recovered = f.manager.reconcile(failed).unwrap();
        assert_eq!(recovered["last_result"]["phase"], "confirmed");
        assert!(recovered["pending"].is_null());
        assert_eq!(recovered["requires_reboot"], false);
        assert_eq!(f.manager.confirmed_slot().unwrap(), Slot::B);
    }
    #[test]
    fn confirmation_intent_without_selector_commit_still_requires_health() {
        let f = fixture();
        let v = staged(&f);
        let id = v["pending"]["id"].as_str().unwrap();
        f.manager
            .activate(id, v["generation"].as_u64().unwrap())
            .unwrap();
        boot(&f, "b");
        let mut state = f.manager.load().unwrap();
        state.pending.as_mut().unwrap().phase = Phase::Confirming;
        f.manager.save(&mut state).unwrap();
        let mut failed = good();
        failed.management = false;
        let observed = f.manager.reconcile(failed).unwrap();
        assert_eq!(observed["pending"]["phase"], "booted");
        assert_eq!(f.manager.confirmed_slot().unwrap(), Slot::A);
    }
    #[test]
    fn manifest_signature_tampering_changes_no_slot() {
        let f = fixture();
        let (mut m, p) = manifest();
        let mut data = bundle(&f, &m, &p);
        m.release.version = format!("{}-test.2", crate::VERSION);
        let raw = serde_json::to_vec(&m).unwrap();
        data[14..14 + raw.len()].copy_from_slice(&raw);
        let id = upload(&f, &data);
        assert!(f.manager.stage(&id, 1).is_err());
        assert_eq!(
            fs::read(f.manager.boot.join("slots/b/vmlinuz")).unwrap(),
            b"old-b"
        );
    }
    #[test]
    fn payload_tampering_is_rejected_before_any_write() {
        let f = fixture();
        let (m, p) = manifest();
        let mut data = bundle(&f, &m, &p);
        *data.last_mut().unwrap() ^= 1;
        let id = upload(&f, &data);
        assert!(f.manager.stage(&id, 1).is_err());
        assert_eq!(f.manager.status().unwrap()["generation"], 1);
        assert_eq!(
            fs::read(f.manager.boot.join("slots/b/vmlinuz")).unwrap(),
            b"old-b"
        );
    }
    #[test]
    fn truncated_or_trailing_bundle_is_rejected() {
        for trailing in [false, true] {
            let f = fixture();
            let (m, p) = manifest();
            let mut data = bundle(&f, &m, &p);
            if trailing {
                data.push(0);
            } else {
                data.pop();
            }
            let id = upload(&f, &data);
            assert!(f.manager.stage(&id, 1).is_err());
        }
    }
    #[test]
    fn unknown_or_revoked_key_is_rejected() {
        for revoked in [false, true] {
            let f = fixture();
            let (mut m, p) = manifest();
            if revoked {
                let mut trust = f.manager.read_trust().unwrap();
                trust.keys[0].revoked = true;
                storage::atomic_json(&f.manager.trust, &trust).unwrap();
            } else {
                m.key_id = "unknown".into();
            }
            let id = upload(&f, &bundle(&f, &m, &p));
            assert!(f.manager.stage(&id, 1).is_err());
        }
    }
    #[test]
    fn incompatible_state_schema_and_target_are_rejected() {
        for change in [0, 1, 2] {
            let f = fixture();
            let (mut m, p) = manifest();
            match change {
                0 => m.release.state_schema = 5,
                1 => m.release.compatibility = "another-router".into(),
                _ => m.minimum_source_sequence = 999,
            };
            let id = upload(&f, &bundle(&f, &m, &p));
            assert!(f.manager.stage(&id, 1).is_err());
        }
    }
    #[test]
    fn rollback_sequences_are_rejected_even_after_cancel() {
        let f = fixture();
        let v = staged(&f);
        let v = f
            .manager
            .cancel(
                v["pending"]["id"].as_str().unwrap(),
                v["generation"].as_u64().unwrap(),
            )
            .unwrap();
        let (m, p) = manifest();
        let id = upload(&f, &bundle(&f, &m, &p));
        assert!(f
            .manager
            .stage(&id, v["generation"].as_u64().unwrap())
            .is_err());
    }
    #[test]
    fn forbidden_payload_names_and_duplicates_are_rejected() {
        for name in ["../../etc/shadow", "/etc/shadow", "initramfs.gz"] {
            let f = fixture();
            let (mut m, p) = manifest();
            m.payloads[0].name = name.into();
            let id = upload(&f, &bundle(&f, &m, &p));
            assert!(f.manager.stage(&id, 1).is_err());
        }
    }
    #[test]
    fn upload_is_bounded_offset_checked_and_idempotent() {
        let f = fixture();
        assert!(f.manager.begin_upload(0).is_err());
        assert!(f.manager.begin_upload(MAX_UPLOAD + 1).is_err());
        let v = f.manager.begin_upload(6).unwrap();
        let id = v["id"].as_str().unwrap();
        assert!(f.manager.append_upload(id, 1, b"abc").is_err());
        assert_eq!(f.manager.append_upload(id, 0, b"abc").unwrap()["offset"], 3);
        assert_eq!(f.manager.append_upload(id, 0, b"abc").unwrap()["offset"], 3);
        assert!(f.manager.append_upload(id, 0, b"xyz").is_err());
        assert!(f.manager.append_upload(id, 3, b"toolong").is_err());
        f.manager.append_upload(id, 3, b"def").unwrap();
        assert_eq!(f.manager.read_upload(id, 6).unwrap(), b"abcdef");
        assert!(f.manager.read_upload(id, 5).is_err());
        assert!(f.manager.begin_upload(1).is_ok());
        assert!(f.manager.begin_upload(1).is_err());
    }
    #[test]
    fn upload_paths_and_symlinks_are_rejected() {
        let f = fixture();
        assert!(f.manager.append_upload("../state", 0, b"x").is_err());
        let v = f.manager.begin_upload(1).unwrap();
        let id = v["id"].as_str().unwrap();
        let p = f.manager.directory.join("inbox").join(format!("{id}.bin"));
        fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(f.manager.trust.clone(), p).unwrap();
        assert!(f.manager.append_upload(id, 0, b"x").is_err());
    }
    #[test]
    fn generations_prevent_stale_activation() {
        let f = fixture();
        let v = staged(&f);
        let id = v["pending"]["id"].as_str().unwrap();
        assert!(f.manager.activate(id, 1).is_err());
        assert_eq!(f.manager.status().unwrap()["pending"]["phase"], "staged");
    }
    #[test]
    fn staged_bytes_are_reverified_before_boot_selection() {
        let f = fixture();
        let v = staged(&f);
        storage::atomic_bytes(&f.manager.boot.join("slots/b/vmlinuz"), b"modified").unwrap();
        assert!(f
            .manager
            .activate(
                v["pending"]["id"].as_str().unwrap(),
                v["generation"].as_u64().unwrap()
            )
            .is_err());
        assert!(!f.manager.directory.join("lab-boot-control.json").exists());
    }
    #[test]
    fn failed_candidate_boot_records_rollback() {
        let f = fixture();
        let v = staged(&f);
        f.manager
            .activate(
                v["pending"]["id"].as_str().unwrap(),
                v["generation"].as_u64().unwrap(),
            )
            .unwrap();
        boot(&f, "a");
        let v = f.manager.reconcile(BootHealth::default()).unwrap();
        assert_eq!(v["last_result"]["phase"], "rolled_back");
        assert!(v["pending"].is_null());
    }
    #[test]
    fn missing_health_never_confirms_candidate() {
        let f = fixture();
        let v = staged(&f);
        let v = f
            .manager
            .activate(
                v["pending"]["id"].as_str().unwrap(),
                v["generation"].as_u64().unwrap(),
            )
            .unwrap();
        boot(&f, "b");
        assert!(f
            .manager
            .confirm(
                v["pending"]["id"].as_str().unwrap(),
                v["generation"].as_u64().unwrap(),
                BootHealth::default()
            )
            .is_err());
        let v = f.manager.reconcile(BootHealth::default()).unwrap();
        assert_eq!(v["pending"]["phase"], "booted");
        let mut state = f.manager.load().unwrap();
        state.pending.as_mut().unwrap().candidate_deadline_uptime = Some(0);
        f.manager.save(&mut state).unwrap();
        let v = f.manager.reconcile(BootHealth::default()).unwrap();
        assert_eq!(v["pending"]["phase"], "rollback_required");
        assert_eq!(v["requires_reboot"], true);
    }
    #[test]
    fn download_is_bounded_and_lossless() {
        let f = fixture();
        let data = vec![42; MAX_CHUNK + 123];
        let v = f.manager.store_download(&data).unwrap();
        let id = v["id"].as_str().unwrap();
        let one = f.manager.download_chunk(id, 0).unwrap();
        assert_eq!(
            hex::decode(one["data_hex"].as_str().unwrap())
                .unwrap()
                .len(),
            MAX_CHUNK
        );
        let two = f.manager.download_chunk(id, MAX_CHUNK as u64).unwrap();
        assert_eq!(
            hex::decode(two["data_hex"].as_str().unwrap()).unwrap(),
            vec![42; 123]
        );
        assert_eq!(two["complete"], true);
        assert!(f.manager.download_chunk(id, data.len() as u64 + 1).is_err());
        f.manager.delete_upload(id).unwrap();
        assert!(f.manager.download_chunk(id, 0).is_err());
    }
    #[test]
    fn newer_factory_image_advances_the_sequence_floor() {
        let f = fixture();
        let mut state = f.manager.load().unwrap();
        f.manager.save(&mut state).unwrap();
        let mut newer = f.manager.clone();
        let newer_sequence = newer.installed.sequence + 1;
        newer.installed.sequence = newer_sequence;
        newer.installed.version = format!("{}-newer-fixture", crate::VERSION);
        assert_eq!(newer.status().unwrap()["sequence_floor"], newer_sequence);
        assert_eq!(
            newer.status().unwrap()["installed"]["sequence"],
            newer_sequence
        );
    }
    #[test]
    fn candidate_integrity_failure_requests_recovery() {
        let f = fixture();
        let v = staged(&f);
        f.manager
            .activate(
                v["pending"]["id"].as_str().unwrap(),
                v["generation"].as_u64().unwrap(),
            )
            .unwrap();
        boot(&f, "b");
        storage::atomic_bytes(&f.manager.boot.join("slots/b/vmlinuz"), b"corrupt").unwrap();
        if uptime() >= 15 {
            let v = f.manager.reconcile(good()).unwrap();
            assert_eq!(v["pending"]["phase"], "rollback_required");
            assert_eq!(v["requires_reboot"], true);
        }
    }
    #[test]
    fn untracked_slot_cannot_overwrite_confirmed_image() {
        let f = fixture();
        boot(&f, "b");
        let (m, p) = manifest();
        let id = upload(&f, &bundle(&f, &m, &p));
        assert!(f.manager.stage(&id, 1).is_err());
        assert_eq!(
            fs::read(f.manager.boot.join("slots/a/vmlinuz")).unwrap(),
            b"old-a"
        );
    }
    #[test]
    fn interrupted_staging_cleanup_preserves_confirmed_and_unrelated_paths() {
        let f = fixture();
        let slots = f.manager.boot.join("slots");
        for prefix in [".stage-", ".old-"] {
            let directory = slots.join(format!("{prefix}{}", "a".repeat(32)));
            ensure_private(&directory).unwrap();
            storage::atomic_bytes(&directory.join("vmlinuz"), b"unreferenced partial image")
                .unwrap();
        }
        let unrelated = slots.join(".stage-operator-notes");
        ensure_private(&unrelated).unwrap();
        storage::atomic_bytes(&unrelated.join("keep"), b"not generated by the manager").unwrap();
        let value = staged(&f);
        assert_eq!(value["pending"]["target"], "b");
        assert_eq!(fs::read(slots.join("a/vmlinuz")).unwrap(), b"old-a");
        assert_eq!(f.manager.confirmed_slot().unwrap(), Slot::A);
        assert!(unrelated.join("keep").exists());
        for prefix in [".stage-", ".old-"] {
            assert!(!slots.join(format!("{prefix}{}", "a".repeat(32))).exists());
        }
    }
    #[test]
    fn staging_cleanup_rejects_symlinks_and_unsafe_ownership_without_deletion() {
        let f = fixture();
        let slots = f.manager.boot.join("slots");
        let orphan = slots.join(format!(".stage-{}", "a".repeat(32)));
        ensure_private(&orphan).unwrap();
        let keep = orphan.join("vmlinuz");
        storage::atomic_bytes(&keep, b"retained until safe cleanup").unwrap();
        let (m, parts) = manifest();
        let id = upload(&f, &bundle(&f, &m, &parts));
        let unsafe_directory = slots.join(format!(".old-{}", "b".repeat(32)));
        std::os::unix::fs::symlink(slots.join("a"), &unsafe_directory).unwrap();
        assert!(f.manager.stage(&id, 1).is_err());
        assert!(keep.exists());
        assert_eq!(fs::read(slots.join("a/vmlinuz")).unwrap(), b"old-a");
        fs::remove_file(&unsafe_directory).unwrap();
        ensure_private(&unsafe_directory).unwrap();
        fs::set_permissions(&unsafe_directory, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(f.manager.stage(&id, 1).is_err());
        assert!(keep.exists());
        assert!(unsafe_directory.exists());
        assert_eq!(fs::read(slots.join("b/vmlinuz")).unwrap(), b"old-b");
    }
}
