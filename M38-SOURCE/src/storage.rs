//! Crash-safe bounded state and an append-only, hash-linked operational audit.
//! The chain detects accidental alteration; external anchoring is required against
//! an attacker who already controls this directory and can rewrite the entire chain.
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub const MAX_STATE: u64 = 8 * 1024 * 1024;

/// Owns a successfully acquired flock. Linux fork/dup descriptors refer to the
/// same lock, including during the interval before a child execs or exits.
#[derive(Debug)]
pub(crate) struct ExclusiveLock {
    file: File,
    owner_pid: u32,
}

impl ExclusiveLock {
    pub(crate) fn from_locked(file: File) -> Self {
        Self { file, owner_pid: std::process::id() }
    }
}

impl Drop for ExclusiveLock {
    fn drop(&mut self) {
        // Release at the end of the owner's transaction even if a child still
        // holds a descriptor. Closing the file is the fallback on other errors.
        if std::process::id() != self.owner_pid {
            return;
        }
        loop {
            match fs2::FileExt::unlock(&self.file) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                _ => break,
            }
        }
    }
}

pub fn private_dir(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!("state directory must not be a symlink");
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > max {
        bail!("file is not regular or exceeds limit: {}", path.display());
    }
    let mut result = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut result)?;
    if result.len() as u64 > max {
        bail!("file exceeds size limit");
    }
    Ok(result)
}

pub fn private_file(path: &Path, create_new: bool) -> Result<File> {
    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!("refusing symlink {}", path.display());
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    if create_new {
        opts.create_new(true);
    } else {
        opts.create(true).append(true);
    }
    #[cfg(unix)]
    opts.mode(0o600);
    Ok(opts.open(path)?)
}

pub fn atomic_bytes(path: &Path, contents: &[u8]) -> Result<()> {
    atomic_write(path, |file| { file.write_all(contents)?; Ok(()) })
}
pub(crate) fn atomic_write(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let parent = path.parent().context("path has no parent")?;
    let temp = parent.join(format!(
        ".write-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let outcome = (|| -> Result<()> {
        let mut f = private_file(&temp, true)?;
        write(&mut f)?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if temp.exists() {
        let _ = fs::remove_file(temp);
    }
    outcome
}

pub fn atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut data = serde_json::to_vec_pretty(value)?;
    data.push(b'\n');
    if data.len() as u64 > MAX_STATE {
        bail!("state exceeds {} bytes", MAX_STATE);
    }
    atomic_bytes(path, &data)
}

pub fn digest(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub struct Audit {
    path: PathBuf,
    previous_hash: String,
    sequence: u64,
}

impl Audit {
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("audit.jsonl");
        let mut audit = Self {
            path,
            previous_hash: "0".repeat(64),
            sequence: 0,
        };
        if audit.path.exists() {
            let data = read_bounded(&audit.path, 16 * 1024 * 1024)?;
            for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                let v: Value = serde_json::from_slice(line).context(
                    "audit record is corrupt; preserve evidence and repair before starting",
                )?;
                let payload = v.get("record").context("missing audit record")?;
                let encoded = serde_json::to_vec(payload)?;
                let hash = digest(&encoded);
                if v["hash"].as_str() != Some(&hash)
                    || payload["previous_hash"].as_str() != Some(&audit.previous_hash)
                    || payload["sequence"].as_u64() != Some(audit.sequence + 1)
                {
                    bail!("audit chain verification failed");
                }
                audit.previous_hash = hash;
                audit.sequence += 1;
            }
        }
        Ok(audit)
    }

    pub fn append(&mut self, timestamp: u64, event: &str, details: Value) -> Result<()> {
        // Bounded audit rotation retains the last chain in audit.previous.jsonl.
        // Export to a remote collector for durable long-term audit retention.
        if fs::metadata(&self.path)
            .map(|m| m.len() > 8 * 1024 * 1024)
            .unwrap_or(false)
        {
            let archive = self.path.with_file_name("audit.previous.jsonl");
            fs::rename(&self.path, archive)?;
            self.previous_hash = "0".repeat(64);
            self.sequence = 0;
        }
        let record = json!({"sequence":self.sequence+1,"timestamp":timestamp,"previous_hash":self.previous_hash,"event":event,"details":details});
        let hash = digest(&serde_json::to_vec(&record)?);
        let mut line = serde_json::to_vec(&json!({"record":record,"hash":hash}))?;
        line.push(b'\n');
        let mut f = private_file(&self.path, false)?;
        f.write_all(&line)?;
        f.sync_data()?;
        self.previous_hash = hash;
        self.sequence += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn last_owner_releases_lock_with_a_duplicate_descriptor_open() {
        use std::{io::ErrorKind, sync::Arc};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("writer.lock");
        let file = private_file(&path, false).unwrap();
        fs2::FileExt::try_lock_exclusive(&file).unwrap();
        let duplicate = file.try_clone().unwrap();
        let owner = Arc::new(ExclusiveLock::from_locked(file));
        let last_owner = Arc::clone(&owner);
        let next = private_file(&path, false).unwrap();

        drop(owner);
        let conflict = fs2::FileExt::try_lock_exclusive(&next).unwrap_err();
        assert_eq!(conflict.kind(), ErrorKind::WouldBlock);

        drop(last_owner);
        fs2::FileExt::try_lock_exclusive(&next).unwrap();
        drop(duplicate);
        let contender = private_file(&path, false).unwrap();
        let conflict = fs2::FileExt::try_lock_exclusive(&contender).unwrap_err();
        assert_eq!(conflict.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn atomic_state_and_chain_tampering() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.json");
        atomic_json(&p, &json!({"value":1})).unwrap();
        atomic_json(&p, &json!({"value":2})).unwrap();
        assert!(String::from_utf8(read_bounded(&p, 100).unwrap())
            .unwrap()
            .contains('2'));
        let mut a = Audit::open(d.path()).unwrap();
        a.append(1, "start", json!({})).unwrap();
        a.append(2, "change", json!({"allowed":false})).unwrap();
        assert!(Audit::open(d.path()).is_ok());
        let ap = d.path().join("audit.jsonl");
        let s = fs::read_to_string(&ap).unwrap().replace("change", "tamper");
        fs::write(&ap, s).unwrap();
        assert!(Audit::open(d.path()).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn rejects_symlink_reads() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("link");
        std::os::unix::fs::symlink("/etc/passwd", &p).unwrap();
        assert!(read_bounded(&p, 1024 * 1024).is_err());
    }
}
