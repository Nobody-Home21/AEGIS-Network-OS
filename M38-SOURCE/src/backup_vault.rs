//! Persistent encrypted configuration-backup catalog.
//!
//! Stored *outside* the controller directory, because a crash-safe restore
//! atomically exchanges that directory. No plaintext or passphrase is stored;
//! callers still need the independent passphrase to inspect/restore a backup.
//! All names are fixed SHA-256 digests, not browser-supplied paths.
use crate::{backup, runtime, storage};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, path::{Path, PathBuf}};

pub const MAX_RETAINED: usize = 8;
const MIN_FREE_AFTER_SAVE: u64 = 512 * 1024 * 1024;
const MAX_CATALOG: u64 = 8 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    schema: u32,
    sha256: String,
    bytes: u64,
    created_at: u64,
}
fn valid_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn root(controller: &Path, live: bool) -> Result<PathBuf> {
    // The parent of the live controller is the persistent AEGIS state volume.
    // In a lab, this remains only inside that lab's private state parent.
    let parent = controller.parent().context("controller has no state parent")?;
    if live {
        ensure!(controller == Path::new("/var/lib/aegis/controller"),
            "backup vault requires the dedicated appliance state directory");
        let installation = crate::appliance_status::snapshot(true, controller);
        ensure!(installation["state"]["persistent"] == true,
            "persistent installation is not verified; download the encrypted backup instead");
    }
    let base = parent.join("backup-vault");
    storage::private_dir(&base)?;
    // A new vault must never accidentally follow a substitute symlink.
    Ok(base)
}
fn entry_path(base: &Path, id: &str) -> PathBuf { base.join(format!("{id}.json")) }
fn blob_path(base: &Path, id: &str) -> PathBuf { base.join(format!("{id}.aegisbak")) }
fn inspect(base: &Path, id: &str) -> Result<Entry> {
    ensure!(valid_id(id), "invalid backup identity");
    let e: Entry = serde_json::from_slice(&crate::updates::read_regular(&entry_path(base, id), MAX_CATALOG)?)?;
    ensure!(e.schema == 1 && e.sha256 == id && e.bytes >= backup::MAGIC.len() as u64
        && e.bytes <= backup::MAX_BACKUP_BYTES, "invalid backup catalog entry");
    let metadata = fs::symlink_metadata(blob_path(base, id))?;
    ensure!(metadata.file_type().is_file() && !metadata.file_type().is_symlink()
        && metadata.len() == e.bytes, "encrypted backup file is missing or changed");
    Ok(e)
}
fn catalog(base: &Path) -> Result<Vec<Entry>> {
    let mut result = Vec::new();
    let mut seen = 0;
    for dir_entry in fs::read_dir(base)? {
        let d = dir_entry?;
        seen += 1;
        ensure!(seen <= MAX_RETAINED * 2 + 8, "backup vault has unexpected files");
        let name = d.file_name().into_string().map_err(|_| anyhow::anyhow!("non-UTF8 vault entry"))?;
        if let Some(id) = name.strip_suffix(".json") {
            result.push(inspect(base, id)?);
        } else if let Some(id) = name.strip_suffix(".aegisbak") {
            ensure!(valid_id(id), "unrecognized encrypted backup name");
            ensure!(entry_path(base, id).exists(), "orphaned encrypted backup needs manual recovery");
        } else {
            bail!("unknown file in private backup vault");
        }
    }
    ensure!(result.len() <= MAX_RETAINED, "backup retention limit exceeded");
    result.sort_by_key(|e| std::cmp::Reverse(e.created_at));
    Ok(result)
}
fn view(entries: &[Entry]) -> Value {
    json!({"schema":1,"retained":entries.len(),"limit":MAX_RETAINED,"entries":entries})
}
pub fn list(controller: &Path, live: bool) -> Result<Value> {
    let base = root(controller, live)?;
    Ok(view(&catalog(&base)?))
}
pub fn save(controller: &Path, live: bool, bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() as u64 <= backup::MAX_BACKUP_BYTES
        && bytes.starts_with(backup::MAGIC), "not a bounded encrypted AEGIS backup");
    let base = root(controller, live)?;
    let old = catalog(&base)?;
    ensure!(old.len() < MAX_RETAINED, "backup vault retention limit reached; explicitly remove an old backup");
    crate::updates::require_space(&base, bytes.len() as u64 + MIN_FREE_AFTER_SAVE)?;
    let id = storage::digest(bytes);
    ensure!(!entry_path(&base, &id).exists() && !blob_path(&base, &id).exists(),
        "identical backup already stored");
    let e = Entry {schema:1, sha256:id.clone(), bytes:bytes.len() as u64, created_at:runtime::now()};
    // Blob committed first; metadata last. An interrupted write is not listed
    // as a completed backup and cannot overwrite a different backup.
    storage::atomic_bytes(&blob_path(&base, &id), bytes)?;
    if let Err(error) = storage::atomic_json(&entry_path(&base, &id), &e) {
        let _ = fs::remove_file(blob_path(&base, &id));
        return Err(error);
    }
    Ok(json!({"stored":true,"sha256":id,"bytes":e.bytes,"created_at":e.created_at}))
}
pub fn read(controller: &Path, live: bool, id: &str) -> Result<Vec<u8>> {
    let base = root(controller, live)?;
    let e = inspect(&base, id)?;
    let bytes = crate::updates::read_regular(&blob_path(&base, id), backup::MAX_BACKUP_BYTES)?;
    ensure!(bytes.len() as u64 == e.bytes && bytes.starts_with(backup::MAGIC)
        && storage::digest(&bytes) == e.sha256, "encrypted backup integrity check failed");
    Ok(bytes)
}
pub fn remove(controller: &Path, live: bool, id: &str) -> Result<()> {
    let base = root(controller, live)?;
    inspect(&base, id)?;
    // Remove the metadata first; a crash cannot leave a completed catalog item
    // pointing to a partial or absent encrypted archive.
    fs::remove_file(entry_path(&base, id))?;
    fs::remove_file(blob_path(&base, id))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_ids_do_not_accept_paths_or_case_folding() {
        assert!(valid_id(&"a".repeat(64)));
        let upper = "B".repeat(64);
        for bad in ["../etc/passwd", upper.as_str(), "a/b", "0123"] {
            assert!(!valid_id(bad));
        }
    }
    #[test]
    fn encrypted_catalog_roundtrip_removes_exact_identity_only() {
        let tmp = tempfile::tempdir().unwrap();
        let controller = tmp.path().join("controller");
        storage::private_dir(&controller).unwrap();
        let mut opaque = backup::MAGIC.to_vec();
        opaque.extend_from_slice(b"synthetic encrypted fixture; the route itself only accepts real export results");
        let stored = save(&controller, false, &opaque).unwrap();
        let id = stored["sha256"].as_str().unwrap();
        assert_eq!(list(&controller, false).unwrap()["retained"], 1);
        assert_eq!(read(&controller, false, id).unwrap(), opaque);
        assert!(read(&controller, false, &"b".repeat(64)).is_err());
        remove(&controller, false, id).unwrap();
        assert_eq!(list(&controller, false).unwrap()["retained"], 0);
        assert!(read(&controller, false, id).is_err());
    }
    #[test]
    fn corrupted_catalog_and_symlinked_backup_are_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let controller = tmp.path().join("controller");
        storage::private_dir(&controller).unwrap();
        let mut opaque = backup::MAGIC.to_vec();
        opaque.extend_from_slice(b"synthetic encrypted test fixture");
        let stored = save(&controller, false, &opaque).unwrap();
        let id = stored["sha256"].as_str().unwrap();
        let base = tmp.path().join("backup-vault");
        let blob = blob_path(&base, id);
        fs::remove_file(&blob).unwrap();
        #[cfg(unix)] {
            std::os::unix::fs::symlink("/etc/passwd", &blob).unwrap();
            assert!(read(&controller, false, id).is_err());
            fs::remove_file(&blob).unwrap();
        }
        storage::atomic_bytes(&blob, &opaque).unwrap();
        let meta = entry_path(&base, id);
        storage::atomic_bytes(&meta, b"{bad json").unwrap();
        assert!(list(&controller, false).is_err());
    }
    #[test]
    fn incomplete_or_orphan_catalog_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("controller");
        storage::private_dir(&root).unwrap();
        let b = temp.path().join("backup-vault");
        storage::private_dir(&b).unwrap();
        let id = "a".repeat(64);
        storage::atomic_bytes(&blob_path(&b, &id), backup::MAGIC).unwrap();
        assert!(list(&root, false).is_err());
        assert!(read(&root, false, &id).is_err());
    }
}
