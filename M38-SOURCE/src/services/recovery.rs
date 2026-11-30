//! A core-service restart replaces the actuator, so its recovery allowance must
//! survive process replacement. Reservations are durable before a restart is
//! requested, and use boot time rather than the adjustable wall clock.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const FILE_NAME: &str = "core-service-recovery.json";
const LOCK_NAME: &str = "core-service-recovery.lock";
const WINDOW_SECONDS: u64 = 300;
const MAX_ATTEMPTS: usize = 3;
const MAX_BYTES: u64 = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    schema_version: u8,
    boot_id: String,
    attempts: Vec<u64>,
}

fn valid_boot(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

fn private_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        bail!("unsafe core recovery directory");
    }
    Ok(())
}

fn private_file(file: &File, path: &Path) -> Result<fs::Metadata> {
    let metadata = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || !named.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
        || metadata.len() > MAX_BYTES
        || (metadata.dev(), metadata.ino()) != (named.dev(), named.ino())
    {
        bail!("unsafe core recovery record");
    }
    Ok(metadata)
}

fn reserve_at(directory: &Path, boot: &str, at: u64) -> Result<Option<usize>> {
    if !valid_boot(boot) {
        bail!("invalid core recovery boot identity");
    }
    private_directory(directory)?;
    let lock_path = directory.join(LOCK_NAME);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&lock_path)?;
    if private_file(&lock, &lock_path)?.len() != 0 {
        bail!("invalid core recovery lock");
    }
    fs2::FileExt::try_lock_exclusive(&lock).context("core recovery is already being recorded")?;
    let path = directory.join(FILE_NAME);
    let mut ledger = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => {
            let before = private_file(&file, &path)?;
            let mut bytes = Vec::new();
            (&file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
            let after = private_file(&file, &path)?;
            if bytes.len() as u64 > MAX_BYTES
                || (before.len(), before.mtime(), before.mtime_nsec())
                    != (after.len(), after.mtime(), after.mtime_nsec())
            {
                bail!("core recovery record changed during observation");
            }
            serde_json::from_slice::<Ledger>(&bytes).context("invalid core recovery ledger")?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ledger {
            schema_version: 1,
            boot_id: boot.into(),
            attempts: Vec::new(),
        },
        Err(error) => return Err(error.into()),
    };
    if ledger.schema_version != 1
        || !valid_boot(&ledger.boot_id)
        || ledger.attempts.len() > MAX_ATTEMPTS
        || ledger.attempts.windows(2).any(|pair| pair[0] > pair[1])
    {
        bail!("invalid core recovery ledger contents");
    }
    if ledger.boot_id != boot {
        ledger.boot_id = boot.into();
        ledger.attempts.clear();
    } else if ledger.attempts.iter().any(|attempt| *attempt > at) {
        bail!("core recovery clock moved backwards");
    }
    ledger
        .attempts
        .retain(|attempt| at - attempt < WINDOW_SECONDS);
    if ledger.attempts.len() == MAX_ATTEMPTS {
        return Ok(None);
    }
    ledger.attempts.push(at);
    private_directory(directory)?;
    crate::storage::atomic_json(&path, &ledger)?;
    Ok(Some(ledger.attempts.len()))
}

pub(crate) fn reserve_core_recovery(directory: &Path) -> Result<Option<usize>> {
    let bytes = super::read_regular(Path::new("/proc/sys/kernel/random/boot_id"), 64)?;
    let boot = std::str::from_utf8(&bytes)?.trim();
    let mut clock = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut clock) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if clock.tv_sec < 0 || !(0..1_000_000_000).contains(&clock.tv_nsec) {
        bail!("invalid core recovery boot clock");
    }
    reserve_at(directory, boot, clock.tv_sec as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    const BOOT_A: &str = "fbe7d159-b3d1-4bc1-8ae0-10fce5802fce";
    const BOOT_B: &str = "a137e21c-138a-497f-82cf-c72f368dfd11";

    fn private_fixture() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[test]
    fn core_budget_survives_actual_process_restarts() {
        const FIXTURE: &str = "AEGIS_CORE_RECOVERY_RESTART_TEST_DIRECTORY";
        if let Ok(path) = std::env::var(FIXTURE) {
            let expected: usize = std::env::var("AEGIS_CORE_RECOVERY_RESTART_EXPECTED")
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(
                reserve_at(Path::new(&path), BOOT_A, 100)
                    .unwrap()
                    .unwrap_or(0),
                expected
            );
            return;
        }
        let directory = private_fixture();
        for expected in [1, 2, 3, 0] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "services::recovery::tests::core_budget_survives_actual_process_restarts",
                    "--test-threads=1",
                ])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env(FIXTURE, directory.path())
                .env("AEGIS_CORE_RECOVERY_RESTART_EXPECTED", expected.to_string())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(
                        status.success(),
                        "isolated recovery-reservation child failed"
                    );
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    let _ = child.wait();
                    panic!("isolated recovery-reservation child exceeded deadline");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        assert_eq!(reserve_at(directory.path(), BOOT_A, 399).unwrap(), None);
        assert_eq!(reserve_at(directory.path(), BOOT_A, 400).unwrap(), Some(1));
        assert_eq!(reserve_at(directory.path(), BOOT_B, 1).unwrap(), Some(1));
    }

    #[test]
    fn corrupt_or_unsafe_ledger_never_resets_recovery_allowance() {
        let directory = private_fixture();
        let path = directory.path().join(FILE_NAME);
        for bytes in [
            b"not-json".to_vec(),
            serde_json::to_vec(
                &serde_json::json!({"schema_version":2,"boot_id":BOOT_A,"attempts":[]}),
            )
            .unwrap(),
            serde_json::to_vec(
                &serde_json::json!({"schema_version":1,"boot_id":"unknown","attempts":[]}),
            )
            .unwrap(),
            serde_json::to_vec(
                &serde_json::json!({"schema_version":1,"boot_id":BOOT_A,"attempts":[99,98]}),
            )
            .unwrap(),
            serde_json::to_vec(
                &serde_json::json!({"schema_version":1,"boot_id":BOOT_A,"attempts":[101]}),
            )
            .unwrap(),
            serde_json::to_vec(
                &serde_json::json!({"schema_version":1,"boot_id":BOOT_A,"attempts":[1,2,3,4]}),
            )
            .unwrap(),
            vec![b' '; MAX_BYTES as usize + 1],
        ] {
            crate::storage::atomic_bytes(&path, &bytes).unwrap();
            assert!(reserve_at(directory.path(), BOOT_A, 100).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::remove_file(&path).unwrap();
        assert_eq!(reserve_at(directory.path(), BOOT_A, 100).unwrap(), Some(1));
        let valid = fs::read(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(reserve_at(directory.path(), BOOT_A, 101).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = directory.path().join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(reserve_at(directory.path(), BOOT_A, 101).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&alias, &path).unwrap();
        assert!(reserve_at(directory.path(), BOOT_A, 101).is_err());
        assert_eq!(fs::read(&alias).unwrap(), valid);
        fs::remove_file(&path).unwrap();
        fs::rename(alias, &path).unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(reserve_at(directory.path(), BOOT_A, 101).is_err());
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), valid);
    }

    #[test]
    fn concurrent_recovery_owner_cannot_overwrite_the_reserved_budget() {
        let directory = private_fixture();
        assert_eq!(reserve_at(directory.path(), BOOT_A, 100).unwrap(), Some(1));
        let path = directory.path().join(FILE_NAME);
        let before = fs::read(&path).unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(directory.path().join(LOCK_NAME))
            .unwrap();
        fs2::FileExt::try_lock_exclusive(&lock).unwrap();
        assert!(reserve_at(directory.path(), BOOT_A, 101).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(lock);
        assert_eq!(reserve_at(directory.path(), BOOT_A, 101).unwrap(), Some(2));
    }
}
