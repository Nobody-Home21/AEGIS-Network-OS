//! Acknowledged Squid ACL activation. A successful signal is not a successful
//! reconfiguration: the pinned 6.13 and source-reviewed 7.6 single-process (-N)
//! paths close and reopen their listener after parsing replacement ACLs. This
//! deliberately does not claim an SMP or arbitrary-version acknowledgement.
use super::{OwnedProcess, UtmConfig, UtmPaths, PROXY_UID};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(super) const RELOAD_TIMEOUT_SECONDS: u64 = 15;
pub(super) const EMPTY_ACL: &[u8] = b"# AEGIS authoritative scoped AI containment\n";
const RECEIPT_LIMIT: u64 = 64 * 1024;
const TCP_LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    process: OwnedProcess,
    run_directory: PathBuf,
    endpoint: SocketAddr,
    policy_digest: String,
    squid_config_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Applied {
    version: u32,
    binding: Binding,
    acl_digest: String,
    listener_inode: u64,
    generation: u64,
    acknowledged_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    version: u32,
    binding: Binding,
    acl_digest: String,
    content_digest: String,
    previous_listener_inode: u64,
    generation: u64,
    nonce: String,
}

fn applied_path(p: &UtmPaths) -> PathBuf {
    p.run.join("proxy-applied.json")
}
fn pending_path(p: &UtmPaths) -> PathBuf {
    p.run.join("proxy-reload-pending.json")
}
pub(super) fn pending(p: &UtmPaths) -> bool {
    !matches!(fs::symlink_metadata(pending_path(p)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

fn optional_private<T: for<'a> Deserialize<'a>>(path: &Path) -> Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(_) => Ok(Some(serde_json::from_slice(&super::read_private_control(
            path,
            RECEIPT_LIMIT,
        )?)?)),
    }
}

fn valid_binding(binding: &Binding, p: &UtmPaths) -> Result<()> {
    let process = &binding.process;
    ensure!(
        binding.run_directory == p.run
            && binding.run_directory.is_absolute()
            && crate::geo::valid_digest(&binding.policy_digest)
            && crate::geo::valid_digest(&binding.squid_config_digest)
            && process.name == "squid"
            && process.uid == PROXY_UID
            && process.pid > 1
            && process.session == process.pid
            && process.start_time > 0
            && process.network_namespace > 0
            && process.executable.is_absolute()
            && crate::geo::valid_digest(&process.arguments_sha256)
            && !process.boot_id.is_empty()
            && process.boot_id.len() <= 128
            && !binding.endpoint.ip().is_unspecified()
            && !binding.endpoint.ip().is_multicast()
            && binding.endpoint.port() >= 1024
            && binding.endpoint.port() != super::ICAP_PORT,
        "invalid Squid activation receipt binding"
    );
    Ok(())
}
fn read_applied(p: &UtmPaths) -> Result<Option<Applied>> {
    let receipt: Option<Applied> = optional_private(&applied_path(p))?;
    if let Some(receipt) = &receipt {
        valid_binding(&receipt.binding, p)?;
        ensure!(
            receipt.version == 1
                && crate::geo::valid_digest(&receipt.acl_digest)
                && receipt.listener_inode > 0
                && receipt.generation > 0,
            "invalid acknowledged Squid activation receipt"
        );
    }
    Ok(receipt)
}
fn read_pending(p: &UtmPaths) -> Result<Option<Pending>> {
    let receipt: Option<Pending> = optional_private(&pending_path(p))?;
    if let Some(receipt) = &receipt {
        valid_binding(&receipt.binding, p)?;
        ensure!(
            receipt.version == 1
                && crate::geo::valid_digest(&receipt.acl_digest)
                && crate::geo::valid_digest(&receipt.content_digest)
                && crate::geo::valid_digest(&receipt.nonce)
                && receipt.previous_listener_inode > 0
                && receipt.generation > 0,
            "invalid pending Squid reload receipt"
        );
    }
    Ok(receipt)
}

fn owned_squid(p: &UtmPaths) -> Result<OwnedProcess> {
    let processes: Vec<OwnedProcess> =
        serde_json::from_slice(&super::read_private_control(&super::journal(p), 64 * 1024)?)?;
    ensure!(processes.len() <= 5, "invalid UTM process journal");
    let mut squid = processes.into_iter().filter(|v| v.name == "squid");
    let process = squid.next().context("owned Squid process is unavailable")?;
    ensure!(squid.next().is_none(), "duplicate owned Squid process");
    ensure!(
        process.uid == PROXY_UID
            && process.session == process.pid
            && process.executable == fs::canonicalize(super::binary("squid")?)?
            && super::still_owned(&process),
        "Squid process ownership or native executable changed"
    );
    Ok(process)
}

fn binding(c: &UtmConfig, p: &UtmPaths, process: &OwnedProcess) -> Result<Binding> {
    super::validate(c)?;
    ensure!(c.enabled, "cannot acknowledge a disabled proxy");
    let saved: UtmConfig =
        serde_json::from_slice(&super::read_shared_control(&p.config(), 256 * 1024)?)?;
    ensure!(
        &saved == c,
        "UTM runtime configuration differs from desired policy"
    );
    let compiled = super::compile(c, p)?;
    let actual = super::read_shared_control(&p.run.join("squid.conf"), 256 * 1024)?;
    ensure!(
        actual == compiled.squid.as_bytes(),
        "Squid configuration differs from its typed compiler output"
    );
    let binding = Binding {
        process: process.clone(),
        run_directory: p.run.clone(),
        endpoint: SocketAddr::new(c.proxy.listen_address.parse()?, c.proxy.port),
        policy_digest: compiled.policy_digest,
        squid_config_digest: crate::storage::digest(&actual),
    };
    valid_binding(&binding, p)?;
    Ok(binding)
}

fn descriptor_sockets(pid: u32) -> Result<BTreeSet<u64>> {
    let mut sockets = BTreeSet::new();
    for (index, entry) in fs::read_dir(format!("/proc/{pid}/fd"))?.enumerate() {
        ensure!(index < 8192, "Squid descriptor inventory exceeds its bound");
        let target = match fs::read_link(entry?.path()) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if let Some(inode) = target
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
        {
            let inode: u64 = inode.parse().context("invalid Squid socket inode")?;
            ensure!(inode > 0, "invalid Squid socket inode");
            sockets.insert(inode);
        }
    }
    Ok(sockets)
}

fn decode_address(value: &str, ipv6: bool) -> Result<SocketAddr> {
    let (address, port) = value
        .split_once(':')
        .context("invalid kernel TCP address")?;
    ensure!(port.len() == 4, "invalid kernel TCP port");
    let port = u16::from_str_radix(port, 16)?;
    let ip = if ipv6 {
        ensure!(address.len() == 32, "invalid kernel IPv6 address");
        let mut bytes = [0u8; 16];
        for (index, word) in address.as_bytes().chunks_exact(8).enumerate() {
            bytes[index * 4..index * 4 + 4].copy_from_slice(
                &u32::from_str_radix(std::str::from_utf8(word)?, 16)?.to_ne_bytes(),
            );
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        ensure!(address.len() == 8, "invalid kernel IPv4 address");
        IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(address, 16)?.to_ne_bytes(),
        ))
    };
    Ok(SocketAddr::new(ip, port))
}

fn parse_listeners(
    bytes: &[u8],
    ipv6: bool,
    owned: &BTreeSet<u64>,
) -> Result<Vec<(SocketAddr, u64)>> {
    ensure!(
        bytes.len() as u64 <= TCP_LIMIT,
        "kernel TCP inventory exceeds its bound"
    );
    let mut rows = Vec::new();
    let text = std::str::from_utf8(bytes)?;
    let mut lines = text.lines();
    let header = lines
        .next()
        .context("missing kernel TCP inventory header")?;
    ensure!(
        header.contains("local_address") && header.contains("inode"),
        "invalid kernel TCP inventory header"
    );
    for line in lines {
        let fields: Vec<_> = line.split_whitespace().collect();
        ensure!(fields.len() >= 10, "malformed kernel TCP inventory row");
        if fields[3] != "0A" {
            continue;
        }
        let inode: u64 = fields[9].parse().context("invalid kernel listener inode")?;
        if owned.contains(&inode) {
            ensure!(
                fields[7].parse::<u32>()? == PROXY_UID,
                "Squid listener has an unexpected kernel socket owner"
            );
            rows.push((decode_address(fields[1], ipv6)?, inode));
        }
    }
    Ok(rows)
}

fn owned_listener(process: &OwnedProcess, endpoint: SocketAddr) -> Result<Option<u64>> {
    ensure!(
        super::still_owned(process),
        "Squid exited or changed identity during readiness"
    );
    let before = descriptor_sockets(process.pid)?;
    let mut rows = Vec::new();
    for (name, ipv6) in [("tcp", false), ("tcp6", true)] {
        let bytes = super::read_regular(
            Path::new(&format!("/proc/{}/net/{name}", process.pid)),
            TCP_LIMIT,
        )?;
        rows.extend(parse_listeners(&bytes, ipv6, &before)?);
    }
    // A descriptor may close/reopen while /proc is read. Accept only socket
    // inodes owned by this exact process on both sides of the TCP inventory.
    let after = descriptor_sockets(process.pid)?;
    ensure!(
        super::still_owned(process),
        "Squid identity changed during readiness"
    );
    rows.retain(|(_, inode)| after.contains(inode));
    ensure!(
        rows.iter().all(|(address, _)| *address == endpoint) && rows.len() <= 1,
        "Squid owns an unexpected or duplicate TCP listener"
    );
    Ok(rows.first().map(|(_, inode)| *inode))
}

pub(super) fn listener_ready(c: &UtmConfig, process: &OwnedProcess) -> Result<bool> {
    Ok(owned_listener(
        process,
        SocketAddr::new(c.proxy.listen_address.parse()?, c.proxy.port),
    )?
    .is_some())
}

fn acknowledge(
    p: &UtmPaths,
    binding: Binding,
    acl: &[u8],
    inode: u64,
    generation: u64,
) -> Result<()> {
    crate::storage::atomic_json(
        &applied_path(p),
        &Applied {
            version: 1,
            binding,
            acl_digest: crate::storage::digest(acl),
            listener_inode: inode,
            generation,
            acknowledged_at: crate::runtime::now(),
        },
    )
}

/// Called only after startup has established the exact process and listener.
pub(super) fn started(c: &UtmConfig, p: &UtmPaths, process: &OwnedProcess) -> Result<()> {
    ensure!(
        !pending(p),
        "unrecovered Squid reload intent blocks startup acknowledgement"
    );
    ensure!(
        read_applied(p)?.is_none(),
        "stale Squid acknowledgement was not withdrawn"
    );
    let binding = binding(c, p, process)?;
    let acl = super::read_shared_control(&p.run.join("ai-acls.conf"), 2 * 1024 * 1024)?;
    let inode =
        owned_listener(process, binding.endpoint)?.context("Squid listener is not ready")?;
    acknowledge(p, binding, &acl, inode, 1)
}

/// Validate control receipts before withdrawal. Receipts do not grant signal
/// authority: every process still has to match the separate ownership journal.
pub(super) fn stop_preflight(p: &UtmPaths, owned: &[OwnedProcess]) -> Result<()> {
    let applied = read_applied(p)?;
    let pending = read_pending(p)?;
    for binding in applied
        .iter()
        .map(|r| &r.binding)
        .chain(pending.iter().map(|r| &r.binding))
    {
        ensure!(
            owned.iter().any(|process| process == &binding.process),
            "Squid activation receipt is not bound to the owned process journal"
        );
    }
    if let Some(pending) = pending {
        // A pending ACL-only reload must still refer to its exact typed native
        // configuration. Its target files may be old or new if the controller
        // died between the durable intent and either atomic file replacement.
        let c: UtmConfig =
            serde_json::from_slice(&super::read_shared_control(&p.config(), 256 * 1024)?)?;
        ensure!(
            binding(&c, p, &pending.binding.process)? == pending.binding,
            "pending Squid reload configuration binding changed"
        );
    }
    Ok(())
}

/// Only after complete exact-owned withdrawal may old acknowledgement records
/// be removed. A malformed intent is deliberately not silently discarded.
pub(super) fn stopped(p: &UtmPaths) -> Result<()> {
    for path in [pending_path(p), applied_path(p)] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    File::open(&p.run)?.sync_all()?;
    Ok(())
}

pub(super) fn write_changed(path: &Path, data: &[u8], mode: u32) -> Result<bool> {
    ensure!(
        data.len() <= 2 * 1024 * 1024,
        "containment file exceeds its bound"
    );
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) if super::read_shared_control(path, 2 * 1024 * 1024)? == data => return Ok(false),
        Ok(_) => {}
    }
    super::write_config(path, data, mode)?;
    Ok(true)
}

fn wait_for_replacement(
    previous: u64,
    timeout: Duration,
    mut observe: impl FnMut() -> Result<Option<u64>>,
) -> Result<u64> {
    let started = Instant::now();
    loop {
        let observed = observe()?;
        if let Some(inode) = observed {
            if inode > 0 && inode != previous && started.elapsed() <= timeout {
                return Ok(inode);
            }
        }
        ensure!(
            started.elapsed() < timeout,
            "Squid ACL reload did not acknowledge a new owned listener before its deadline"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn publish_reload(
    p: &UtmPaths,
    intent: &Pending,
    acl: &[u8],
    content: &[u8],
    signal: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // This order is also the crash boundary: a failed file replacement or
    // signal must leave the private intent, and must not replace the previous
    // acknowledgement. The caller still owns the lifecycle lock.
    crate::storage::atomic_json(&pending_path(p), intent)?;
    write_changed(&p.run.join("ai-content-containment.json"), content, 0o644)?;
    write_changed(&p.run.join("ai-acls.conf"), acl, 0o644)?;
    signal()
}

/// The caller holds the UTM lifecycle lock for this whole operation.
pub(super) fn synchronize(p: &UtmPaths, acl: &[u8], content: &[u8]) -> Result<()> {
    ensure!(
        !pending(p),
        "interrupted Squid reload requires owned service recovery"
    );
    let c: UtmConfig =
        serde_json::from_slice(&super::read_shared_control(&p.config(), 256 * 1024)?)?;
    let process = owned_squid(p)?;
    let current = binding(&c, p, &process)?;
    let applied = read_applied(p)?;
    if let Some(applied) = &applied {
        ensure!(
            applied.binding == current,
            "Squid acknowledgement binding changed; owned service recovery is required"
        );
    }
    let old_inode = owned_listener(&process, current.endpoint)?
        .context("owned Squid listener is unavailable")?;
    let current_acl = super::read_shared_control(&p.run.join("ai-acls.conf"), 2 * 1024 * 1024)?;
    let digest = crate::storage::digest(acl);
    if applied.as_ref().is_some_and(|r| {
        r.binding == current && r.acl_digest == digest && r.listener_inode == old_inode
    }) && current_acl == acl
    {
        // Expiry metadata can change without changing the set of ACL denies.
        // The broker reads this snapshot again before releasing each object.
        write_changed(&p.run.join("ai-content-containment.json"), content, 0o644)?;
        return Ok(());
    }
    let generation = applied.map_or(Ok(1), |r| {
        r.generation
            .checked_add(1)
            .context("Squid activation generation exhausted")
    })?;
    let intent = Pending {
        version: 1,
        binding: current.clone(),
        acl_digest: digest,
        content_digest: crate::storage::digest(content),
        previous_listener_inode: old_inode,
        generation,
        nonce: hex::encode(rand::random::<[u8; 32]>()),
    };
    // Persist intent before changing either file or sending a signal. Recovery
    // withdraws the exact service if any subsequent step is interrupted.
    publish_reload(p, &intent, acl, content, || {
        super::signal_owned(&process, libc::SIGHUP)
    })?;
    let inode = wait_for_replacement(
        old_inode,
        Duration::from_secs(RELOAD_TIMEOUT_SECONDS),
        || owned_listener(&process, current.endpoint),
    )?;
    ensure!(
        read_pending(p)?.as_ref() == Some(&intent),
        "pending Squid reload receipt changed during acknowledgement"
    );
    ensure!(
        binding(&c, p, &process)? == current,
        "Squid runtime configuration changed during reload"
    );
    ensure!(
        super::read_shared_control(&p.run.join("ai-acls.conf"), 2 * 1024 * 1024)? == acl,
        "Squid ACL file changed during reload"
    );
    ensure!(
        super::read_shared_control(&p.run.join("ai-content-containment.json"), 2 * 1024 * 1024)?
            == content,
        "broker containment snapshot changed during reload"
    );
    acknowledge(p, current, acl, inode, generation)?;
    fs::remove_file(pending_path(p))?;
    File::open(&p.run)?.sync_all()?;
    Ok(())
}

pub(super) fn observe(c: &UtmConfig, p: &UtmPaths) -> Result<Value> {
    if pending(p) {
        let _ = read_pending(p)?;
        return Ok(json!({"ready":false,"state":"reload_recovery_pending"}));
    }
    let Some(applied) = read_applied(p)? else {
        return Ok(json!({"ready":false,"state":"unacknowledged"}));
    };
    let process = owned_squid(p)?;
    let current = binding(c, p, &process)?;
    ensure!(
        applied.binding == current,
        "Squid activation receipt does not match the current owned service"
    );
    let acl = super::read_shared_control(&p.run.join("ai-acls.conf"), 2 * 1024 * 1024)?;
    ensure!(
        crate::storage::digest(&acl) == applied.acl_digest,
        "Squid ACL differs from its acknowledged generation"
    );
    let inode = owned_listener(&process, current.endpoint)?;
    Ok(
        json!({"ready":inode==Some(applied.listener_inode),"state":if inode==Some(applied.listener_inode){"ready"}else{"listener_changed_or_unavailable"},"generation":applied.generation,"listener_inode":inode,"acl_sha256":applied.acl_digest,"acknowledged_at":applied.acknowledged_at,"reload_timeout_seconds":RELOAD_TIMEOUT_SECONDS}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;

    fn test_binding(p: &UtmPaths) -> Binding {
        Binding {
            process: OwnedProcess {
                name: "squid".into(),
                pid: 42,
                start_time: 123,
                executable: "/usr/sbin/squid".into(),
                arguments_sha256: "a".repeat(64),
                boot_id: "private-fixture-boot".into(),
                session: 42,
                network_namespace: 17,
                uid: PROXY_UID,
            },
            run_directory: p.run.clone(),
            endpoint: "127.0.0.1:3128".parse().unwrap(),
            policy_digest: "b".repeat(64),
            squid_config_digest: "c".repeat(64),
        }
    }

    fn test_intent(binding: Binding, acl: &[u8], content: &[u8]) -> Pending {
        Pending {
            version: 1,
            binding,
            acl_digest: crate::storage::digest(acl),
            content_digest: crate::storage::digest(content),
            previous_listener_inode: 77,
            generation: 2,
            nonce: "d".repeat(64),
        }
    }

    #[test]
    fn reload_cannot_acknowledge_the_pre_signal_listener() {
        assert!(wait_for_replacement(77, Duration::ZERO, || Ok(Some(77))).is_err());
        assert!(wait_for_replacement(77, Duration::ZERO, || Ok(Some(0))).is_err());
        assert!(wait_for_replacement(77, Duration::ZERO, || Ok(None)).is_err());
        assert!(
            wait_for_replacement(77, Duration::from_secs(1), || bail!("permission denied"))
                .is_err()
        );
        let mut sequence = [Some(77), None, Some(91)].into_iter();
        assert_eq!(
            wait_for_replacement(77, Duration::from_secs(1), || Ok(sequence.next().unwrap()))
                .unwrap(),
            91
        );
    }

    #[test]
    fn listener_inventory_requires_owned_listening_inodes() {
        let header = "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n";
        let text = format!("{header} 0: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000 65520 0 77 1\n 1: 0100007F:0C38 00000000:0000 01 00000000:00000000 00:00000000 00000000 65520 0 88 1\n");
        assert_eq!(
            parse_listeners(text.as_bytes(), false, &BTreeSet::from([77, 88])).unwrap(),
            vec![("127.0.0.1:3128".parse().unwrap(), 77)]
        );
        assert!(
            parse_listeners(text.as_bytes(), false, &BTreeSet::from([99]))
                .unwrap()
                .is_empty()
        );
        assert!(parse_listeners(b"not a kernel header\n", false, &BTreeSet::new()).is_err());
        assert!(parse_listeners(
            format!("{header} malformed\n").as_bytes(),
            false,
            &BTreeSet::new()
        )
        .is_err());
        assert_eq!(
            decode_address("00000000000000000000000001000000:0C38", true).unwrap(),
            "[::1]:3128".parse::<SocketAddr>().unwrap()
        );
        let ipv6 = format!("{header} 0: 00000000000000000000000001000000:0C38 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 65520 0 91 1\n");
        assert_eq!(
            parse_listeners(ipv6.as_bytes(), true, &BTreeSet::from([91])).unwrap(),
            vec![("[::1]:3128".parse().unwrap(), 91)]
        );
        assert!(parse_listeners(
            ipv6.replace("65520", "0").as_bytes(),
            true,
            &BTreeSet::from([91])
        )
        .is_err());
    }

    #[test]
    fn unchanged_containment_bytes_do_not_replace_the_file() {
        use std::os::unix::fs::MetadataExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("acl");
        assert!(write_changed(&path, EMPTY_ACL, 0o644).unwrap());
        let inode = fs::metadata(&path).unwrap().ino();
        assert!(!write_changed(&path, EMPTY_ACL, 0o644).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert!(write_changed(&path, b"# changed\n", 0o644).unwrap());
        assert_ne!(fs::metadata(&path).unwrap().ino(), inode);
    }

    #[test]
    fn malformed_or_nonprivate_reload_intent_is_not_silently_removed() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(directory.path());
        fs::create_dir_all(&paths.run).unwrap();
        let path = pending_path(&paths);
        assert!(!pending(&paths));
        fs::write(&path, b"{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(pending(&paths));
        assert!(stop_preflight(&paths, &[]).is_err());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        symlink("absent", &path).unwrap();
        assert!(pending(&paths));
        assert!(stop_preflight(&paths, &[]).is_err());
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_file(&path).unwrap();
        let intent = test_intent(test_binding(&paths), EMPTY_ACL, b"[]");
        crate::storage::atomic_json(&path, &intent).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_pending(&paths).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_pending(&paths).unwrap().unwrap(), intent);
        assert!(stop_preflight(&paths, &[]).is_err());
        assert!(path.exists());
        let mut changed = serde_json::to_value(&intent).unwrap();
        changed["binding"]["run_directory"] = json!("/run/another-owned-service");
        crate::storage::atomic_json(&path, &changed).unwrap();
        assert!(read_pending(&paths).is_err());
        changed = serde_json::to_value(&intent).unwrap();
        changed["binding"]["process"]["uid"] = json!(0);
        crate::storage::atomic_json(&path, &changed).unwrap();
        assert!(read_pending(&paths).is_err());
    }

    #[test]
    fn failed_reload_signal_retains_intent_and_prior_acknowledgement() {
        let directory = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(directory.path());
        fs::create_dir_all(&paths.run).unwrap();
        let binding = test_binding(&paths);
        acknowledge(&paths, binding.clone(), EMPTY_ACL, 77, 1).unwrap();
        let before = fs::read(applied_path(&paths)).unwrap();
        let acl = b"# changed ACL; inert unit fixture\n";
        let content = b"[]";
        let intent = test_intent(binding.clone(), acl, content);
        let failure = publish_reload(&paths, &intent, acl, content, || {
            assert_eq!(read_pending(&paths)?.as_ref(), Some(&intent));
            assert_eq!(fs::read(paths.run.join("ai-acls.conf"))?, acl);
            assert_eq!(
                fs::read(paths.run.join("ai-content-containment.json"))?,
                content
            );
            bail!("inert injected pidfd signal failure")
        })
        .unwrap_err();
        assert!(failure.to_string().contains("signal failure"));
        assert!(pending(&paths));
        assert_eq!(read_pending(&paths).unwrap().unwrap(), intent);
        assert_eq!(fs::read(applied_path(&paths)).unwrap(), before);
        assert!(stop_preflight(&paths, &[]).is_err());

        // A recorded process alone is insufficient: recovery also requires
        // the original exact typed configuration. No signal is sent here.
        assert!(stop_preflight(&paths, &[binding.process]).is_err());
        assert!(pending_path(&paths).exists());
    }

    #[test]
    fn interrupted_reload_recovers_only_against_original_typed_configuration() {
        let directory = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(directory.path());
        fs::create_dir_all(&paths.run).unwrap();
        let mut config = UtmConfig::default();
        config.enabled = true;
        let compiled = super::super::compile(&config, &paths).unwrap();
        super::super::write_config(
            &paths.config(),
            &serde_json::to_vec(&config).unwrap(),
            0o644,
        )
        .unwrap();
        super::super::write_config(
            &paths.run.join("squid.conf"),
            compiled.squid.as_bytes(),
            0o644,
        )
        .unwrap();
        let mut binding = test_binding(&paths);
        binding.policy_digest = compiled.policy_digest;
        binding.squid_config_digest = crate::storage::digest(compiled.squid.as_bytes());
        let intent = test_intent(binding.clone(), EMPTY_ACL, b"[]");
        crate::storage::atomic_json(&pending_path(&paths), &intent).unwrap();
        stop_preflight(&paths, &[binding.process.clone()]).unwrap();
        let mut wrong_process = binding.process.clone();
        wrong_process.start_time += 1;
        assert!(stop_preflight(&paths, &[wrong_process]).is_err());
        assert!(pending(&paths));
        super::super::write_config(
            &paths.run.join("squid.conf"),
            b"# substituted native configuration\n",
            0o644,
        )
        .unwrap();
        assert!(stop_preflight(&paths, &[binding.process]).is_err());
        assert!(pending(&paths));
    }
}
