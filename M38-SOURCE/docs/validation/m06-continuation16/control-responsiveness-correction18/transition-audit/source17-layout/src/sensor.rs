//! Fixed NFQUEUE sensor launch and independent, bounded runtime observations.
//!
//! This deliberately retains CAP_NET_ADMIN for NFQUEUE verdicts. It narrows
//! process authority; it does not isolate the appliance network namespace.
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::{collections::BTreeSet, fs, io::Read, path::Path};

pub const SENSOR_UID: u32 = 65530;
pub const SENSOR_GID: u32 = 65530;
pub const SENSOR_BINARY: &str = "/usr/bin/suricata";
pub const RUNTIME_CAPABILITIES: u64 = (1 << 12) | (1 << 23);
const BOOTSTRAP_CAPABILITIES: u64 = RUNTIME_CAPABILITIES | (1 << 6) | (1 << 7) | (1 << 8);
const MAX_THREADS: usize = 128;
const MAX_FILES: usize = 256;
const MAX_ADDRESS_SPACE: u64 = 1024 * 1024 * 1024;
const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct SensorAuthority {
    pub pid: u32,
    pub start_ticks: u64,
    pub threads: usize,
    pub uid: u32,
    pub gid: u32,
    pub no_new_privs: bool,
    pub cap_effective: String,
    pub cap_permitted: String,
    pub cap_bounding: String,
    pub cap_ambient: String,
    pub process_creation_limit: u64,
    pub queue_num: u16,
    pub queue_peer_portid: u32,
    pub queue_depth: u32,
    pub queue_kernel_dropped: u32,
    pub queue_user_dropped: u32,
    pub queue_socket_owned: bool,
    pub network_namespace: &'static str,
}

/// Must be called before constructing a threaded runtime. Never accepts an
/// executable, environment, rules path, or arbitrary command from a caller.
#[cfg(target_os = "linux")]
pub fn run(queue: u16) -> Result<()> {
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    if unsafe { libc::geteuid() } != 0 || unsafe { libc::getegid() } != 0 {
        bail!("sensor launch requires the root appliance supervisor");
    }
    if fs::read_dir("/proc/self/task")?.take(2).count() != 1 {
        bail!("sensor launch must run before any worker threads exist");
    }
    let executable = fs::symlink_metadata(SENSOR_BINARY)?;
    if !executable.file_type().is_file()
        || executable.uid() != 0
        || executable.mode() & 0o022 != 0
        || executable.mode() & 0o111 == 0
    {
        bail!("sensor executable is not a protected root-owned regular file");
    }
    fn limit(resource: libc::__rlimit_resource_t, value: u64) -> Result<()> {
        let value = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        if unsafe { libc::setrlimit(resource, &value) } != 0 {
            return Err(std::io::Error::last_os_error()).context("sensor resource limit failed");
        }
        Ok(())
    }
    limit(libc::RLIMIT_CORE, 0)?;
    limit(libc::RLIMIT_FSIZE, MAX_LOG_BYTES)?;
    limit(libc::RLIMIT_NOFILE, MAX_FILES as u64)?;
    limit(libc::RLIMIT_AS, MAX_ADDRESS_SPACE)?;
    limit(libc::RLIMIT_STACK, 8 * 1024 * 1024)?;
    // Suricata's security.limit-noproc lowers this to zero after its normal
    // threads initialize. Setting zero here would prevent normal startup.
    limit(libc::RLIMIT_NPROC, MAX_THREADS as u64)?;
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("sensor group reset failed");
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
    {
        return Err(std::io::Error::last_os_error()).context("sensor privilege restriction failed");
    }
    // Five startup capabilities: changing UID/GID, clearing the bounding set,
    // and the two capabilities the upstream NFQUEUE engine actually retains.
    // No filesystem override, raw socket, mount, ptrace or module capability.
    for capability in 0..64 {
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0) };
        if present < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(error).context("sensor capability discovery failed");
        }
        if BOOTSTRAP_CAPABILITIES & (1u64 << capability) == 0
            && unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) } != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("sensor bounding-set restriction failed");
        }
    }
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [
        CapData {
            effective: BOOTSTRAP_CAPABILITIES as u32,
            permitted: BOOTSTRAP_CAPABILITIES as u32,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("sensor bootstrap capability restriction failed");
    }
    // The fixed image kernel supports close_range. Failure is explicit; do not
    // silently inherit a controller credential, socket, or directory handle.
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } != 0 {
        return Err(std::io::Error::last_os_error()).context("sensor descriptor isolation failed");
    }
    let error = std::process::Command::new(SENSOR_BINARY)
        .args([
            "--user",
            "aegis-sensor",
            "--group",
            "aegis-sensor",
            "-c",
            "/etc/aegis/suricata.yaml",
            "-S",
            "/run/aegis-sensor/local.rules",
            "-q",
        ])
        .arg(queue.to_string())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C")
        .stdin(std::process::Stdio::null())
        .exec();
    Err(error).context("fixed sensor executable failed")
}

#[cfg(not(target_os = "linux"))]
pub fn run(_queue: u16) -> Result<()> {
    bail!("sensor launch requires Linux")
}

fn read_text(path: &Path, limit: usize) -> Result<String> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        bail!("sensor observation exceeds its bound");
    }
    Ok(String::from_utf8(bytes)?)
}

fn field<'a>(status: &'a str, key: &str) -> Result<&'a str> {
    let mut found = status.lines().filter_map(|line| line.strip_prefix(key));
    let value = found
        .next()
        .context("required process observation is missing")?;
    if found.next().is_some() {
        bail!("duplicate process observation");
    }
    Ok(value.trim())
}

fn cap(status: &str, key: &str) -> Result<u64> {
    let value = field(status, key)?;
    if value.is_empty() || value.len() > 16 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("malformed capability observation");
    }
    Ok(u64::from_str_radix(value, 16)?)
}

fn thread_identity(status: &str, pid: u32, tid: u32) -> Result<(u64, u64)> {
    if field(status, "Tgid:")?.parse::<u32>()? != pid
        || field(status, "Pid:")?.parse::<u32>()? != tid
    {
        bail!("sensor thread identity changed");
    }
    for (name, expected) in [("Uid:", SENSOR_UID), ("Gid:", SENSOR_GID)] {
        let values: Vec<_> = field(status, name)?.split_whitespace().collect();
        if values.len() != 4
            || values
                .iter()
                .any(|v| v.parse::<u32>().ok() != Some(expected))
        {
            bail!("sensor UID or GID is outside its dedicated identity");
        }
    }
    if !field(status, "Groups:")?.is_empty() {
        bail!("sensor has supplementary groups");
    }
    if field(status, "NoNewPrivs:")? != "1" {
        bail!("sensor no-new-privileges restriction is absent");
    }
    if !matches!(
        field(status, "State:")?.split_whitespace().next(),
        Some("R" | "S" | "D" | "I")
    ) {
        bail!("sensor thread is stopped, dead, or otherwise unavailable");
    }
    let effective = cap(status, "CapEff:")?;
    let permitted = cap(status, "CapPrm:")?;
    if effective & !RUNTIME_CAPABILITIES != 0
        || permitted & !RUNTIME_CAPABILITIES != 0
        || effective & !permitted != 0
        || cap(status, "CapInh:")? != 0
        || cap(status, "CapAmb:")? != 0
        || cap(status, "CapBnd:")? != 0
    {
        bail!("sensor capabilities exceed the verified NFQUEUE boundary");
    }
    Ok((effective, permitted))
}

fn check_limits(text: &str) -> Result<()> {
    for (name, maximum, exact) in [
        ("Max core file size", 0, true),
        ("Max processes", 0, true),
        ("Max open files", MAX_FILES as u64, false),
        ("Max file size", MAX_LOG_BYTES, false),
        ("Max address space", MAX_ADDRESS_SPACE, false),
    ] {
        let mut rows = text.lines().filter_map(|line| line.strip_prefix(name));
        let values: Vec<_> = rows
            .next()
            .context("sensor resource limit is missing")?
            .split_whitespace()
            .collect();
        if rows.next().is_some() || values.len() < 2 {
            bail!("malformed sensor resource limits");
        }
        for value in &values[..2] {
            let value: u64 = value
                .parse()
                .context("sensor resource limit is unbounded")?;
            if value > maximum || (exact && value != maximum) {
                bail!("sensor resource restriction is absent");
            }
        }
    }
    Ok(())
}

fn start_ticks(stat: &str) -> Result<u64> {
    let (_, rest) = stat
        .rsplit_once(") ")
        .context("malformed process start observation")?;
    let ticks: u64 = rest
        .split_whitespace()
        .nth(19)
        .context("process start time is missing")?
        .parse()?;
    if ticks == 0 {
        bail!("invalid process start time");
    }
    Ok(ticks)
}

fn thread_ids(dir: &Path) -> Result<BTreeSet<u32>> {
    let mut ids = BTreeSet::new();
    for item in fs::read_dir(dir)?.take(MAX_THREADS + 1) {
        let item = item?;
        let id = item
            .file_name()
            .to_str()
            .context("invalid thread entry")?
            .parse::<u32>()?;
        if !ids.insert(id) || ids.len() > MAX_THREADS {
            bail!("sensor thread count exceeds its bound");
        }
    }
    if ids.is_empty() {
        bail!("sensor has no live threads");
    }
    Ok(ids)
}

#[derive(Debug, PartialEq)]
struct Queue {
    peer: u32,
    depth: u32,
    kernel_dropped: u32,
    user_dropped: u32,
}

fn queue_observation(text: &str, number: u16) -> Result<Queue> {
    let mut found = None;
    for (index, line) in text.lines().enumerate() {
        if index >= 1024 {
            bail!("NFQUEUE table exceeds its bound");
        }
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.first().and_then(|s| s.parse::<u16>().ok()) != Some(number) {
            continue;
        }
        if found.is_some() || parts.len() != 9 {
            bail!("ambiguous or malformed NFQUEUE observation");
        }
        let peer = parts[1].parse::<u32>()?;
        if peer == 0 {
            bail!("NFQUEUE has no user-space owner");
        }
        found = Some(Queue {
            peer,
            depth: parts[2].parse()?,
            kernel_dropped: parts[5].parse()?,
            user_dropped: parts[6].parse()?,
        });
    }
    found.context("sensor has not acquired its NFQUEUE")
}

fn owns_queue(netlink: &str, inodes: &BTreeSet<u64>, peer: u32) -> Result<()> {
    let mut matches = 0;
    for (index, line) in netlink.lines().skip(1).enumerate() {
        if index >= 1024 {
            bail!("netlink table exceeds its bound");
        }
        let p: Vec<_> = line.split_whitespace().collect();
        if p.len() != 10 {
            bail!("malformed netlink ownership observation");
        }
        if p[1].parse::<u32>()? == 12 && p[2].parse::<u32>()? == peer {
            if !inodes.contains(&p[9].parse::<u64>()?) {
                bail!("NFQUEUE socket belongs to another process");
            }
            matches += 1;
        }
    }
    if matches != 1 {
        bail!("NFQUEUE socket owner is missing or ambiguous");
    }
    Ok(())
}

/// Read-only root-supervisor observation. PID, all thread credentials, process
/// start identity, limits and the actual queue socket owner must agree.
pub fn inspect(pid: u32, queue: u16) -> Result<SensorAuthority> {
    inspect_at(Path::new("/proc"), pid, queue)
}

fn inspect_at(proc: &Path, pid: u32, queue: u16) -> Result<SensorAuthority> {
    if pid <= 1 {
        bail!("invalid sensor PID");
    }
    let base = proc.join(pid.to_string());
    let start = start_ticks(&read_text(&base.join("stat"), 8192)?)?;
    if fs::read_link(base.join("exe"))? != Path::new(SENSOR_BINARY) {
        bail!("sensor PID does not identify the fixed executable");
    }
    if fs::read_link(base.join("ns/net"))? != fs::read_link(proc.join("self/ns/net"))? {
        bail!("sensor queue is outside the appliance network namespace");
    }
    let ids = thread_ids(&base.join("task"))?;
    if !ids.contains(&pid) {
        bail!("sensor leader is missing");
    }
    let (mut effective, mut permitted) = (0, 0);
    for tid in &ids {
        let (e, p) = thread_identity(
            &read_text(&base.join(format!("task/{tid}/status")), 16384)?,
            pid,
            *tid,
        )?;
        effective |= e;
        permitted |= p;
    }
    if effective & (1 << 12) == 0 {
        bail!("sensor lacks its required NFQUEUE verdict capability");
    }
    check_limits(&read_text(&base.join("limits"), 16384)?)?;
    let observed = queue_observation(
        &read_text(&base.join("net/netfilter/nfnetlink_queue"), 65536)?,
        queue,
    )?;
    let mut inodes = BTreeSet::new();
    for (index, entry) in fs::read_dir(base.join("fd"))?
        .take(MAX_FILES + 1)
        .enumerate()
    {
        if index >= MAX_FILES {
            bail!("sensor open descriptors exceed the bound");
        }
        let entry = entry?;
        let target = match fs::read_link(entry.path()) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("sensor descriptor observation failed"),
        };
        if let Some(value) = target
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
        {
            inodes.insert(value.parse::<u64>()?);
        }
    }
    owns_queue(
        &read_text(&base.join("net/netlink"), 131072)?,
        &inodes,
        observed.peer,
    )?;
    if start != start_ticks(&read_text(&base.join("stat"), 8192)?)?
        || ids != thread_ids(&base.join("task"))?
    {
        bail!("sensor changed during independent inspection");
    }
    Ok(SensorAuthority {
        pid,
        start_ticks: start,
        threads: ids.len(),
        uid: SENSOR_UID,
        gid: SENSOR_GID,
        no_new_privs: true,
        cap_effective: format!("{effective:016x}"),
        cap_permitted: format!("{permitted:016x}"),
        cap_bounding: "0000000000000000".into(),
        cap_ambient: "0000000000000000".into(),
        process_creation_limit: 0,
        queue_num: queue,
        queue_peer_portid: observed.peer,
        queue_depth: observed.depth,
        queue_kernel_dropped: observed.kernel_dropped,
        queue_user_dropped: observed.user_dropped,
        queue_socket_owned: true,
        network_namespace: "appliance (NFQUEUE network authority retained)",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const STATUS: &str = "Name:\tsuricata\nState:\tS (sleeping)\nTgid:\t42\nPid:\t42\nUid:\t65530\t65530\t65530\t65530\nGid:\t65530\t65530\t65530\t65530\nGroups:\t\nCapEff:\t0000000000801000\nCapPrm:\t0000000000801000\nCapInh:\t0000000000000000\nCapAmb:\t0000000000000000\nCapBnd:\t0000000000000000\nNoNewPrivs:\t1\n";
    const LIMITS: &str = "Max core file size        0 0 bytes\nMax processes             0 0 processes\nMax open files            256 256 files\nMax file size             8388608 8388608 bytes\nMax address space         1073741824 1073741824 bytes\n";
    #[test]
    fn rejects_credential_capability_and_nnp_drift() {
        assert_eq!(
            thread_identity(STATUS, 42, 42).unwrap(),
            (RUNTIME_CAPABILITIES, RUNTIME_CAPABILITIES)
        );
        for (from, to) in [
            ("65530\t65530\t65530\t65530", "0\t0\t0\t0"),
            ("Groups:\t\n", "Groups:\t65530\n"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("CapEff:\t0000000000801000", "CapEff:\t0000000000a01000"),
            ("CapBnd:\t0000000000000000", "CapBnd:\t0000000000801000"),
            ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000001000"),
            ("CapInh:\t0000000000000000", "CapInh:\t0000000000001000"),
            ("State:\tS (sleeping)", "State:\tT (stopped)"),
            ("Pid:\t42", "Pid:\t43"),
        ] {
            assert!(
                thread_identity(&STATUS.replace(from, to), 42, 42).is_err(),
                "{from}"
            );
        }
        assert!(thread_identity(&format!("{STATUS}NoNewPrivs:\t1\n"), 42, 42).is_err());
    }
    #[test]
    fn rejects_missing_unbounded_or_raised_limits() {
        check_limits(LIMITS).unwrap();
        assert!(check_limits(&LIMITS.replace("0 0 processes", "128 128 processes")).is_err());
        assert!(
            check_limits(&LIMITS.replace("256 256 files", "unlimited unlimited files")).is_err()
        );
        assert!(check_limits(&LIMITS.replace("Max file size", "Ignored file size")).is_err());
    }
    #[test]
    fn queue_owner_is_socket_inode_not_an_assumed_pid() {
        let queue = queue_observation("    7 3951200941 2 2 65535 3 4 99 1\n", 7).unwrap();
        assert_eq!(
            queue,
            Queue {
                peer: 3951200941,
                depth: 2,
                kernel_dropped: 3,
                user_dropped: 4
            }
        );
        let sockets = "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n000000 12 3951200941 00000000 0 0 0 2 0 12345\n";
        owns_queue(sockets, &BTreeSet::from([12345]), queue.peer).unwrap();
        assert!(owns_queue(sockets, &BTreeSet::from([98765]), queue.peer).is_err());
        assert!(owns_queue(
            &sockets.replace("12 3951200941", "0 3951200941"),
            &BTreeSet::from([12345]),
            queue.peer
        )
        .is_err());
        assert!(queue_observation("7 0 0 2 65535 0 0 0 1\n", 7).is_err());
    }
    #[test]
    fn process_start_identity_handles_spaces_and_parentheses() {
        let line = "42 (sensor (worker)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 98765 20";
        assert_eq!(start_ticks(line).unwrap(), 98765);
        assert!(start_ticks("42 missing").is_err());
    }
    #[test]
    #[cfg(unix)]
    fn every_thread_and_process_instance_is_checked() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let proc = temp.path();
        for d in [
            "42/task/42",
            "42/task/43",
            "42/ns",
            "self/ns",
            "42/net/netfilter",
            "42/fd",
        ] {
            fs::create_dir_all(proc.join(d)).unwrap();
        }
        fs::write(
            proc.join("42/stat"),
            "42 (suricata) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 98765 20",
        )
        .unwrap();
        fs::write(proc.join("42/task/42/status"), STATUS).unwrap();
        fs::write(
            proc.join("42/task/43/status"),
            STATUS.replace("Pid:\t42", "Pid:\t43"),
        )
        .unwrap();
        fs::write(proc.join("42/limits"), LIMITS).unwrap();
        fs::write(
            proc.join("42/net/netfilter/nfnetlink_queue"),
            "0 9000 0 2 65535 0 0 1 1\n",
        )
        .unwrap();
        fs::write(
            proc.join("42/net/netlink"),
            "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n0 12 9000 0 0 0 0 2 0 12345\n",
        )
        .unwrap();
        for (target, name) in [
            (SENSOR_BINARY, "42/exe"),
            ("net:[5]", "42/ns/net"),
            ("net:[5]", "self/ns/net"),
            ("socket:[12345]", "42/fd/3"),
        ] {
            symlink(target, proc.join(name)).unwrap();
        }
        assert_eq!(inspect_at(proc, 42, 0).unwrap().threads, 2);
        fs::write(
            proc.join("42/task/43/status"),
            STATUS
                .replace("Pid:\t42", "Pid:\t43")
                .replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        )
        .unwrap();
        assert!(inspect_at(proc, 42, 0).is_err());
    }
}
