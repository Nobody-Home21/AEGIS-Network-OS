//! Read-only observations of the exact core DNS/DHCP engine and its sockets.
//! A shared process never supplies another service's desired enabled state.
use super::read_regular;
use anyhow::{bail, Context, Result};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Default)]
pub(super) struct Observation {
    pub state: &'static str,
    pub detail: &'static str,
    pub pid: Option<u32>,
    pub dns: bool,
    pub dhcpv4: bool,
    pub dhcpv6: bool,
    pub icmpv6: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Identity {
    start: u64,
    uid: u32,
    command: Vec<u8>,
    executable: PathBuf,
    namespace: PathBuf,
}

fn missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

fn process_clock(data: &[u8]) -> Result<Option<u64>> {
    let tail = data
        .windows(2)
        .rposition(|w| w == b") ")
        .context("missing process clock")?;
    let fields = std::str::from_utf8(&data[tail + 2..])?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    if fields.len() < 20 {
        bail!("truncated process clock");
    }
    match fields[0] {
        "Z" | "X" | "x" => return Ok(None),
        "R" | "S" | "D" | "T" | "t" | "W" | "K" | "P" | "I" => {}
        _ => bail!("invalid process state"),
    }
    Ok(Some(fields[19].parse()?))
}

fn effective_uid(data: &[u8]) -> Result<u32> {
    let rows = data
        .split(|b| *b == b'\n')
        .filter(|line| line.starts_with(b"Uid:"))
        .collect::<Vec<_>>();
    if rows.len() != 1 {
        bail!("invalid process UID record");
    }
    let fields = std::str::from_utf8(&rows[0][4..])?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    if fields.len() != 4
        || fields
            .iter()
            .any(|f| f.is_empty() || !f.bytes().all(|c| c.is_ascii_digit()))
    {
        bail!("invalid process UID fields");
    }
    for value in &fields {
        let _: u32 = value.parse()?;
    }
    Ok(fields[1].parse()?)
}

fn identity(directory: &Path) -> Result<Option<Identity>> {
    let Some(start) = process_clock(&read_regular(&directory.join("stat"), 16384)?)? else {
        return Ok(None);
    };
    if read_regular(&directory.join("comm"), 256)? != b"dnsmasq\n" {
        bail!("unexpected process name");
    }
    let command = read_regular(&directory.join("cmdline"), 16384)?;
    if command.is_empty() || command.last() != Some(&0) {
        bail!("unstable process arguments");
    }
    Ok(Some(Identity {
        start,
        uid: effective_uid(&read_regular(&directory.join("status"), 65536)?)?,
        command,
        executable: fs::read_link(directory.join("exe"))?,
        namespace: fs::read_link(directory.join("ns/net"))?,
    }))
}

fn socket_inodes(directory: &Path) -> Result<BTreeSet<u64>> {
    let mut sockets = BTreeSet::new();
    for (index, entry) in fs::read_dir(directory.join("fd"))?.enumerate() {
        if index >= 4096 {
            bail!("service descriptor inventory exceeds limit");
        }
        let entry = entry?;
        let link = match fs::read_link(entry.path()) {
            Ok(link) => link,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if let Some(inode) = link
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
        {
            sockets.insert(inode.parse()?);
        }
    }
    Ok(sockets)
}

fn owns_socket(data: &[u8], sockets: &BTreeSet<u64>, port: u16, tcp: bool) -> Result<bool> {
    let text = std::str::from_utf8(data)?;
    if !text
        .lines()
        .next()
        .is_some_and(|line| line.contains("local_address"))
    {
        bail!("invalid native socket table");
    }
    let mut found = false;
    for line in text.lines().skip(1).filter(|line| !line.trim().is_empty()) {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 {
            bail!("truncated native socket row");
        }
        let (_, port_hex) = fields[1].rsplit_once(':').context("missing socket port")?;
        let observed_port = u16::from_str_radix(port_hex, 16)?;
        let inode: u64 = fields[9].parse()?;
        let state = u8::from_str_radix(fields[3], 16)?;
        if observed_port == port && sockets.contains(&inode) && (!tcp || state == 0x0a) {
            found = true;
        }
    }
    Ok(found)
}

fn exact_arguments(name: &str, command: &[u8], binary: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let Some(command) = command.strip_suffix(&[0]) else {
        return false;
    };
    let mut expected = vec![
        format!("--conf-file=/run/aegis/{name}.conf"),
        format!("--pid-file=/run/aegis/{name}.pid"),
        "--user=nobody".into(),
        "--group=nogroup".into(),
    ];
    match name {
        "dnsmasq" => expected.push("--dhcp-leasefile=/var/lib/aegis/dhcp/leases".into()),
        "dhcpv6" => expected.push("--dhcp-leasefile=/var/lib/aegis/dhcp/leases6".into()),
        "system-dns" => {}
        _ => return false,
    }
    let arguments = command.split(|c| *c == 0).collect::<Vec<_>>();
    arguments.len() == expected.len() + 1
        && (arguments[0] == b"dnsmasq" || arguments[0] == binary.as_os_str().as_bytes())
        && arguments[1..]
            .iter()
            .zip(expected.iter())
            .all(|(actual, expected)| *actual == expected.as_bytes())
}

fn inspect(name: &str, expected_config: &[u8]) -> Result<Observation> {
    let pid_file = PathBuf::from(format!("/run/aegis/{name}.pid"));
    let raw = match read_regular(&pid_file, 64) {
        Ok(raw) => raw,
        Err(e) if missing(&e) => {
            return Ok(Observation {
                state: "stopped",
                detail: "No managed process is recorded",
                ..Default::default()
            })
        }
        Err(e) => return Err(e),
    };
    let pid: u32 = std::str::from_utf8(&raw)?.trim().parse()?;
    if pid <= 1 || pid > i32::MAX as u32 {
        bail!("invalid service PID");
    }
    let directory = PathBuf::from(format!("/proc/{pid}"));
    let first = match identity(&directory) {
        Ok(Some(value)) => value,
        Ok(None) => {
            return Ok(Observation {
                state: "stopped",
                detail: "Recorded process has ended",
                ..Default::default()
            })
        }
        Err(e) if missing(&e) => {
            return Ok(Observation {
                state: "stopped",
                detail: "Recorded process is absent",
                ..Default::default()
            })
        }
        Err(e) => return Err(e),
    };
    let binary = super::dnsmasq_binary()
        .context("native dnsmasq is unavailable")?
        .canonicalize()?;
    let config_path = format!("/run/aegis/{name}.conf");
    if first.uid != 65534
        || first.executable != binary
        || first.namespace != fs::read_link("/proc/self/ns/net")?
        || !exact_arguments(name, &first.command, &binary)
    {
        bail!("managed process identity mismatch");
    }
    if read_regular(Path::new(&config_path), 1024 * 1024)? != expected_config {
        bail!("managed configuration differs from desired policy");
    }
    let sockets = socket_inodes(&directory)?;
    let udp4 = read_regular(&directory.join("net/udp"), 2 * 1024 * 1024)?;
    let udp6 = read_regular(&directory.join("net/udp6"), 2 * 1024 * 1024)?;
    let tcp4 = read_regular(&directory.join("net/tcp"), 2 * 1024 * 1024)?;
    let tcp6 = read_regular(&directory.join("net/tcp6"), 2 * 1024 * 1024)?;
    let raw6 = read_regular(&directory.join("net/raw6"), 2 * 1024 * 1024)?;
    if identity(&directory)?.as_ref() != Some(&first)
        || read_regular(&pid_file, 64)? != raw
        || read_regular(Path::new(&config_path), 1024 * 1024)? != expected_config
    {
        bail!("service identity changed during observation");
    }
    // Only socket descriptors retained through the second inventory can count.
    // Closing an unrelated outbound DNS query must not degrade the listener.
    let after = socket_inodes(&directory)?;
    let stable = sockets
        .intersection(&after)
        .copied()
        .collect::<BTreeSet<_>>();
    let dns = (owns_socket(&udp4, &stable, 53, false)? || owns_socket(&udp6, &stable, 53, false)?)
        && (owns_socket(&tcp4, &stable, 53, true)? || owns_socket(&tcp6, &stable, 53, true)?);
    Ok(Observation {
        state: "running",
        detail: "Exact managed process and configuration observed",
        pid: Some(pid),
        dns,
        dhcpv4: owns_socket(&udp4, &stable, 67, false)?,
        dhcpv6: owns_socket(&udp6, &stable, 547, false)?,
        icmpv6: owns_socket(&raw6, &stable, 58, false)?,
    })
}

pub(super) fn observe(name: &str, expected_config: &[u8], live: bool) -> Observation {
    if !live {
        return Observation {
            state: "not_observed",
            detail: "Lab mode does not inspect host services",
            ..Default::default()
        };
    }
    inspect(name, expected_config).unwrap_or(Observation {
        state: "unknown",
        detail: "Exact process, configuration or socket ownership could not be established",
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_arguments_refuse_overrides_and_wrong_family_lease_state() {
        let binary = Path::new("/usr/sbin/dnsmasq");
        let arguments = b"dnsmasq\0--conf-file=/run/aegis/dhcpv6.conf\0--pid-file=/run/aegis/dhcpv6.pid\0--user=nobody\0--group=nogroup\0--dhcp-leasefile=/var/lib/aegis/dhcp/leases6\0";
        assert!(exact_arguments("dhcpv6", arguments, binary));
        let mut overridden = arguments.to_vec();
        overridden.extend_from_slice(b"--dhcp-leasefile=/run/foreign-leases\0");
        assert!(!exact_arguments("dhcpv6", &overridden, binary));
        let wrong_family = String::from_utf8(arguments.to_vec())
            .unwrap()
            .replace("/dhcp/leases6", "/dhcp/leases");
        assert!(!exact_arguments("dhcpv6", wrong_family.as_bytes(), binary));
        let wrong_user = String::from_utf8(arguments.to_vec())
            .unwrap()
            .replace("--user=nobody", "--user=root");
        assert!(!exact_arguments("dhcpv6", wrong_user.as_bytes(), binary));
        assert!(!exact_arguments(
            "dhcpv6",
            &arguments[..arguments.len() - 1],
            binary
        ));
        assert!(!exact_arguments("dnsmasq", arguments, binary));
    }

    fn table(port: u16, inode: u64, state: &str) -> Vec<u8> {
        format!("  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n 0: 00000000:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 0 0 {inode} 2 0\n").into_bytes()
    }
    #[test]
    fn foreign_socket_and_wrong_family_port_do_not_prove_service() {
        let owned = BTreeSet::from([42]);
        assert!(!owns_socket(&table(547, 43, "07"), &owned, 547, false).unwrap());
        assert!(!owns_socket(&table(53, 42, "07"), &owned, 547, false).unwrap());
        assert!(owns_socket(&table(547, 42, "07"), &owned, 547, false).unwrap());
        assert!(!owns_socket(&table(53, 42, "01"), &owned, 53, true).unwrap());
        assert!(owns_socket(&table(53, 42, "0A"), &owned, 53, true).unwrap());
        assert!(owns_socket(b"header\ntruncated\n", &owned, 547, false).is_err());
    }
    #[test]
    fn process_clock_handles_opaque_comm_and_refuses_malformed_uid() {
        let mut data = b"12 (opaque\xff ) name) S ".to_vec();
        data.extend_from_slice(format!("{} 123 0\n", vec!["1"; 18].join(" ")).as_bytes());
        assert_eq!(process_clock(&data).unwrap(), Some(123));
        assert!(process_clock(b"12 (x) Q 0").is_err());
        assert!(effective_uid(b"Uid:\t0 65534 65534 65534\nUid:\t0 0 0 0\n").is_err());
        assert!(effective_uid(b"Uid:\t0 65534 0\n").is_err());
        assert_eq!(
            effective_uid(b"Name:\topaque\xff\nUid:\t0 65534 65534 65534\n").unwrap(),
            65534
        );
    }
}
