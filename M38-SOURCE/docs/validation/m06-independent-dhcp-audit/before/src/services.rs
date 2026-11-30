//! Bounded, read-only service observations and native candidate validation.
//! Service mutation remains in Runtime's serialized, confirmed network transaction.

use crate::{policy::Policy, runtime, storage};
use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr},
    path::Path,
    process::{Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

const MAX_LEASE_BYTES: u64 = 1024 * 1024;
const MAX_LEASES: usize = 2048;
/// Readback location selected explicitly by the controlled appliance launcher.
pub const DHCP_LEASE_FILE: &str = "/var/lib/aegis/dhcp/leases";

/// Only regular files are accepted. O_NONBLOCK also prevents a replaced FIFO
/// from blocking the privileged controller before the metadata check.
fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        bail!("service data is not a regular file or exceeds its size limit");
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        bail!("service data exceeds its size limit");
    }
    Ok(data)
}

/// Parse only dnsmasq's DHCPv4 lease records. DHCPv6 DUID records and malformed
/// or oversized lines are counted as skipped, never presented as active leases.
pub fn parse_leases(data: &[u8], policy: &Policy, at: u64) -> Value {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut truncated = data.len() as u64 > MAX_LEASE_BYTES;
    let bounded = &data[..data.len().min(MAX_LEASE_BYTES as usize)];
    let mut seen = BTreeSet::new();
    for line in bounded.split(|c| *c == b'\n') {
        if line.is_empty() {
            continue;
        }
        if entries.len() == MAX_LEASES {
            truncated = true;
            break;
        }
        if line.len() > 1024 {
            skipped += 1;
            continue;
        }
        let Ok(text) = std::str::from_utf8(line) else {
            skipped += 1;
            continue;
        };
        let parts = text.split_ascii_whitespace().collect::<Vec<_>>();
        if parts.len() != 5 {
            skipped += 1;
            continue;
        }
        let (Ok(expiry), Ok(address)) = (parts[0].parse::<u64>(), parts[2].parse::<Ipv4Addr>())
        else {
            skipped += 1;
            continue;
        };
        let mac = parts[1].to_ascii_lowercase();
        if !crate::policy::valid_mac(&mac)
            || address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address == Ipv4Addr::BROADCAST
            || parts[3].len() > 253
            || !parts[3]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._*".contains(&b))
            || !seen.insert((mac.clone(), address))
        {
            skipped += 1;
            continue;
        }
        let matching_interfaces = policy
            .dhcp
            .iter()
            .filter(|pool| {
                policy.interfaces.iter().any(|iface| {
                    iface.name == pool.interface
                        && iface.addresses.iter().any(|n| {
                            n.parse::<IpNet>()
                                .map(|net| net.contains(&IpAddr::V4(address)))
                                .unwrap_or(false)
                        })
                })
            })
            .map(|p| p.interface.as_str())
            .collect::<Vec<_>>();
        let interface = if matching_interfaces.len() == 1 {
            Some(matching_interfaces[0])
        } else {
            None
        };
        let reserved = policy.dhcp_reservations.iter().any(|r| {
            Some(r.interface.as_str()) == interface
                && r.mac.eq_ignore_ascii_case(&mac)
                && r.address == address.to_string()
        });
        entries.push(json!({
            "mac":mac, "address":address.to_string(),
            "hostname":if parts[3] == "*" { "" } else { parts[3] },
            "interface":interface, "reserved":reserved,
            "expires_at":if expiry == 0 { None } else { Some(expiry) },
            "remaining_seconds":if expiry == 0 { None } else { Some(expiry.saturating_sub(at)) },
            "active":expiry == 0 || expiry > at,
        }));
    }
    let active = entries.iter().filter(|v| v["active"] == true).count();
    json!({"available":true,"entries":entries,"active":active,"skipped":skipped,"truncated":truncated,"limit":MAX_LEASES,"observed_at":at})
}

fn dnsmasq_process(enabled: bool, pid_path: &str, config_argument: &[u8]) -> Value {
    let pid_data = match read_regular(Path::new(pid_path), 64) {
        Ok(data) => data,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return json!({"available":true,"enabled":enabled,"state":"stopped"});
        }
        Err(_) => {
            return json!({"available":false,"enabled":enabled,"state":"unknown","reason":"Service PID information is unavailable"})
        }
    };
    let pid = match std::str::from_utf8(&pid_data)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
    {
        Some(pid) if pid > 1 && pid <= i32::MAX as u32 => pid,
        _ => {
            return json!({"available":false,"enabled":enabled,"state":"unknown","reason":"Service PID information is invalid"})
        }
    };
    let comm_path = format!("/proc/{pid}/comm");
    let command_path = format!("/proc/{pid}/cmdline");
    let (comm, command) = match (
        read_regular(Path::new(&comm_path), 256),
        read_regular(Path::new(&command_path), 16384),
    ) {
        (Ok(comm), Ok(command)) => (comm, command),
        (Err(error), _)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return json!({"available":true,"enabled":enabled,"state":"stopped","reason":"Recorded service process has exited"});
        }
        _ => {
            return json!({"available":false,"enabled":enabled,"state":"unknown","reason":"Service process information is unavailable"})
        }
    };
    let is_service = std::str::from_utf8(&comm)
        .map(|v| v.trim() == "dnsmasq")
        .unwrap_or(false)
        && command.split(|b| *b == 0).any(|arg| arg == config_argument);
    if is_service {
        json!({"available":true,"enabled":enabled,"state":"running","pid":pid})
    } else {
        json!({"available":true,"enabled":enabled,"state":"stopped","reason":"Recorded PID does not identify the managed dnsmasq process"})
    }
}

pub fn status(policy: &Policy, live: bool) -> Value {
    let enabled = crate::extensions::dnsmasq_required(policy);
    let (process, leases) = if live {
        let leases = match read_regular(Path::new(DHCP_LEASE_FILE), MAX_LEASE_BYTES) {
            Ok(data) => parse_leases(&data, policy, runtime::now()),
            Err(error) => {
                json!({"available":false,"entries":[],"skipped":0,"truncated":false,"reason":format!("DHCP lease data is unavailable: {error}")})
            }
        };
        (
            dnsmasq_process(
                enabled,
                "/run/aegis/dnsmasq.pid",
                b"--conf-file=/run/aegis/dnsmasq.conf",
            ),
            leases,
        )
    } else {
        (
            json!({"available":false,"enabled":enabled,"state":"unavailable","reason":"Lab mode does not inspect host services"}),
            json!({"available":false,"entries":[],"skipped":0,"truncated":false,"reason":"Lab mode does not inspect host DHCP leases"}),
        )
    };
    let mode = if !policy.dns.system_resolver_enabled() {
        "disabled"
    } else if policy.dns.dedicated_system_resolver_enabled() {
        "dedicated"
    } else {
        "shared"
    };
    let mut system_dns = match mode {
        "shared" => process.clone(),
        "dedicated" if live => dnsmasq_process(
            true,
            "/run/aegis/system-dns.pid",
            b"--conf-file=/run/aegis/system-dns.conf",
        ),
        "dedicated" => {
            json!({"available":false,"state":"unavailable","reason":"Lab mode does not inspect host services"})
        }
        _ => json!({"available":live,"state":"disabled"}),
    };
    system_dns["enabled"] = json!(policy.dns.system_resolver_enabled());
    system_dns["mode"] = json!(mode);
    system_dns["binding"] = json!("loopback");
    system_dns["dhcp_lease_name_sharing"] = json!(mode == "shared");
    if mode == "dedicated" {
        system_dns["limitation"] = json!("The dedicated router resolver uses configured records and upstreams; dynamic DHCP lease names are not shared with the DHCP-only instance");
    }
    json!({
        "policy_revision":policy.revision,"dns":policy.dns,"dhcp":policy.dhcp,
        "dhcp_reservations":policy.dhcp_reservations,"dnsmasq":process,"system_dns":system_dns,"dns_capabilities":dns_capabilities(policy, live),"leases":leases,
        "inspection":{"enabled":policy.ips.enabled,"interfaces":policy.ips.interfaces,"queue_num":policy.ips.queue_num,"fail_open":policy.ips.fail_open,"scope":"routed_forwarded_ipv4_ipv6"}
    })
}

fn dnsmasq_binary() -> Option<&'static Path> {
    ["/usr/sbin/dnsmasq", "/usr/bin/dnsmasq", "/sbin/dnsmasq"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
}

/// A bounded version probe only; this never starts a DNS listener or DHCP server.
fn native_version(binary: &Path) -> Result<Vec<u8>> {
    let mut child = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .spawn()
        .context("cannot inspect dnsmasq build")?;
    let result = (|| -> Result<Vec<u8>> {
        let mut stdout = child
            .stdout
            .take()
            .context("dnsmasq version output is unavailable")?;
        #[cfg(unix)]
        {
            let descriptor = stdout.as_raw_fd();
            let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
            if flags < 0
                || unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                bail!("cannot bound dnsmasq version output");
            }
        }
        #[cfg(not(unix))]
        bail!("bounded native version observation requires a Unix appliance");
        let start = Instant::now();
        let mut output = Vec::new();
        let mut exited = None;
        let mut eof = false;
        loop {
            let mut bytes = [0u8; 1024];
            loop {
                match stdout.read(&mut bytes) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(count) => {
                        output.extend_from_slice(&bytes[..count]);
                        if output.len() > 16384 {
                            bail!("dnsmasq version output is oversized");
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            if exited.is_none() {
                exited = child.try_wait()?;
            }
            if let Some(status) = exited {
                if !status.success() {
                    bail!("dnsmasq version probe failed");
                }
                if eof {
                    return Ok(output);
                }
            }
            if start.elapsed() >= Duration::from_secs(2) {
                bail!("dnsmasq version probe timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    result
}

fn parse_dnsmasq_build(data: &[u8]) -> Value {
    let text = String::from_utf8_lossy(data);
    let version = text.lines().find_map(|line| {
        line.strip_prefix("Dnsmasq version ")
            .and_then(|suffix| suffix.split_ascii_whitespace().next())
            .filter(|value| {
                !value.is_empty()
                    && value.len() <= 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
            })
    });
    let options = text
        .lines()
        .find_map(|line| line.strip_prefix("Compile time options: "));
    let supported = options.and_then(|line| {
        let enabled = line.split_ascii_whitespace().any(|word| word == "DNSSEC");
        let disabled = line
            .split_ascii_whitespace()
            .any(|word| word == "no-DNSSEC");
        match (enabled, disabled) {
            (true, false) => Some(true),
            (false, true) => Some(false),
            _ => None,
        }
    });
    json!({"available":version.is_some() && options.is_some(),"version":version,"dnssec_supported":supported,"observed_at":runtime::now()})
}

fn native_dns_build() -> Value {
    // The native executable is immutable within an appliance image. Refreshing
    // it requires the same controller restart as any appliance software update.
    static BUILD: OnceLock<Value> = OnceLock::new();
    BUILD.get_or_init(|| {
        let Some(binary) = dnsmasq_binary() else {
            return json!({"available":false,"version":null,"dnssec_supported":null,"reason":"The native dnsmasq binary is unavailable","observed_at":runtime::now()});
        };
        match native_version(binary) {
            Ok(data) => parse_dnsmasq_build(&data),
            Err(_) => json!({"available":false,"version":null,"dnssec_supported":null,"reason":"The bounded native dnsmasq build probe failed","observed_at":runtime::now()}),
        }
    }).clone()
}

fn contains_trust_anchors(data: &[u8]) -> bool {
    std::str::from_utf8(data).ok().is_some_and(|text| {
        text.lines().any(|line| {
            line.trim()
                .strip_prefix("trust-anchor=")
                .is_some_and(|value| !value.trim().is_empty() && !value.trim().starts_with('#'))
        })
    })
}

fn dns_capabilities(policy: &Policy, live: bool) -> Value {
    let build = if live {
        native_dns_build()
    } else {
        json!({"available":false,"version":null,"dnssec_supported":null,"reason":"Lab mode does not inspect host service capabilities"})
    };
    let anchors = if live {
        match read_regular(Path::new("/etc/dnsmasq.d/trust-anchors.conf"), 256 * 1024) {
            Ok(data) => Some(contains_trust_anchors(&data)),
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                Some(false)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    let supported = build["dnssec_supported"]
        .as_bool()
        .filter(|_| build["available"] == true);
    let state = match (supported, anchors) {
        (Some(false), _) => "unsupported_build",
        (Some(true), Some(false)) => "missing_trust_anchors",
        (Some(true), Some(true)) => "ready_for_native_validation",
        _ => "unavailable",
    };
    json!({
        "build":build,"local_record_types":["A","AAAA","CNAME","PTR","SRV","TXT"],"conditional_forwarding":true,
        "dnssec":{"configured":policy.dns.dnssec,"build_supported":supported,"trust_anchors_present":anchors,
            "ready_for_native_validation":state == "ready_for_native_validation","state":state,
            "cryptographic_validation_tested":false,
            "scope":"Build support and anchor-file presence only; activation still requires native configuration validation, valid trust anchors and a correct system clock"}
    })
}

/// dnsmasq --test parses the exact candidate without binding sockets, creating
/// leases or starting another server. Paths and arguments are controller-owned.
pub fn validate_native_config(dir: &Path, config: &str) -> Result<()> {
    let binary = dnsmasq_binary()
        .context("dnsmasq is unavailable; service configuration cannot be validated")?;
    let config_path = dir.join(format!(".dnsmasq-candidate-{:016x}", rand::random::<u64>()));
    let error_path = dir.join(format!(".dnsmasq-error-{:016x}", rand::random::<u64>()));
    let result = (|| -> Result<()> {
        let mut candidate = storage::private_file(&config_path, true)?;
        candidate.write_all(config.as_bytes())?;
        candidate.sync_all()?;
        drop(candidate);
        let error_file = storage::private_file(&error_path, true)?;
        let mut child = Command::new(binary)
            .arg("--test")
            .arg(format!("--conf-file={}", config_path.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(error_file)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .spawn()
            .context("cannot start dnsmasq configuration validation")?;
        let start = Instant::now();
        let exit = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < Duration::from_secs(8) => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("dnsmasq configuration validation timed out");
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.into());
                }
            }
        };
        if !exit.success() {
            let data = read_regular(&error_path, 16384).unwrap_or_default();
            let message = String::from_utf8_lossy(&data);
            bail!("dnsmasq rejected configuration: {}", message.trim());
        }
        Ok(())
    })();
    let _ = fs::remove_file(config_path);
    let _ = fs::remove_file(error_path);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnssec_observation_distinguishes_native_support_from_an_unverified_config_switch() {
        for (options, expected) in [
            ("IPv6 DHCP DNSSEC", Some(true)),
            ("IPv6 DHCP no-DNSSEC", Some(false)),
            ("IPv6 DHCP DNSSEC no-DNSSEC", None),
            ("IPv6 DHCP", None),
        ] {
            let data = format!(
                "Dnsmasq version 2.90 Copyright example\nCompile time options: {options}\n"
            );
            let observed = parse_dnsmasq_build(data.as_bytes());
            assert_eq!(observed["available"], true);
            assert_eq!(observed["version"], "2.90");
            assert_eq!(observed["dnssec_supported"].as_bool(), expected);
        }
        assert_eq!(
            parse_dnsmasq_build(b"unrecognized native output")["available"],
            false
        );
        assert!(!contains_trust_anchors(b"# trust-anchor=.,1,2,3,4\n"));
        assert!(!contains_trust_anchors(b"trust-anchor=\n"));
        assert!(!contains_trust_anchors(b"trust-anchor= # only a comment\n"));
        // Presence is an observation, not cryptographic or syntax validation.
        assert!(contains_trust_anchors(
            b" trust-anchor=.,20326,8,2,digest\n"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn native_version_probe_is_read_only_and_rejects_oversized_output() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("dnsmasq-fixture");
        fs::write(&binary, b"#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = --version ] || exit 19\nprintf 'Dnsmasq version 2.90\\nCompile time options: no-DNSSEC\\n'\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        let data = native_version(&binary).unwrap();
        assert_eq!(parse_dnsmasq_build(&data)["dnssec_supported"], false);
        fs::write(&binary, b"#!/bin/sh\nwhile :; do printf '0123456789012345678901234567890123456789012345678901234567890123456789'; done\n").unwrap();
        assert!(native_version(&binary)
            .unwrap_err()
            .to_string()
            .contains("oversized"));
    }

    #[test]
    fn observed_files_reject_symlinks_and_nonregular_files() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("leases");
        fs::write(&data, b"fixture").unwrap();
        assert_eq!(read_regular(&data, 7).unwrap(), b"fixture");
        assert!(read_regular(&data, 6).is_err());
        assert!(read_regular(dir.path(), 1024).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&data, &link).unwrap();
            assert!(read_regular(&link, 1024).is_err());
            let fifo = dir.path().join("fifo");
            let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            assert!(read_regular(&fifo, 1024).is_err());
        }
    }
}
