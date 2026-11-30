//! Bounded service observations, native validation and core recovery reservations.
//! Service mutation remains in Runtime's serialized, confirmed network transaction.

mod native;
mod recovery;
pub(crate) use recovery::reserve_core_recovery;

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
pub const DHCPV6_LEASE_FILE: &str = "/var/lib/aegis/dhcp/leases6";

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

/// Observe only DHCPv6 address leases from the independent IPv6 engine. A
/// saved, unexpired lease is historical state, never evidence of a live server.
pub fn parse_ipv6_leases(data: &[u8], policy: &Policy, at: u64) -> Value {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut truncated = data.len() as u64 > MAX_LEASE_BYTES;
    let mut seen = BTreeSet::new();
    for line in data[..data.len().min(MAX_LEASE_BYTES as usize)].split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if entries.len() >= MAX_LEASES {
            truncated = true;
            break;
        }
        let Ok(text) = std::str::from_utf8(line) else {
            skipped += 1;
            continue;
        };
        if line.len() > 2048 {
            skipped += 1;
            continue;
        }
        let fields = text.split_ascii_whitespace().collect::<Vec<_>>();
        let valid_duid = |s: &str| {
            s.len() >= 5
                && s.len() <= 767
                && s.split(':')
                    .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        if fields.len() == 2 && fields[0] == "duid" && valid_duid(fields[1]) {
            continue;
        }
        if fields.len() != 5 {
            skipped += 1;
            continue;
        }
        let (Ok(expiry), Ok(iaid), Ok(address)) = (
            fields[0].parse::<u64>(),
            fields[1].parse::<u32>(),
            fields[2].parse::<std::net::Ipv6Addr>(),
        ) else {
            skipped += 1;
            continue;
        };
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || !valid_duid(fields[4])
            || fields[3].len() > 253
            || !fields[3]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._*".contains(&b))
            || !seen.insert((iaid, address, fields[4].to_ascii_lowercase()))
        {
            skipped += 1;
            continue;
        }
        let interfaces = policy
            .advanced
            .ipv6
            .iter()
            .filter(|row| {
                policy.interfaces.iter().any(|iface| {
                    iface.name == row.interface
                        && iface.addresses.iter().any(|prefix| {
                            prefix
                                .parse::<IpNet>()
                                .is_ok_and(|n| n.contains(&IpAddr::V6(address)))
                        })
                })
            })
            .map(|row| row.interface.as_str())
            .collect::<Vec<_>>();
        entries.push(json!({"address":address.to_string(),"iaid":iaid,"duid":fields[4].to_ascii_lowercase(),
            "hostname":if fields[3]=="*" {""}else{fields[3]},"interface":if interfaces.len()==1 {Some(interfaces[0])}else{None},
            "expires_at":if expiry==0 {None}else{Some(expiry)},"active":expiry==0||expiry>at,
            "remaining_seconds":if expiry==0 {None}else{Some(expiry.saturating_sub(at))}}));
    }
    let active = entries.iter().filter(|v| v["active"] == true).count();
    json!({"available":true,"entries":entries,"active":active,"skipped":skipped,"truncated":truncated,"limit":MAX_LEASES,"observed_at":at,"scope":"DHCPv6 address lease records; no IA_PD server or live-listener inference"})
}

fn service_row(
    enabled: bool,
    configured_interfaces: Vec<String>,
    interfaces: Vec<String>,
    observed: &native::Observation,
    socket: bool,
    is_ra: bool,
    same_port_other_role: bool,
) -> Value {
    let configured = !configured_interfaces.is_empty();
    let eligible = !interfaces.is_empty();
    let ready = observed.state == "running" && socket;
    let (state, detail) = if !enabled {
        (
            "disabled",
            "Service is disabled; its configuration is retained",
        )
    } else if !configured {
        (
            "not_configured",
            "No interface configuration exists for this service",
        )
    } else if !eligible {
        (
            "no_enabled_interfaces",
            "Service settings are retained, but no eligible interface row is enabled",
        )
    } else if observed.state == "not_observed" {
        ("not_observed", observed.detail)
    } else if observed.state != "running" {
        (observed.state, observed.detail)
    } else if !socket {
        (
            "not_listening",
            "Managed process has no observed socket for this service",
        )
    } else if is_ra {
        ("running", "Managed RA configuration and owned ICMPv6 socket observed; no transmitted advertisement is inferred")
    } else {
        (
            "running",
            "Managed configuration, process and protocol listener observed",
        )
    };
    json!({"enabled":enabled,"configured":configured,"eligible":eligible,"running":enabled && configured && eligible && ready,
        "listening":if is_ra {Value::Null} else {json!(enabled && configured && eligible && socket)},"state":state,"detail":detail,
        "process_listener_present":if is_ra {Value::Null} else {json!(socket)},
        "pid":observed.pid,"configured_interfaces":configured_interfaces,
        "eligible_interfaces":interfaces,"interfaces":interfaces,"process_state":observed.state,
        "unexpected_listener":!is_ra && !same_port_other_role && (!enabled || !configured || !eligible) && socket})
}

fn observe_engines(
    policy: &Policy,
    live: bool,
) -> (
    native::Observation,
    native::Observation,
    native::Observation,
) {
    let unknown = || native::Observation {
        state: "unknown",
        detail: "Desired service configuration is invalid",
        ..Default::default()
    };
    let core = crate::policy::compile_dnsmasq(policy)
        .map(|c| native::observe("dnsmasq", c.as_bytes(), live))
        .unwrap_or_else(|_| unknown());
    let ipv6 = crate::policy::compile_dhcpv6(policy)
        .map(|c| native::observe("dhcpv6", c.as_bytes(), live))
        .unwrap_or_else(|_| unknown());
    let system = crate::policy::compile_system_dns(policy)
        .map(|c| native::observe("system-dns", c.as_bytes(), live))
        .unwrap_or_else(|_| unknown());
    (core, ipv6, system)
}

fn health_from(
    policy: &Policy,
    core: &native::Observation,
    ipv6: &native::Observation,
    system: &native::Observation,
) -> bool {
    let v4_relay = policy
        .advanced
        .dhcp_relay
        .iter()
        .any(|r| r.enabled && !r.local_address.contains(':'));
    let v6_relay = policy
        .advanced
        .dhcp_relay
        .iter()
        .any(|r| r.enabled && r.local_address.contains(':'));
    let v4_server = policy.dhcpv4_server_enabled() && !policy.dhcp.is_empty();
    let v6_server = policy.advanced.dhcpv6_server_enabled()
        && policy
            .advanced
            .ipv6
            .iter()
            .any(|r| r.enabled && r.mode != crate::advanced::RaMode::Slaac);
    let ra = policy.advanced.router_advertisements_enabled()
        && policy.advanced.ipv6.iter().any(|r| r.enabled);
    (if crate::extensions::dnsmasq_required(policy) {
        core.state == "running"
    } else {
        core.state == "stopped"
    }) && (!policy.dns.enabled || core.dns)
        && (!(v4_server || v4_relay) || core.dhcpv4)
        && (if crate::extensions::dhcpv6_required(policy) {
            ipv6.state == "running"
        } else {
            ipv6.state == "stopped"
        })
        && (!(v6_server || v6_relay) || ipv6.dhcpv6)
        && (!ra || ipv6.icmpv6)
        && (if policy.dns.dedicated_system_resolver_enabled() {
            system.state == "running" && system.dns
        } else {
            system.state == "stopped"
        })
        && ((v4_server || v4_relay) || !core.dhcpv4)
        && ((v6_server || v6_relay) || !ipv6.dhcpv6)
}

/// Startup, ongoing recovery and update/restore health use the same family
/// observations. This function is called only on the dedicated live appliance.
pub fn healthy(policy: &Policy) -> bool {
    let (core, ipv6, system) = observe_engines(policy, true);
    health_from(policy, &core, &ipv6, &system)
}

fn ipv6_effective_modes(policy: &Policy) -> Vec<Value> {
    use crate::advanced::RaMode;

    policy
        .advanced
        .ipv6
        .iter()
        .map(|row| {
            let dhcp =
                row.enabled && policy.advanced.dhcpv6_server_enabled() && row.mode != RaMode::Slaac;
            let ra = row.enabled && policy.advanced.router_advertisements_enabled();
            let dhcpv6_mode = if !dhcp {
                "disabled"
            } else if row.mode == RaMode::Stateful {
                "stateful_ia_na"
            } else {
                "stateless_information"
            };
            let ra_mode = if !ra {
                "disabled"
            } else if !dhcp || row.mode == RaMode::Slaac {
                "slaac"
            } else if row.mode == RaMode::Stateful {
                "stateful"
            } else {
                "stateless"
            };
            json!({"interface":row.interface,"configured_mode":row.mode,
            "configured_enabled":row.enabled,"dhcpv6_mode":dhcpv6_mode,
            "ra_mode":ra_mode,"ra_slaac_fallback":ra && !dhcp && row.mode != RaMode::Slaac})
        })
        .collect()
}

pub fn status(policy: &Policy, live: bool) -> Value {
    let (core, ipv6, system) = observe_engines(policy, live);
    let v4_interfaces = policy
        .dhcp
        .iter()
        .map(|p| p.interface.clone())
        .collect::<Vec<_>>();
    let v6_interfaces = policy
        .advanced
        .ipv6
        .iter()
        .filter(|r| r.enabled && r.mode != crate::advanced::RaMode::Slaac)
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let v6_configured_interfaces = policy
        .advanced
        .ipv6
        .iter()
        .filter(|r| r.mode != crate::advanced::RaMode::Slaac)
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let ra_interfaces = policy
        .advanced
        .ipv6
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let ra_configured_interfaces = policy
        .advanced
        .ipv6
        .iter()
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let v4_relays = policy
        .advanced
        .dhcp_relay
        .iter()
        .filter(|r| r.enabled && !r.local_address.contains(':'))
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let v4_configured_relays = policy
        .advanced
        .dhcp_relay
        .iter()
        .filter(|r| !r.local_address.contains(':'))
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let v6_relays = policy
        .advanced
        .dhcp_relay
        .iter()
        .filter(|r| r.enabled && r.local_address.contains(':'))
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let v6_configured_relays = policy
        .advanced
        .dhcp_relay
        .iter()
        .filter(|r| r.local_address.contains(':'))
        .map(|r| r.interface.clone())
        .collect::<Vec<_>>();
    let leases = if live {
        match read_regular(Path::new(DHCP_LEASE_FILE), MAX_LEASE_BYTES) {
            Ok(data) => parse_leases(&data, policy, runtime::now()),
            Err(_) => {
                json!({"available":false,"entries":[],"skipped":0,"truncated":false,"reason":"DHCPv4 lease data is unavailable"})
            }
        }
    } else {
        json!({"available":false,"entries":[],"skipped":0,"truncated":false,"reason":"Lab mode does not inspect host DHCP leases"})
    };
    let leases6 = if live {
        match read_regular(Path::new(DHCPV6_LEASE_FILE), MAX_LEASE_BYTES) {
            Ok(data) => parse_ipv6_leases(&data, policy, runtime::now()),
            Err(_) => {
                json!({"available":false,"entries":[],"skipped":0,"truncated":false,"reason":"DHCPv6 lease data is unavailable"})
            }
        }
    } else {
        json!({"available":false,"entries":[],"skipped":0,"truncated":false,"reason":"Lab mode does not inspect host DHCPv6 leases"})
    };
    let process = json!({"available":live && core.state!="unknown","enabled":crate::extensions::dnsmasq_required(policy),
        "state":if core.state=="not_observed" {"unavailable"}else{core.state},"pid":core.pid,"reason":core.detail,"role":"dns_dhcpv4"});
    let mode = if !policy.dns.system_resolver_enabled() {
        "disabled"
    } else if policy.dns.dedicated_system_resolver_enabled() {
        "dedicated"
    } else {
        "shared"
    };
    let observed_system = if mode == "shared" { &core } else { &system };
    let mut system_dns = service_row(
        policy.dns.system_resolver_enabled(),
        vec!["lo".into()],
        vec!["lo".into()],
        observed_system,
        observed_system.dns,
        false,
        false,
    );
    system_dns["available"] = json!(live && observed_system.state != "unknown");
    system_dns["mode"] = json!(mode);
    system_dns["binding"] = json!("loopback");
    system_dns["dhcp_lease_name_sharing"] = json!(mode == "shared");
    if mode == "dedicated" {
        system_dns["limitation"]=json!("The dedicated router resolver uses configured records and upstreams; dynamic DHCP lease names are not shared with the DHCP-only instance");
    }
    let v4 = service_row(
        policy.dhcpv4_server_enabled(),
        v4_interfaces.clone(),
        v4_interfaces,
        &core,
        core.dhcpv4,
        false,
        !v4_relays.is_empty(),
    );
    let mut v6 = service_row(
        policy.advanced.dhcpv6_server_enabled(),
        v6_configured_interfaces,
        v6_interfaces,
        &ipv6,
        ipv6.dhcpv6,
        false,
        !v6_relays.is_empty(),
    );
    v6["leases"] = leases6;
    v6["address_allocation"] = json!("Stateful rows provide IA_NA addresses; stateless rows provide settings only; no downstream-router IA_PD server");
    v6["prefix_delegation_server"] = json!(false);
    v6["dynamic_dns_lease_name_sharing"] = json!(false);
    v6["dynamic_dns_detail"] = json!("The independent IPv6 service keeps its own leases; dynamic DHCPv6 lease names are not imported into the core DNS service");
    let effective_modes = ipv6_effective_modes(policy);
    v6["effective_modes"] = json!(effective_modes);
    let mut ra = service_row(
        policy.advanced.router_advertisements_enabled(),
        ra_configured_interfaces,
        ra_interfaces,
        &ipv6,
        ipv6.icmpv6,
        true,
        false,
    );
    ra["effective_modes"] = json!(effective_modes);
    ra["slaac_fallback"] = json!(effective_modes
        .iter()
        .any(|mode| mode["ra_slaac_fallback"] == true));
    ra["mode_detail"] = json!("When DHCPv6 is disabled and RA remains enabled, retained stateful or stateless rows advertise SLAAC without a DHCPv6 server; configured values are retained");
    let relay4 = service_row(
        !v4_relays.is_empty(),
        v4_configured_relays,
        v4_relays,
        &core,
        core.dhcpv4,
        false,
        policy.dhcpv4_server_enabled() && !policy.dhcp.is_empty(),
    );
    let relay6 = service_row(
        !v6_relays.is_empty(),
        v6_configured_relays,
        v6_relays,
        &ipv6,
        ipv6.dhcpv6,
        false,
        v6["enabled"] == true && v6["eligible"] == true,
    );
    let dns_service = service_row(
        policy.dns.enabled,
        policy.dns.listen_interfaces.clone(),
        policy.dns.listen_interfaces.clone(),
        &core,
        core.dns,
        false,
        policy.dns.system_resolver_enabled(),
    );
    json!({"policy_revision":policy.revision,"dns":policy.dns,"dhcpv4_enabled":policy.dhcpv4_server_enabled(),
        "dhcp":policy.dhcp,"dhcp_reservations":policy.dhcp_reservations,"dnsmasq":process,"system_dns":system_dns,
        "dns_service":dns_service,
        "dhcpv4":v4,"dhcpv6":v6,"router_advertisements":ra,"dhcpv4_relay":relay4,"dhcpv6_relay":relay6,
        "dns_capabilities":dns_capabilities(policy,live),"leases":leases,
        "inspection":{"enabled":policy.ips.enabled,"interfaces":policy.ips.interfaces,"queue_num":policy.ips.queue_num,"fail_open":policy.ips.fail_open,"scope":"routed_forwarded_ipv4_ipv6"}})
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
    fn running_dns_never_proves_a_disabled_dhcp_server_or_a_missing_family_socket() {
        let observed = native::Observation {
            state: "running",
            detail: "fixture",
            pid: Some(123),
            dns: true,
            ..Default::default()
        };
        let absent = native::Observation {
            state: "stopped",
            detail: "fixture",
            ..Default::default()
        };
        let mut p = Policy::example();
        assert!(!health_from(&p, &observed, &absent, &absent));
        p.dhcpv4_enabled = Some(false);
        assert!(health_from(&p, &observed, &absent, &absent));
        let disabled = service_row(
            false,
            vec!["lan0".into()],
            vec!["lan0".into()],
            &observed,
            false,
            false,
            false,
        );
        assert_eq!(disabled["state"], "disabled");
        assert_eq!(disabled["running"], false);
        let relay_socket = native::Observation {
            dhcpv4: true,
            ..observed.clone()
        };
        let disabled = service_row(
            false,
            vec!["lan0".into()],
            vec!["lan0".into()],
            &relay_socket,
            true,
            false,
            true,
        );
        assert_eq!(disabled["running"], false);
        assert_eq!(disabled["listening"], false);
        assert_eq!(disabled["process_listener_present"], true);
        assert_eq!(disabled["unexpected_listener"], false);
        assert!(!health_from(&p, &relay_socket, &absent, &absent));
        assert!(!health_from(
            &p,
            &observed,
            &native::Observation {
                state: "unknown",
                ..Default::default()
            },
            &absent
        ));
    }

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
