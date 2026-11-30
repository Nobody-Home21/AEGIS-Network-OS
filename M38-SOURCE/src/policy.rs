//! Declarative policy model and deterministic, bounded firewall compiler.
//!
//! Only this module translates typed policy into native configuration. Neither
//! evidence text nor a model-provided command can become nftables syntax.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_RULES: usize = 2048;
pub const MAX_LIST_ENTRIES: usize = 16384;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: u32,
    pub revision: u64,
    pub hostname: String,
    pub interfaces: Vec<Interface>,
    pub management: Management,
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub granular_rules: Vec<crate::granular_firewall::Rule>,
    pub nat: Vec<NatRule>,
    pub address_lists: Vec<AddressList>,
    #[serde(default)]
    pub raw: Vec<RawRule>,
    #[serde(default)]
    pub mangle: Vec<MangleRule>,
    #[serde(default)]
    pub service_ports: Vec<ServicePort>,
    pub ai: AutonomyPolicy,
    pub dns: DnsConfig,
    /// Explicit service intent. Legacy policies inferred activation from their
    /// pool list; an explicit false retains every configured pool/reservation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcpv4_enabled: Option<bool>,
    pub dhcp: Vec<DhcpPool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_reservations: Vec<DhcpReservation>,
    pub ips: IpsConfig,
    #[serde(default)]
    pub geo: crate::geo::GeoConfig,
    #[serde(default)]
    pub qos: crate::qos::QosConfig,
    #[serde(default)]
    pub utm: crate::utm::UtmConfig,
    #[serde(default)]
    pub advanced: crate::advanced::AdvancedConfig,
    #[serde(default)]
    pub adaptive: crate::adaptive::AdaptiveConfig,
    #[serde(default, skip_serializing_if = "crate::sdwan::is_disabled")]
    pub sdwan: crate::sdwan::SdwanConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub name: String,
    pub zone: String,
    pub addresses: Vec<String>,
    pub dhcp_client: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Management {
    pub interface: String,
    #[serde(default)]
    pub additional_interfaces: Vec<String>,
    pub networks: Vec<String>,
    pub https_port: u16,
    pub ssh_enabled: bool,
    #[serde(default)]
    pub ssh: crate::ssh::SshConfig,
}

/// Compatibility for persisted policy only. Before the managed server existed,
/// this boolean merely admitted port 22 through the firewall and carried no
/// authentication configuration. It must never implicitly start a new server.
/// API requests use ordinary typed deserialization and validation instead.
pub fn migrate_legacy_ssh_policy(policy: &mut serde_json::Value) -> bool {
    let Some(management) = policy
        .get_mut("management")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return false;
    };
    if management.contains_key("ssh")
        || management
            .get("ssh_enabled")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
    {
        return false;
    }
    management.insert("ssh_enabled".into(), serde_json::Value::Bool(false));
    management.insert(
        "ssh".into(),
        serde_json::json!(crate::ssh::SshConfig::default()),
    );
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub chain: String,
    pub action: String,
    pub family: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub in_interface: String,
    #[serde(default)]
    pub out_interface: String,
    pub protocol: String,
    #[serde(default)]
    pub source_ports: Vec<u16>,
    #[serde(default)]
    pub destination_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_port_ranges: Vec<PortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_port_ranges: Vec<PortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connection_states: Vec<String>,
    pub log: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NatRule {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub in_interface: String,
    #[serde(default)]
    pub out_interface: String,
    pub protocol: String,
    pub destination_port: Option<u16>,
    #[serde(default)]
    pub to_address: String,
    pub to_port: Option<u16>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AddressList {
    pub name: String,
    pub family: String,
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RawRule {
    pub id: String,
    pub family: String,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    pub protocol: String,
    pub action: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MangleRule {
    pub id: String,
    pub family: String,
    pub chain: String,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    pub protocol: String,
    pub action: String,
    pub value: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServicePort {
    pub name: String,
    pub helper: String,
    pub family: String,
    pub protocol: String,
    pub in_interface: String,
    pub source: String,
    pub destination: String,
    pub port: u16,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AutonomyPolicy {
    pub mode: String,
    pub allowed_zones: Vec<String>,
    pub protected_networks: Vec<String>,
    pub max_duration_seconds: u64,
    pub max_active_actions: usize,
    pub evidence_max_age_seconds: u64,
    pub min_severity: u8,
    pub required_evidence_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    pub enabled: bool,
    /// Router-local DNS is independently controlled. Omission preserves the
    /// older shared-switch intent, including an explicitly disabled resolver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_enabled: Option<bool>,
    pub listen_interfaces: Vec<String>,
    pub upstream_servers: Vec<String>,
    pub local_domain: String,
    pub local_records: Vec<DnsRecord>,
    pub dnssec: bool,
    #[serde(
        default = "default_dns_cache_size",
        skip_serializing_if = "default_cache"
    )]
    pub cache_size: u32,
    #[serde(default, skip_serializing_if = "zero")]
    pub local_ttl: u32,
    #[serde(
        default = "automatic_dns_listen",
        skip_serializing_if = "automatic_listen"
    )]
    pub listen_mode: String,
    #[serde(default = "dhcp_dns_upstreams", skip_serializing_if = "dhcp_upstreams")]
    pub upstream_mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<DnsAlias>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ptr_records: Vec<DnsPtrRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub srv_records: Vec<DnsSrvRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub txt_records: Vec<DnsTxtRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_zones: Vec<DnsForwardZone>,
}

impl DnsConfig {
    pub fn system_resolver_enabled(&self) -> bool {
        self.client_enabled.unwrap_or(self.enabled)
    }

    pub fn dedicated_system_resolver_enabled(&self) -> bool {
        self.system_resolver_enabled() && !self.enabled
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsAlias {
    pub name: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsPtrRecord {
    pub address: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsSrvRecord {
    pub name: String,
    pub target: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsTxtRecord {
    pub name: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsForwardZone {
    pub domain: String,
    pub servers: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private_answers: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

fn default_dns_cache_size() -> u32 {
    1024
}
fn default_cache(value: &u32) -> bool {
    *value == default_dns_cache_size()
}
fn zero(value: &u32) -> bool {
    *value == 0
}
fn automatic_dns_listen() -> String {
    "automatic".into()
}
fn automatic_listen(value: &String) -> bool {
    value == "automatic"
}
fn dhcp_dns_upstreams() -> String {
    "dhcp".into()
}
fn dhcp_upstreams(value: &String) -> bool {
    value == "dhcp"
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    pub name: String,
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DhcpPool {
    pub interface: String,
    pub start: String,
    pub end: String,
    pub lease_seconds: u64,
    pub gateway: String,
    pub dns_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classless_routes: Vec<DhcpClasslessRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DhcpClasslessRoute {
    pub destination: String,
    pub gateway: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DhcpReservation {
    pub interface: String,
    pub mac: String,
    pub address: String,
    #[serde(default)]
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IpsConfig {
    pub enabled: bool,
    pub interfaces: Vec<String>,
    pub queue_num: u16,
    pub fail_open: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub id: String,
    pub policy_revision: u64,
    pub action: String,
    pub target: String,
    pub duration_seconds: u64,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub zone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActiveAction {
    pub proposal: Proposal,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub id: String,
    pub timestamp: u64,
    pub source: String,
    pub kind: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub severity: u8,
    pub summary: String,
}

fn ensure(ok: bool, message: impl Into<String>) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn token(s: &str, maximum: usize) -> bool {
    !s.is_empty()
        && s.len() <= maximum
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn interface_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn plain(s: &str, maximum: usize) -> bool {
    !s.is_empty() && s.len() <= maximum && !s.chars().any(|c| c.is_control())
}

fn domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn dns_owner_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
}

fn dns_srv_name(s: &str) -> bool {
    let parts = s.split('.').collect::<Vec<_>>();
    s.len() <= 253
        && parts.len() >= 3
        && parts[0].starts_with('_')
        && parts[0].len() <= 63
        && domain(&parts[0][1..])
        && ["_tcp", "_udp", "_sctp"].contains(&parts[1].to_ascii_lowercase().as_str())
        && dns_owner_name(&parts[2..].join("."))
}

fn dns_upstream(policy: &Policy, value: &str) -> Result<IpAddr, String> {
    let ip = parse_ip(value)?;
    ensure(
        !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
            && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()),
        "DNS upstream must be an unambiguous unicast IP address",
    )?;
    ensure(
        !policy
            .interfaces
            .iter()
            .flat_map(|i| &i.addresses)
            .any(|n| parse_net(n).map(|n| n.addr() == ip).unwrap_or(false)),
        "DNS upstream would create a resolver loop",
    )?;
    Ok(ip)
}

fn dns_reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let hex = format!("{:032x}", u128::from(v6));
            format!(
                "{}.ip6.arpa",
                hex.chars()
                    .rev()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(".")
            )
        }
    }
}

fn validate_dns_extensions(policy: &Policy) -> Result<(), String> {
    let dns = &policy.dns;
    ensure(
        [
            dns.local_records.len(),
            dns.aliases.len(),
            dns.ptr_records.len(),
            dns.srv_records.len(),
            dns.txt_records.len(),
        ]
        .into_iter()
        .sum::<usize>()
            <= 512,
        "At most 512 local DNS records are supported across all types",
    )?;
    let hosts = dns
        .local_records
        .iter()
        .map(|r| r.name.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let mut owners = hosts.clone();
    for record in &dns.local_records {
        owners.insert(dns_reverse_name(parse_ip(&record.address)?));
    }
    let mut ptr_addresses = BTreeSet::new();
    for record in &dns.ptr_records {
        let address = parse_ip(&record.address)?;
        ensure(
            domain(&record.target) && ptr_addresses.insert(address),
            "Invalid or duplicate PTR record",
        )?;
        if let Some(existing) = dns
            .local_records
            .iter()
            .find(|r| parse_ip(&r.address).ok() == Some(address))
        {
            ensure(
                record.target.eq_ignore_ascii_case(&existing.name),
                "An explicit PTR must agree with the first local address record's automatic PTR",
            )?;
        }
        owners.insert(dns_reverse_name(address));
    }
    let mut service_records = BTreeSet::new();
    for record in &dns.srv_records {
        ensure(
            dns_srv_name(&record.name)
                && domain(&record.target)
                && record.port != 0
                && service_records.insert((
                    record.name.to_ascii_lowercase(),
                    record.target.to_ascii_lowercase(),
                    record.port,
                    record.priority,
                    record.weight,
                )),
            "Invalid or duplicate SRV record; use _service._tcp/_udp/_sctp.domain and port 1-65535",
        )?;
        owners.insert(record.name.to_ascii_lowercase());
    }
    let mut text_records = BTreeSet::new();
    for record in &dns.txt_records {
        ensure(
            dns_owner_name(&record.name)
                && record.text.len() <= 1024
                && record.text.bytes().all(|b| (0x20..=0x7e).contains(&b))
                && text_records.insert((record.name.to_ascii_lowercase(), record.text.clone())),
            "Invalid or duplicate TXT record; text must be at most 1024 printable ASCII bytes",
        )?;
        owners.insert(record.name.to_ascii_lowercase());
    }
    for reservation in &policy.dhcp_reservations {
        if !reservation.hostname.is_empty() {
            owners.insert(reservation.hostname.to_ascii_lowercase());
            if !reservation.hostname.contains('.') {
                owners.insert(
                    format!("{}.{}", reservation.hostname, dns.local_domain).to_ascii_lowercase(),
                );
            }
        }
    }
    let mut aliases = BTreeMap::new();
    for alias in &dns.aliases {
        let name = alias.name.to_ascii_lowercase();
        ensure(
            dns_owner_name(&alias.name)
                && dns_owner_name(&alias.target)
                && !owners.contains(&name)
                && aliases
                    .insert(name, alias.target.to_ascii_lowercase())
                    .is_none(),
            "Invalid or duplicate CNAME, or CNAME conflicts with another local record",
        )?;
    }
    for name in aliases.keys() {
        let mut visited = BTreeSet::new();
        let mut target = name.as_str();
        while !hosts.contains(target) {
            ensure(visited.insert(target), "CNAME chain contains a cycle")?;
            target = aliases
                .get(target)
                .ok_or("CNAME must terminate at a configured local A or AAAA record")?;
        }
    }
    for record in &dns.srv_records {
        ensure(
            !aliases.contains_key(&record.target.to_ascii_lowercase()),
            "SRV targets must be hostnames, not configured CNAME aliases",
        )?;
    }
    ensure(
        dns.forward_zones.len() <= 32,
        "At most 32 conditional DNS zones are supported",
    )?;
    let mut zones = BTreeSet::new();
    for zone in &dns.forward_zones {
        ensure(
            dns_owner_name(&zone.domain)
                && !zone.domain.eq_ignore_ascii_case(&dns.local_domain)
                && zones.insert(zone.domain.to_ascii_lowercase())
                && (1..=8).contains(&zone.servers.len()),
            "Conditional DNS zones need a unique domain, 1-8 IP servers, and cannot replace the local domain",
        )?;
        let mut servers = BTreeSet::new();
        for server in &zone.servers {
            ensure(
                servers.insert(dns_upstream(policy, server)?),
                "Duplicate conditional DNS server",
            )?;
        }
    }
    // dnsmasq applies rebinding exceptions to a domain and all descendants,
    // independently of the most-specific forwarding server. A child cannot
    // turn a parent's exception off; require explicit acknowledgement instead
    // of presenting a child as protected when its native answers are exempt.
    for zone in dns
        .forward_zones
        .iter()
        .filter(|zone| !zone.allow_private_answers)
    {
        let child = zone.domain.to_ascii_lowercase();
        ensure(
            !dns.forward_zones.iter().any(|parent| parent.allow_private_answers
                && child.ends_with(&format!(".{}", parent.domain.to_ascii_lowercase()))),
            "A child forwarding zone cannot restore rebinding protection under a parent exception; explicitly allow its private answers or remove the parent exception",
        )?;
    }
    Ok(())
}

fn parse_ip(s: &str) -> Result<IpAddr, String> {
    let ip: IpAddr = s
        .parse()
        .map_err(|_| format!("Invalid exact IP address: {s}"))?;
    if let IpAddr::V6(v) = ip {
        ensure(
            v.to_ipv4_mapped().is_none(),
            "IPv4-mapped IPv6 addresses are not accepted",
        )?;
    }
    Ok(ip)
}

fn parse_net(s: &str) -> Result<IpNet, String> {
    let net = if s.contains('/') {
        s.parse::<IpNet>()
            .map_err(|_| format!("Invalid IP network: {s}"))?
    } else {
        IpNet::from(parse_ip(s)?)
    };
    parse_ip(&net.addr().to_string())?;
    Ok(net)
}

fn family_of(net: &IpNet) -> &'static str {
    if net.addr().is_ipv4() {
        "ip"
    } else {
        "ip6"
    }
}

fn validate_networks(items: &[String], maximum: usize) -> Result<(), String> {
    ensure(items.len() <= maximum, "Too many network entries")?;
    let mut seen = BTreeSet::new();
    for item in items {
        let net = parse_net(item)?;
        ensure(
            seen.insert(net.trunc().to_string()),
            "Duplicate network entry",
        )?;
    }
    Ok(())
}

fn interface_exists(policy: &Policy, name: &str) -> bool {
    policy.effective_interfaces().iter().any(|i| i.name == name)
}

fn validate_optional_interface(policy: &Policy, name: &str) -> Result<(), String> {
    ensure(
        name.is_empty() || interface_exists(policy, name),
        format!("Unknown interface: {name}"),
    )
}

fn selector_family(policy: &Policy, value: &str) -> Result<Option<&'static str>, String> {
    if value.is_empty() {
        return Ok(None);
    }
    if let Some(name) = value.strip_prefix('@') {
        let list = policy
            .address_lists
            .iter()
            .find(|l| l.name == name)
            .ok_or_else(|| format!("Unknown address list: {name}"))?;
        return Ok(Some(if list.family == "ip" { "ip" } else { "ip6" }));
    }
    Ok(Some(family_of(&parse_net(value)?)))
}

fn effective_family(
    policy: &Policy,
    family: &str,
    source: &str,
    destination: &str,
    protocol: &str,
) -> Result<String, String> {
    ensure(
        ["inet", "ip", "ip6"].contains(&family),
        "Family must be inet, ip or ip6",
    )?;
    ensure(
        [
            "any",
            "tcp",
            "udp",
            "icmp",
            "ipv6-icmp",
            "igmp",
            "gre",
            "esp",
            "ah",
            "sctp",
            "udplite",
            "ipip",
            "ipv6",
            "ospf",
            "pim",
            "vrrp",
        ]
        .contains(&protocol),
        "Unsupported protocol",
    )?;
    let mut result = if family == "inet" { None } else { Some(family) };
    for candidate in [
        selector_family(policy, source)?,
        selector_family(policy, destination)?,
        if ["icmp", "igmp", "ah"].contains(&protocol) {
            Some("ip")
        } else if protocol == "ipv6-icmp" {
            Some("ip6")
        } else {
            None
        },
    ]
    .into_iter()
    .flatten()
    {
        if let Some(existing) = result {
            ensure(
                existing == candidate,
                "Mixed IPv4 and IPv6 selector families",
            )?;
        }
        result = Some(candidate);
    }
    Ok(result.unwrap_or("inet").to_string())
}

fn port_list_valid(ports: &[u16]) -> bool {
    ports.len() <= 64
        && ports.iter().all(|p| *p != 0)
        && ports.iter().collect::<BTreeSet<_>>().len() == ports.len()
}

fn port_ranges_valid(ports: &[u16], ranges: &[PortRange]) -> bool {
    if !port_list_valid(ports) || ranges.len() > 32 {
        return false;
    }
    let mut intervals: Vec<(u16, u16)> = ports.iter().map(|p| (*p, *p)).collect();
    for range in ranges {
        if range.start == 0 || range.end < range.start {
            return false;
        }
        intervals.push((range.start, range.end));
    }
    intervals.sort_unstable();
    intervals.windows(2).all(|pair| pair[0].1 < pair[1].0)
}

pub(crate) fn valid_mac(value: &str) -> bool {
    if value.len() != 17 {
        return false;
    }
    let parts = value.split(':').collect::<Vec<_>>();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    let bytes = parts
        .iter()
        .map(|p| u8::from_str_radix(p, 16).unwrap())
        .collect::<Vec<_>>();
    bytes[0] & 1 == 0 && bytes.iter().any(|b| *b != 0)
}

impl Evidence {
    /// Live management imports are relabeled before ingestion. Only records
    /// from the fixed native sensor paths can support a live AI action; an
    /// operator-provided source name is not authority.
    pub(crate) fn can_authorize_live_action(&self) -> bool {
        (self.source == "suricata"
            && matches!(
                self.kind.as_str(),
                "alert" | "dns" | "flow" | "tls" | "anomaly"
            ))
            || (self.source == "clamav" && self.kind == "malware")
    }

    pub fn validate(&self) -> Result<(), String> {
        ensure(
            token(&self.id, 96),
            "Evidence id must be an ASCII identifier (1-96 bytes)",
        )?;
        ensure(self.timestamp > 0, "Evidence timestamp must be positive")?;
        ensure(plain(&self.source, 96), "Invalid evidence source")?;
        ensure(token(&self.kind, 48), "Invalid evidence kind")?;
        if !self.src_ip.is_empty() {
            parse_ip(&self.src_ip)?;
        }
        if !self.dst_ip.is_empty() {
            parse_ip(&self.dst_ip)?;
        }
        ensure(self.severity <= 10, "Evidence severity must be 0-10")?;
        ensure(
            plain(&self.summary, 4096),
            "Evidence summary must be 1-4096 bytes without control characters",
        )
    }
}

impl Policy {
    pub fn dhcpv4_server_enabled(&self) -> bool {
        self.dhcpv4_enabled.unwrap_or(!self.dhcp.is_empty())
    }

    /// Physical policy plus enabled, explicitly zoned managed VPN/tunnel devices.
    pub fn effective_interfaces(&self) -> Vec<Interface> {
        let mut interfaces = self.interfaces.clone();
        interfaces.extend(crate::advanced::virtual_interfaces(&self.advanced));
        interfaces
    }
    pub fn example() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            revision: 1,
            hostname: "aegis".into(),
            interfaces: vec![
                Interface {
                    name: "wan0".into(),
                    zone: "wan".into(),
                    addresses: vec![],
                    dhcp_client: true,
                },
                Interface {
                    name: "lan0".into(),
                    zone: "lan".into(),
                    addresses: vec!["192.168.50.1/24".into()],
                    dhcp_client: false,
                },
            ],
            management: Management {
                interface: "lan0".into(),
                additional_interfaces: vec![],
                networks: vec!["192.168.50.0/24".into()],
                https_port: 8443,
                ssh_enabled: false,
                ssh: crate::ssh::SshConfig::default(),
            },
            rules: vec![Rule {
                id: "lan-internet".into(),
                name: "LAN to internet".into(),
                chain: "forward".into(),
                action: "accept".into(),
                family: "ip".into(),
                source: "192.168.50.0/24".into(),
                destination: String::new(),
                in_interface: "lan0".into(),
                out_interface: "wan0".into(),
                protocol: "any".into(),
                source_ports: vec![],
                destination_ports: vec![],
                source_port_ranges: vec![],
                destination_port_ranges: vec![],
                connection_states: vec![],
                log: false,
                enabled: true,
            }],
            nat: vec![NatRule {
                id: "wan-masquerade".into(),
                kind: "masquerade".into(),
                source: "192.168.50.0/24".into(),
                destination: String::new(),
                in_interface: String::new(),
                out_interface: "wan0".into(),
                protocol: "any".into(),
                destination_port: None,
                to_address: String::new(),
                to_port: None,
                enabled: true,
            }],
            address_lists: vec![],
            raw: vec![],
            mangle: vec![],
            service_ports: vec![],
            ai: AutonomyPolicy {
                mode: "observe".into(),
                allowed_zones: vec!["lan".into()],
                protected_networks: vec!["192.168.50.1/32".into()],
                max_duration_seconds: 900,
                max_active_actions: 128,
                evidence_max_age_seconds: 300,
                min_severity: 7,
                required_evidence_count: 2,
            },
            dns: DnsConfig {
                enabled: true,
                client_enabled: None,
                listen_interfaces: vec!["lan0".into()],
                upstream_servers: vec!["1.1.1.1".into(), "9.9.9.9".into()],
                local_domain: "home.arpa".into(),
                local_records: vec![DnsRecord {
                    name: "aegis.home.arpa".into(),
                    address: "192.168.50.1".into(),
                }],
                dnssec: false,
                cache_size: default_dns_cache_size(),
                local_ttl: 0,
                listen_mode: automatic_dns_listen(),
                upstream_mode: dhcp_dns_upstreams(),
                aliases: vec![],
                ptr_records: vec![],
                srv_records: vec![],
                txt_records: vec![],
                forward_zones: vec![],
            },
            dhcpv4_enabled: Some(true),
            dhcp: vec![DhcpPool {
                interface: "lan0".into(),
                start: "192.168.50.100".into(),
                end: "192.168.50.199".into(),
                lease_seconds: 43200,
                gateway: "192.168.50.1".into(),
                dns_servers: vec!["192.168.50.1".into()],
                domain_name: None,
                ntp_servers: vec![],
                classless_routes: vec![],
            }],
            dhcp_reservations: vec![],
            ips: IpsConfig {
                enabled: false,
                interfaces: vec!["lan0".into()],
                queue_num: 0,
                fail_open: false,
            },
            geo: Default::default(),
            qos: Default::default(),
            utm: Default::default(),
            advanced: Default::default(),
            adaptive: Default::default(),
            sdwan: Default::default(),
            granular_rules: vec![],
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        crate::sdwan::validate(&self.sdwan, self)?;
        ensure(
            self.schema_version == SCHEMA_VERSION,
            "Unsupported policy schema version",
        )?;
        ensure(self.revision > 0, "Policy revision must be positive")?;
        ensure(token(&self.hostname, 63), "Invalid hostname")?;
        ensure(
            !self.interfaces.is_empty() && self.interfaces.len() <= 32,
            "Policy needs 1-32 interfaces",
        )?;
        let mut names = BTreeSet::new();
        let mut subnet_owners = Vec::<(IpNet, String)>::new();
        for i in &self.interfaces {
            ensure(
                interface_name(&i.name) && i.name != "lo",
                "Invalid/reserved interface name",
            )?;
            ensure(names.insert(&i.name), "Duplicate interface")?;
            ensure(token(&i.zone, 24), "Invalid zone name")?;
            validate_networks(&i.addresses, 16)?;
            // The effective appliance policy includes observed DHCP addresses.
            // Desired static/DHCP exclusivity is validated in NetworkConfig.
            for address in &i.addresses {
                ensure(
                    address.contains('/'),
                    "Interface addresses require explicit prefix length",
                )?;
                let n = parse_net(address)?;
                ensure(
                    !n.addr().is_unspecified()
                        && !n.addr().is_loopback()
                        && !n.addr().is_multicast(),
                    "Invalid interface address",
                )?;
                for (other, owner) in &subnet_owners {
                    ensure(
                        owner == &i.name
                            || !(n.contains(&other.addr()) || other.contains(&n.addr())),
                        "Overlapping routed interface subnets",
                    )?;
                }
                subnet_owners.push((n, i.name.clone()));
            }
        }
        ensure(
            self.interfaces
                .iter()
                .any(|i| i.name == self.management.interface),
            "Primary management requires a persistent network interface",
        )?;
        let mut management_names = BTreeSet::from([&self.management.interface]);
        ensure(
            self.management.additional_interfaces.len() <= 31,
            "Too many management interfaces",
        )?;
        for name in &self.management.additional_interfaces {
            ensure(
                interface_exists(self, name) && management_names.insert(name),
                "Unknown or duplicate management interface",
            )?;
        }
        ensure(
            !self.management.networks.is_empty(),
            "Management requires an explicit source network",
        )?;
        validate_networks(&self.management.networks, 32)?;
        ensure(
            self.management.https_port > 0,
            "Management port must not be zero",
        )?;
        let management_iface = self
            .interfaces
            .iter()
            .find(|i| i.name == self.management.interface)
            .unwrap();
        ensure(
            !management_iface.addresses.is_empty(),
            "Management interface requires an effective address",
        )?;
        crate::ssh::validate(&self.management.ssh, self.management.ssh_enabled)
            .map_err(|error| error.to_string())?;

        ensure(self.address_lists.len() <= 128, "Too many address lists")?;
        let mut list_names = BTreeSet::new();
        let mut entry_count = 0usize;
        for list in &self.address_lists {
            ensure(token(&list.name, 40), "Invalid address list name")?;
            ensure(list_names.insert(&list.name), "Duplicate address list name")?;
            ensure(
                ["ip", "ip6"].contains(&list.family.as_str()),
                "Address list family must be ip or ip6",
            )?;
            validate_networks(&list.entries, MAX_LIST_ENTRIES)?;
            for entry in &list.entries {
                ensure(
                    family_of(&parse_net(entry)?) == list.family,
                    "Address list contains wrong IP family",
                )?;
            }
            entry_count = entry_count.saturating_add(list.entries.len());
        }
        ensure(
            entry_count <= MAX_LIST_ENTRIES,
            "Total address list entry budget exceeded",
        )?;
        ensure(
            self.rules.len() + self.raw.len() + self.mangle.len() + self.nat.len() <= MAX_RULES,
            "Rule budget exceeded",
        )?;
        let mut ids = BTreeSet::new();
        for r in &self.rules {
            ensure(
                token(&r.id, 64) && ids.insert(r.id.clone()),
                "Invalid or duplicate rule id",
            )?;
            ensure(plain(&r.name, 128), "Invalid rule name")?;
            ensure(
                ["input", "forward", "output"].contains(&r.chain.as_str()),
                "Invalid filter chain",
            )?;
            ensure(
                ["accept", "drop", "reject"].contains(&r.action.as_str()),
                "Invalid filter action",
            )?;
            effective_family(self, &r.family, &r.source, &r.destination, &r.protocol)?;
            validate_optional_interface(self, &r.in_interface)?;
            validate_optional_interface(self, &r.out_interface)?;
            ensure(
                r.chain != "input" || r.out_interface.is_empty(),
                "Input rules cannot match output interface",
            )?;
            ensure(
                r.chain != "output" || r.in_interface.is_empty(),
                "Output rules cannot match input interface",
            )?;
            ensure(
                port_ranges_valid(&r.source_ports, &r.source_port_ranges)
                    && port_ranges_valid(&r.destination_ports, &r.destination_port_ranges),
                "Invalid, duplicate or overlapping port selectors (maximum64 ports and32 ranges per direction)",
            )?;
            ensure(
                (r.source_ports.is_empty()
                    && r.destination_ports.is_empty()
                    && r.source_port_ranges.is_empty()
                    && r.destination_port_ranges.is_empty())
                    || ["tcp", "udp", "sctp"].contains(&r.protocol.as_str()),
                "Port matching requires tcp, udp or sctp",
            )?;
            ensure(
                r.connection_states.len() <= 5
                    && r.connection_states.iter().all(|state| {
                        ["new", "established", "related", "invalid", "untracked"]
                            .contains(&state.as_str())
                    })
                    && r.connection_states.iter().collect::<BTreeSet<_>>().len()
                        == r.connection_states.len(),
                "Invalid or duplicate connection state",
            )?;
        }
        for n in &self.nat {
            ensure(
                token(&n.id, 64) && ids.insert(n.id.clone()),
                "Invalid or duplicate NAT id",
            )?;
            ensure(
                ["masquerade", "snat", "dnat", "redirect"].contains(&n.kind.as_str()),
                "Invalid NAT action",
            )?;
            ensure(
                !n.source.starts_with('@') && !n.destination.starts_with('@'),
                "NAT selectors require literal IPv4 networks",
            )?;
            effective_family(self, "ip", &n.source, &n.destination, &n.protocol)?;
            validate_optional_interface(self, &n.in_interface)?;
            validate_optional_interface(self, &n.out_interface)?;
            ensure(
                n.destination_port != Some(0) && n.to_port != Some(0),
                "NAT port cannot be zero",
            )?;
            ensure(
                (n.destination_port.is_none() && n.to_port.is_none())
                    || ["tcp", "udp"].contains(&n.protocol.as_str()),
                "NAT ports require tcp or udp",
            )?;
            if n.kind == "masquerade" {
                ensure(
                    n.to_address.is_empty() && n.to_port.is_none(),
                    "Masquerade cannot specify translation address/port",
                )?;
                ensure(
                    !n.out_interface.is_empty(),
                    "Masquerade requires an output interface",
                )?;
            } else if n.kind == "redirect" {
                ensure(
                    n.to_address.is_empty() && n.to_port.is_some(),
                    "Redirect requires a target port and no translation address",
                )?;
                ensure(
                    !n.in_interface.is_empty(),
                    "Redirect requires an input interface",
                )?;
                ensure(
                    self.effective_interfaces()
                        .iter()
                        .find(|i| i.name == n.in_interface)
                        .is_some_and(|i| i.zone != "wan"),
                    "Redirect to an appliance service is restricted to non-WAN interfaces",
                )?;
                ensure(
                    n.to_port != Some(self.management.https_port) && n.to_port != Some(22),
                    "Redirect cannot target protected management services",
                )?;
            } else {
                ensure(
                    parse_ip(&n.to_address)?.is_ipv4(),
                    "NAT translation requires an IPv4 address",
                )?;
            }
            ensure(
                !["dnat", "redirect"].contains(&n.kind.as_str()) || n.out_interface.is_empty(),
                "DNAT/redirect prerouting cannot match output interface",
            )?;
            ensure(
                ["dnat", "redirect"].contains(&n.kind.as_str()) || n.in_interface.is_empty(),
                "SNAT/masquerade must use output interface selectors",
            )?;
        }
        ensure(
            self.service_ports.len() <= 32,
            "Too many service port helpers",
        )?;
        let mut helper_names = BTreeSet::new();
        for h in &self.service_ports {
            ensure(
                token(&h.name, 32) && helper_names.insert(&h.name),
                "Invalid or duplicate service port name",
            )?;
            ensure(
                ["ftp", "tftp", "sip"].contains(&h.helper.as_str()),
                "Unsupported conntrack helper",
            )?;
            ensure(
                ["ip", "ip6"].contains(&h.family.as_str()),
                "Service port requires an explicit family",
            )?;
            ensure(
                interface_exists(self, &h.in_interface),
                "Service port needs an explicit existing input interface",
            )?;
            ensure(h.port > 0, "Service port cannot be zero")?;
            ensure(
                match h.helper.as_str() {
                    "ftp" => h.protocol == "tcp",
                    "tftp" => h.protocol == "udp",
                    "sip" => ["tcp", "udp"].contains(&h.protocol.as_str()),
                    _ => false,
                },
                "Invalid transport protocol for conntrack helper",
            )?;
            let source = parse_net(&h.source)?;
            ensure(
                source.prefix_len() > 0,
                "Service port source must be scoped",
            )?;
            let destination = parse_ip(&h.destination)?;
            ensure(
                !destination.is_unspecified()
                    && !destination.is_multicast()
                    && !destination.is_loopback(),
                "Invalid helper server address",
            )?;
            ensure(
                !source.contains(&destination),
                "Helper server cannot overlap client source network",
            )?;
            effective_family(self, &h.family, &h.source, &h.destination, &h.protocol)?;
        }
        for r in &self.raw {
            ensure(
                token(&r.id, 64) && ids.insert(r.id.clone()),
                "Invalid or duplicate raw id",
            )?;
            ensure(
                ["drop", "notrack"].contains(&r.action.as_str()),
                "Raw action must be drop or notrack",
            )?;
            effective_family(self, &r.family, &r.source, &r.destination, &r.protocol)?;
            validate_optional_interface(self, &r.interface)?;
            ensure(
                !r.interface.is_empty() || !r.source.is_empty() || !r.destination.is_empty(),
                "Raw rule must be scoped",
            )?;
            if r.enabled && r.action == "notrack" {
                ensure(
                    !self.nat.iter().any(|n| n.enabled),
                    "NOTRACK with active NAT is unsupported; use a separate non-NAT policy",
                )?;
            }
        }
        for r in &self.mangle {
            ensure(
                token(&r.id, 64) && ids.insert(r.id.clone()),
                "Invalid or duplicate mangle id",
            )?;
            ensure(
                ["prerouting", "forward", "output", "postrouting"].contains(&r.chain.as_str()),
                "Invalid mangle chain",
            )?;
            let family = effective_family(self, &r.family, &r.source, &r.destination, &r.protocol)?;
            validate_optional_interface(self, &r.interface)?;
            match r.action.as_str() {
                "mark" => {}
                "dscp" => {
                    ensure(
                        r.value <= 63 && family != "inet",
                        "DSCP requires explicit IP family and value0-63",
                    )?;
                }
                "mss" => {
                    ensure(
                        r.protocol == "tcp" && (536..=65535).contains(&r.value),
                        "MSS requires TCP and value536-65535",
                    )?;
                }
                _ => return Err("Invalid mangle action".into()),
            }
        }
        ensure(
            ["observe", "assist", "defend", "autonomous"].contains(&self.ai.mode.as_str()),
            "Invalid autonomy mode",
        )?;
        ensure(self.ai.allowed_zones.len() <= 32, "Too many autonomy zones")?;
        let mut zones = BTreeSet::new();
        for zone in &self.ai.allowed_zones {
            ensure(
                token(zone, 24) && zones.insert(zone),
                "Invalid or duplicate autonomy zone",
            )?;
            ensure(
                self.effective_interfaces()
                    .iter()
                    .any(|i| &i.zone == zone && !i.addresses.is_empty()),
                "Autonomy requires a configured zone with effective address scope",
            )?;
        }
        ensure(
            (1..=86400).contains(&self.ai.max_duration_seconds),
            "Action duration limit must be1-86400 seconds",
        )?;
        ensure(
            (1..=1024).contains(&self.ai.max_active_actions),
            "Active action limit must be1-1024",
        )?;
        ensure(
            (1..=3600).contains(&self.ai.evidence_max_age_seconds),
            "Evidence maximum age must be1-3600 seconds",
        )?;
        ensure(
            (1..=10).contains(&self.ai.min_severity),
            "Minimum severity must be1-10",
        )?;
        ensure(
            (1..=16).contains(&self.ai.required_evidence_count),
            "Required evidence count must be1-16",
        )?;
        validate_networks(&self.ai.protected_networks, 256)?;
        self.validate_services()?;
        let interface_names = self
            .effective_interfaces()
            .iter()
            .map(|i| i.name.clone())
            .collect::<Vec<_>>();
        crate::geo::validate(&self.geo, &interface_names).map_err(|e| e.to_string())?;
        crate::qos::validate(&self.qos, &interface_names).map_err(|e| e.to_string())?;
        crate::utm::validate(&self.utm).map_err(|e| e.to_string())?;
        crate::advanced::validate(&self.advanced, self).map_err(|e| e.to_string())?;
        crate::extensions::validate_service_ports(self).map_err(|e| e.to_string())?;
        crate::adaptive::validate(&self.adaptive).map_err(|e| e.to_string())?;
        crate::granular_firewall::validate(&self.granular_rules, self)
            .map_err(|e| e.to_string())?;
        if self.utm.enabled {
            ensure(
                self.utm.proxy.port != self.management.https_port,
                "Proxy port conflicts with management",
            )?;
            let listener: IpAddr = self
                .utm
                .proxy
                .listen_address
                .parse()
                .map_err(|_| "Invalid proxy listener")?;
            ensure(
                listener.is_loopback()
                    || self.effective_interfaces().iter().any(|i| {
                        i.zone != "wan"
                            && i.addresses
                                .iter()
                                .any(|n| parse_net(n).is_ok_and(|n| n.addr() == listener))
                    }),
                "Proxy must bind a configured internal interface address",
            )?;
        }
        Ok(())
    }

    fn validate_services(&self) -> Result<(), String> {
        ensure(
            self.dns.cache_size <= 65536,
            "DNS cache size must be 0-65536 entries",
        )?;
        ensure(
            !self.dns.dnssec || self.dns.cache_size >= 150,
            "DNSSEC requires at least 150 cache entries",
        )?;
        ensure(
            self.dns.local_ttl <= 86400,
            "Local DNS TTL must be 0-86400 seconds",
        )?;
        ensure(
            ["automatic", "manual"].contains(&self.dns.listen_mode.as_str()),
            "Invalid DNS listen mode",
        )?;
        ensure(
            ["dhcp", "manual"].contains(&self.dns.upstream_mode.as_str()),
            "Invalid DNS upstream mode",
        )?;
        ensure(domain(&self.dns.local_domain), "Invalid local DNS domain")?;
        ensure(
            self.dns.listen_interfaces.len() <= 32
                && (!self.dns.enabled || !self.dns.listen_interfaces.is_empty()),
            "DNS requires explicit listen interfaces",
        )?;
        let mut dns_ifaces = BTreeSet::new();
        for i in &self.dns.listen_interfaces {
            ensure(
                interface_exists(self, i) && dns_ifaces.insert(i),
                "Unknown or duplicate DNS interface",
            )?;
            ensure(
                self.effective_interfaces()
                    .iter()
                    .find(|v| &v.name == i)
                    .unwrap()
                    .zone
                    != "wan",
                "DNS service cannot listen on a WAN interface",
            )?;
        }
        ensure(
            self.dns.upstream_servers.len() <= 8
                && (!(self.dns.enabled || self.dns.system_resolver_enabled())
                    || !self.dns.upstream_servers.is_empty()),
            "DNS needs1-8 explicit upstream addresses",
        )?;
        let mut upstreams = BTreeSet::new();
        for server in &self.dns.upstream_servers {
            let ip = dns_upstream(self, server)?;
            ensure(upstreams.insert(ip), "Duplicate DNS upstream")?;
        }
        ensure(
            self.dns.local_records.len() <= 256,
            "Too many local DNS records",
        )?;
        let mut records = BTreeSet::new();
        for record in &self.dns.local_records {
            let address = parse_ip(&record.address)?;
            ensure(
                domain(&record.name) && records.insert((record.name.to_ascii_lowercase(), address)),
                "Invalid or duplicate DNS record",
            )?;
        }
        validate_dns_extensions(self)?;
        ensure(self.dhcp.len() <= 32, "Too many DHCP pools")?;
        let mut pools = Vec::new();
        let mut pool_ifaces = BTreeSet::new();
        for pool in &self.dhcp {
            let interface = self
                .interfaces
                .iter()
                .find(|i| i.name == pool.interface)
                .ok_or("Unknown DHCP pool interface")?;
            ensure(
                interface.zone != "wan",
                "DHCP server cannot run on a WAN interface",
            )?;
            ensure(
                !interface.dhcp_client && pool_ifaces.insert(&pool.interface),
                "One DHCP pool per static interface is supported",
            )?;
            ensure(!self.dhcpv4_server_enabled() || !self.dns.enabled || self.dns.listen_interfaces.contains(&pool.interface), "A combined DNS/DHCPv4 instance requires each active DHCPv4 interface in DNS listen interfaces")?;
            let start: Ipv4Addr = pool
                .start
                .parse()
                .map_err(|_| "DHCP pool start must be IPv4")?;
            let end: Ipv4Addr = pool.end.parse().map_err(|_| "DHCP pool end must be IPv4")?;
            let gateway: Ipv4Addr = pool
                .gateway
                .parse()
                .map_err(|_| "DHCP gateway must be IPv4")?;
            let subnet = interface
                .addresses
                .iter()
                .filter_map(|n| parse_net(n).ok())
                .find(|n| {
                    n.contains(&IpAddr::V4(start))
                        && n.contains(&IpAddr::V4(end))
                        && n.contains(&IpAddr::V4(gateway))
                })
                .ok_or("DHCP pool and gateway must belong to the interface subnet")?;
            let v4 = match subnet {
                IpNet::V4(n) => n,
                _ => unreachable!(),
            };
            ensure(
                u32::from(start) <= u32::from(end),
                "DHCP pool start is after end",
            )?;
            ensure(
                start != v4.network() && end != v4.broadcast(),
                "DHCP pool cannot include network/broadcast address",
            )?;
            ensure(
                interface.addresses.iter().any(|n| {
                    parse_net(n)
                        .map(|n| n.addr() == IpAddr::V4(gateway))
                        .unwrap_or(false)
                }),
                "DHCP gateway must be an address owned by the interface",
            )?;
            ensure(
                !(u32::from(start)..=u32::from(end)).contains(&u32::from(gateway)),
                "DHCP pool includes gateway address",
            )?;
            for address in &interface.addresses {
                if let IpAddr::V4(owned) = parse_net(address)?.addr() {
                    ensure(
                        !(u32::from(start)..=u32::from(end)).contains(&u32::from(owned)),
                        "DHCP pool includes an interface address",
                    )?;
                }
            }
            ensure(
                (120..=604800).contains(&pool.lease_seconds),
                "DHCP lease must be120-604800 seconds",
            )?;
            ensure(
                !pool.dns_servers.is_empty() && pool.dns_servers.len() <= 4,
                "DHCP requires1-4 DNS servers",
            )?;
            let mut advertised_dns_servers = BTreeSet::new();
            for s in &pool.dns_servers {
                let address = parse_ip(s)?;
                ensure(
                    address.is_ipv4()
                        && !address.is_unspecified()
                        && !address.is_loopback()
                        && !address.is_multicast()
                        && address != IpAddr::V4(Ipv4Addr::BROADCAST)
                        && advertised_dns_servers.insert(address),
                    "DHCPv4 DNS servers must be unique unicast IPv4 addresses",
                )?;
            }
            ensure(
                pool.domain_name.as_ref().map(|s| domain(s)).unwrap_or(true),
                "DHCP domain option must be a valid domain name",
            )?;
            ensure(
                pool.ntp_servers.len() <= 4,
                "DHCP supports at most four NTP servers",
            )?;
            let mut ntp_servers = BTreeSet::new();
            for value in &pool.ntp_servers {
                let address: Ipv4Addr =
                    value.parse().map_err(|_| "DHCP NTP server must be IPv4")?;
                ensure(
                    !address.is_unspecified()
                        && !address.is_loopback()
                        && !address.is_multicast()
                        && address != Ipv4Addr::BROADCAST
                        && ntp_servers.insert(address),
                    "DHCP NTP servers must be unique unicast IPv4 addresses",
                )?;
            }
            ensure(
                pool.classless_routes.len() <= 16,
                "DHCP supports at most 16 classless routes",
            )?;
            let mut destinations = BTreeSet::new();
            for route in &pool.classless_routes {
                let destination: ipnet::Ipv4Net = route
                    .destination
                    .parse()
                    .map_err(|_| "DHCP classless destination must be an IPv4 CIDR")?;
                let next_hop: Ipv4Addr = route
                    .gateway
                    .parse()
                    .map_err(|_| "DHCP classless gateway must be IPv4")?;
                ensure(
                    destination.addr() == destination.network()
                        && route.destination == destination.to_string()
                        && (!destination.addr().is_unspecified() || destination.prefix_len() == 0)
                        && destination.addr() != Ipv4Addr::BROADCAST
                        && !destination.addr().is_multicast()
                        && !destination.addr().is_loopback()
                        && destinations.insert(destination),
                    "DHCP classless destinations must be canonical, unique unicast IPv4 CIDRs",
                )?;
                ensure(
                    v4.contains(&next_hop)
                        && next_hop != v4.network()
                        && next_hop != v4.broadcast()
                        && !next_hop.is_unspecified()
                        && !next_hop.is_loopback()
                        && !next_hop.is_multicast(),
                    "DHCP classless gateway must be a unicast host in the client subnet",
                )?;
            }
            for (a, b) in &pools {
                ensure(
                    u32::from(end) < *a || u32::from(start) > *b,
                    "Overlapping DHCP pools",
                )?;
            }
            pools.push((u32::from(start), u32::from(end)));
        }
        ensure(
            self.dhcp_reservations.len() <= 1024,
            "Too many DHCP reservations",
        )?;
        let mut reserved_macs = BTreeSet::new();
        let mut reserved_addresses = BTreeSet::new();
        let mut reserved_names = BTreeSet::new();
        for reservation in &self.dhcp_reservations {
            let mac = reservation.mac.to_ascii_lowercase();
            ensure(
                valid_mac(&mac) && reserved_macs.insert((reservation.interface.clone(), mac)),
                "Invalid or duplicate DHCP reservation MAC on an interface",
            )?;
            let interface = self
                .interfaces
                .iter()
                .find(|i| i.name == reservation.interface)
                .ok_or("Unknown DHCP reservation interface")?;
            ensure(
                interface.zone != "wan",
                "DHCP reservations require a non-WAN interface",
            )?;
            let address: Ipv4Addr = reservation
                .address
                .parse()
                .map_err(|_| "DHCP reservation address must be IPv4")?;
            ensure(
                reserved_addresses.insert(address),
                "Duplicate DHCP reservation address",
            )?;
            ensure(
                !address.is_unspecified()
                    && !address.is_multicast()
                    && !address.is_loopback()
                    && address != Ipv4Addr::BROADCAST,
                "Invalid DHCP reservation address",
            )?;
            if let Some(pool) = self
                .dhcp
                .iter()
                .find(|p| p.interface == reservation.interface)
            {
                let pool_start: Ipv4Addr =
                    pool.start.parse().map_err(|_| "Invalid DHCP pool start")?;
                let net = interface
                    .addresses
                    .iter()
                    .filter_map(|a| a.parse::<IpNet>().ok())
                    .find_map(|n| match n {
                        IpNet::V4(n) if n.contains(&address) && n.contains(&pool_start) => Some(n),
                        _ => None,
                    })
                    .ok_or("Active DHCP reservation must belong to its pool's interface subnet")?;
                ensure(
                    address != net.network() && address != net.broadcast(),
                    "DHCP reservation cannot use a network/broadcast address",
                )?;
            }
            ensure(
                !self
                    .interfaces
                    .iter()
                    .flat_map(|i| &i.addresses)
                    .filter_map(|a| a.parse::<IpNet>().ok())
                    .any(|n| n.addr() == IpAddr::V4(address)),
                "DHCP reservation cannot use an appliance address",
            )?;
            let qualified_name = if reservation.hostname.contains('.') {
                reservation.hostname.to_ascii_lowercase()
            } else {
                format!("{}.{}", reservation.hostname, self.dns.local_domain).to_ascii_lowercase()
            };
            ensure(
                reservation.hostname.is_empty()
                    || (domain(&reservation.hostname)
                        && domain(&qualified_name)
                        && reserved_names.insert(qualified_name)),
                "Invalid or duplicate DHCP reservation hostname",
            )?;
            ensure(
                !reservation.hostname.contains('.')
                    || reservation
                        .hostname
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{}", self.dns.local_domain.to_ascii_lowercase())),
                "Fully-qualified reservation hostname must belong to the local DNS domain",
            )?;
        }
        ensure(
            self.ips.interfaces.len() <= 32
                && (!self.ips.enabled || !self.ips.interfaces.is_empty()),
            "IPS requires explicit interfaces",
        )?;
        let mut ips_ifaces = BTreeSet::new();
        for i in &self.ips.interfaces {
            ensure(
                interface_exists(self, i) && ips_ifaces.insert(i),
                "Unknown or duplicate IPS interface",
            )?;
        }
        Ok(())
    }
}

fn zone_contains(policy: &Policy, zone: &str, ip: IpAddr) -> bool {
    policy
        .effective_interfaces()
        .iter()
        .filter(|i| i.zone == zone)
        .flat_map(|i| &i.addresses)
        .any(|n| parse_net(n).map(|n| n.contains(&ip)).unwrap_or(false))
}

fn validate_action_bounds(policy: &Policy, proposal: &Proposal) -> Result<IpAddr, String> {
    ensure(token(&proposal.id, 96), "Invalid proposal id")?;
    ensure(
        ["block_host", "block_destination"].contains(&proposal.action.as_str()),
        "Action is outside the allowed defensive action set",
    )?;
    ensure(
        proposal.policy_revision > 0 && proposal.policy_revision <= policy.revision,
        "Invalid proposal policy revision",
    )?;
    ensure(
        plain(&proposal.reason, 2048),
        "Proposal reason must be1-2048 bytes without control characters",
    )?;
    ensure(
        proposal.duration_seconds > 0
            && proposal.duration_seconds <= policy.ai.max_duration_seconds,
        "Action exceeds duration authority",
    )?;
    ensure(
        policy.ai.allowed_zones.contains(&proposal.zone),
        "Zone is outside autonomous authority",
    )?;
    ensure(
        proposal.evidence_ids.len() >= policy.ai.required_evidence_count
            && proposal.evidence_ids.len() <= 16,
        "Proposal evidence count is outside the configured bounds",
    )?;
    let mut ids = BTreeSet::new();
    for id in &proposal.evidence_ids {
        ensure(
            token(id, 96) && ids.insert(id),
            "Invalid or duplicate proposal evidence id",
        )?;
    }
    let target = parse_ip(&proposal.target)?;
    ensure(
        !target.is_unspecified() && !target.is_loopback() && !target.is_multicast(),
        "Non-unicast action target",
    )?;
    match target {
        IpAddr::V4(ip) => {
            ensure(
                !ip.is_link_local() && ip != Ipv4Addr::BROADCAST && ip.octets()[0] != 0,
                "Reserved action target",
            )?;
        }
        IpAddr::V6(ip) => {
            ensure(
                !ip.is_unicast_link_local(),
                "Link-local action target is ambiguous",
            )?;
        }
    }
    for n in &policy.ai.protected_networks {
        ensure(
            !parse_net(n)?.contains(&target),
            "Target is in a protected network",
        )?;
    }
    for i in &policy.effective_interfaces() {
        for n in &i.addresses {
            let net = parse_net(n)?;
            ensure(
                net.addr() != target,
                "The router's interface addresses are protected",
            )?;
            if let IpNet::V4(v4) = net {
                ensure(
                    target != IpAddr::V4(v4.network()) && target != IpAddr::V4(v4.broadcast()),
                    "Network/broadcast addresses are not device targets",
                )?;
            }
        }
    }
    if proposal.action == "block_host" {
        ensure(
            zone_contains(policy, &proposal.zone, target),
            "Host target does not belong to the authorized zone",
        )?;
    }
    Ok(target)
}

pub fn validate_proposal(
    policy: &Policy,
    proposal: &Proposal,
    evidence: &[Evidence],
    active: &[ActiveAction],
    now: u64,
) -> Result<(), String> {
    policy.validate()?;
    ensure(
        ["defend", "autonomous"].contains(&policy.ai.mode.as_str()),
        "Autonomous execution is disabled in the current mode",
    )?;
    ensure(
        proposal.policy_revision == policy.revision,
        "Stale policy revision",
    )?;
    let target = validate_action_bounds(policy, proposal)?;
    ensure(
        proposal.duration_seconds.checked_add(now).is_some(),
        "Action expiry overflows",
    )?;
    let live: Vec<_> = active.iter().filter(|a| a.expires_at > now).collect();
    ensure(
        live.len() < policy.ai.max_active_actions,
        "Active action budget exhausted",
    )?;
    ensure(
        !active.iter().any(|a| a.proposal.id == proposal.id),
        "Proposal id already exists",
    )?;
    ensure(
        !live.iter().any(|a| {
            a.proposal.action == proposal.action
                && a.proposal.zone == proposal.zone
                && parse_ip(&a.proposal.target).ok() == Some(target)
        }),
        "Target already has this active action",
    )?;
    let mut matched = BTreeSet::new();
    for id in &proposal.evidence_ids {
        let records: Vec<_> = evidence.iter().filter(|e| &e.id == id).collect();
        ensure(
            records.len() == 1,
            format!("Missing or ambiguous evidence id: {id}"),
        )?;
        let e = records[0];
        e.validate()?;
        ensure(
            e.timestamp <= now && now - e.timestamp <= policy.ai.evidence_max_age_seconds,
            "Evidence is stale or in the future",
        )?;
        ensure(
            e.severity >= policy.ai.min_severity,
            "Evidence is below the configured severity threshold",
        )?;
        let src = parse_ip(&e.src_ip)?;
        ensure(
            zone_contains(policy, &proposal.zone, src),
            "Evidence source is outside the authorized zone",
        )?;
        let observed = if proposal.action == "block_host" {
            src
        } else {
            parse_ip(&e.dst_ip)?
        };
        ensure(
            observed == target,
            "Evidence does not support the exact action target",
        )?;
        // Equal observations with different ids must not manufacture corroboration.
        matched.insert((
            e.source.clone(),
            e.kind.clone(),
            e.timestamp,
            e.src_ip.clone(),
            e.dst_ip.clone(),
            e.summary.clone(),
        ));
    }
    ensure(
        matched.len() >= policy.ai.required_evidence_count,
        "Insufficient distinct qualifying evidence",
    )?;
    Ok(())
}

fn selector(policy: &Policy, field: &str, value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    let family = selector_family(policy, value)?.unwrap();
    let val = if let Some(name) = value.strip_prefix('@') {
        format!("@list_{name}")
    } else {
        parse_net(value)?.trunc().to_string()
    };
    Ok(format!("{family} {field} {val} "))
}

fn matcher(
    policy: &Policy,
    family: &str,
    source: &str,
    destination: &str,
    protocol: &str,
) -> Result<String, String> {
    let effective = effective_family(policy, family, source, destination, protocol)?;
    let mut s = String::new();
    if effective == "ip" {
        s.push_str("meta nfproto ipv4 ");
    }
    if effective == "ip6" {
        s.push_str("meta nfproto ipv6 ");
    }
    s.push_str(&selector(policy, "saddr", source)?);
    s.push_str(&selector(policy, "daddr", destination)?);
    match protocol {
        "any" => {}
        "icmp" => s.push_str("ip protocol icmp "),
        "ipv6-icmp" => s.push_str("meta l4proto 58 "),
        // Numeric IANA protocol values are independent of /etc/protocols, which
        // is deliberately small or absent on the appliance image.
        "igmp" => s.push_str("ip protocol 2 "),
        "ah" => s.push_str("ip protocol 51 "),
        "gre" => s.push_str("meta l4proto 47 "),
        "esp" => s.push_str("meta l4proto 50 "),
        "sctp" => s.push_str("meta l4proto 132 "),
        "udplite" => s.push_str("meta l4proto 136 "),
        "ipip" => s.push_str("meta l4proto 4 "),
        "ipv6" => s.push_str("meta l4proto 41 "),
        "ospf" => s.push_str("meta l4proto 89 "),
        "pim" => s.push_str("meta l4proto 103 "),
        "vrrp" => s.push_str("meta l4proto 112 "),
        "tcp" | "udp" => s.push_str(&format!("meta l4proto {protocol} ")),
        _ => return Err("Unsupported protocol".into()),
    }
    Ok(s)
}

fn ports(protocol: &str, field: &str, values: &[u16], ranges: &[PortRange]) -> String {
    if values.is_empty() && ranges.is_empty() {
        String::new()
    } else {
        let mut items = values.iter().map(u16::to_string).collect::<Vec<_>>();
        items.extend(ranges.iter().map(|r| {
            if r.start == r.end {
                r.start.to_string()
            } else {
                format!("{}-{}", r.start, r.end)
            }
        }));
        format!("{protocol} {field} {{ {} }} ", items.join(", "))
    }
}

fn emit_rule(policy: &Policy, r: &Rule) -> Result<String, String> {
    let mut s = String::from("    ");
    if !r.in_interface.is_empty() {
        s.push_str(&format!("iifname \"{}\" ", r.in_interface));
    }
    if !r.out_interface.is_empty() {
        s.push_str(&format!("oifname \"{}\" ", r.out_interface));
    }
    s.push_str(&matcher(
        policy,
        &r.family,
        &r.source,
        &r.destination,
        &r.protocol,
    )?);
    if !r.connection_states.is_empty() {
        s.push_str(&format!(
            "ct state {{ {} }} ",
            r.connection_states.join(", ")
        ));
    }
    s.push_str(&ports(
        &r.protocol,
        "sport",
        &r.source_ports,
        &r.source_port_ranges,
    ));
    s.push_str(&ports(
        &r.protocol,
        "dport",
        &r.destination_ports,
        &r.destination_port_ranges,
    ));
    // Logging is a separate, bounded rule so its limiter never changes verdict semantics.
    let log = if r.log {
        format!(
            "{s}limit rate 5/second burst 10 packets log prefix \"aegis:{} \"\n",
            r.id
        )
    } else {
        String::new()
    };
    Ok(format!(
        "{log}{s}counter {} comment \"manual:{}\"\n",
        r.action, r.id
    ))
}

fn management_early_exemptions(
    policy: &Policy,
    ipv4_only: bool,
    label: &str,
) -> Result<String, String> {
    let mut output = String::new();
    let mut ports = vec![policy.management.https_port];
    if policy.management.ssh_enabled && !ports.contains(&22) {
        ports.push(22);
    }
    for interface in std::iter::once(&policy.management.interface)
        .chain(&policy.management.additional_interfaces)
    {
        let mut ipv6 = false;
        for network in &policy.management.networks {
            let net = parse_net(network)?;
            ipv6 |= net.addr().is_ipv6();
            if ipv4_only && net.addr().is_ipv6() {
                continue;
            }
            for port in &ports {
                output.push_str(&format!("    iifname \"{interface}\" fib daddr type local {} saddr {} tcp dport {port} counter return comment \"protected:management-{label}\"\n", family_of(&net), net.trunc()));
            }
        }
        if ipv6 && !ipv4_only {
            output.push_str(&format!("    iifname \"{interface}\" ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} icmpv6 code 0 counter return comment \"protected:management-nd-raw\"\n"));
        }
    }
    Ok(output)
}

fn management_reply_exemptions(policy: &Policy) -> Result<String, String> {
    let mut output = String::new();
    let mut ports = vec![policy.management.https_port];
    if policy.management.ssh_enabled && !ports.contains(&22) {
        ports.push(22);
    }
    for interface in std::iter::once(&policy.management.interface)
        .chain(&policy.management.additional_interfaces)
    {
        let mut ipv6 = false;
        for network in &policy.management.networks {
            let net = parse_net(network)?;
            ipv6 |= net.addr().is_ipv6();
            for port in &ports {
                output.push_str(&format!("    oifname \"{interface}\" {} daddr {} ct direction reply tcp sport {port} counter accept comment \"protected:management-reply\"\n", family_of(&net), net.trunc()));
            }
        }
        if ipv6 {
            output.push_str(&format!("    oifname \"{interface}\" ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} icmpv6 code 0 counter accept comment \"protected:management-nd-reply\"\n"));
        }
    }
    Ok(output)
}

pub fn compile_nft(policy: &Policy, active: &[ActiveAction], now: u64) -> Result<String, String> {
    policy.validate()?;
    ensure(
        active.len() <= 4096,
        "Stored action collection exceeds hard bound",
    )?;
    let mut live_count = 0usize;
    let mut action_ids = BTreeSet::new();
    let mut action_keys = BTreeSet::new();
    let mut sets = BTreeMap::<(String, String, String), Vec<(IpAddr, u64)>>::new();
    for a in active {
        ensure(
            action_ids.insert(&a.proposal.id),
            "Duplicate active action id",
        )?;
        if a.expires_at <= now {
            continue;
        }
        let target = validate_action_bounds(policy, &a.proposal)?;
        ensure(
            a.created_at <= now,
            "Active action creation is in the future",
        )?;
        ensure(
            a.created_at.checked_add(a.proposal.duration_seconds) == Some(a.expires_at),
            "Active action expiry does not match authorized duration",
        )?;
        ensure(
            action_keys.insert((a.proposal.zone.clone(), a.proposal.action.clone(), target)),
            "Duplicate active target/action",
        )?;
        live_count += 1;
        let family = if target.is_ipv4() { "4" } else { "6" };
        sets.entry((
            a.proposal.zone.clone(),
            a.proposal.action.clone(),
            family.into(),
        ))
        .or_default()
        .push((target, a.expires_at - now));
    }
    ensure(
        live_count <= policy.ai.max_active_actions,
        "Active action budget exceeded",
    )?;
    let mut s = format!("# AEGIS policy revision {}. Atomic replacement of AEGIS-owned tables only.\nadd table inet aegis\ndelete table inet aegis\ntable inet aegis {{\n", policy.revision);
    for list in &policy.address_lists {
        let entries = list
            .entries
            .iter()
            .map(|e| parse_net(e).unwrap().trunc().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        s.push_str(&format!(
            "  set list_{} {{\n    type {}_addr\n    flags interval\n    auto-merge\n",
            list.name,
            if list.family == "ip" { "ipv4" } else { "ipv6" }
        ));
        if !entries.is_empty() {
            s.push_str(&format!("    elements = {{ {entries} }}\n"));
        }
        s.push_str("  }\n");
    }
    for h in policy.service_ports.iter().filter(|h| h.enabled) {
        s.push_str(&format!(
            "  ct helper helper_{} {{\n    type \"{}\" protocol {}\n    l3proto {}\n  }}\n",
            h.name, h.helper, h.protocol, h.family
        ));
    }
    if policy.service_ports.iter().any(|h| h.enabled) {
        s.push_str(
            "  chain helpers {\n    type filter hook prerouting priority filter; policy accept;\n",
        );
        for h in policy.service_ports.iter().filter(|h| h.enabled) {
            s.push_str(&format!(
                "    iifname \"{}\" {} {} dport {} ct helper set \"helper_{}\"\n",
                h.in_interface,
                matcher(policy, &h.family, &h.source, &h.destination, &h.protocol)?,
                h.protocol,
                h.port,
                h.name
            ));
        }
        s.push_str("  }\n");
    }
    for ((zone, action, family), entries) in &sets {
        s.push_str(&format!("  set ai_{action}_{zone}_{family} {{\n    type ipv{family}_addr\n    flags timeout\n    size {}\n    elements = {{ {} }}\n  }}\n", policy.ai.max_active_actions, entries.iter().map(|(ip,ttl)|format!("{ip} timeout {ttl}s")).collect::<Vec<_>>().join(", ")));
    }
    s.push_str(&crate::sdwan::nft_map(policy));
    s.push_str(
        &crate::granular_firewall::emit_objects(&policy.granular_rules, policy)
            .map_err(|e| e.to_string())?,
    );
    s.push_str(
        "  chain raw_prerouting {\n    type filter hook prerouting priority raw; policy accept;\n",
    );
    s.push_str(&management_early_exemptions(policy, false, "raw")?);
    for r in policy.raw.iter().filter(|r| r.enabled) {
        let iface = if r.interface.is_empty() {
            String::new()
        } else {
            format!("iifname \"{}\" ", r.interface)
        };
        s.push_str(&format!(
            "    {iface}{}counter {} comment \"raw:{}\"\n",
            matcher(policy, &r.family, &r.source, &r.destination, &r.protocol)?,
            r.action,
            r.id
        ));
    }
    s.push_str("  }\n");
    for chain in ["prerouting", "forward", "output", "postrouting"] {
        s.push_str(&format!(
            "  chain mangle_{chain} {{\n    type {} hook {chain} priority mangle; policy accept;\n",
            if chain == "output" { "route" } else { "filter" }
        ));
        if chain == "prerouting" {
            s.push_str(&crate::sdwan::nft_mangle(policy));
        }
        for r in policy
            .mangle
            .iter()
            .filter(|r| r.enabled && r.chain == chain)
        {
            let iface = if r.interface.is_empty() {
                String::new()
            } else {
                format!(
                    "{} \"{}\" ",
                    if ["output", "postrouting"].contains(&chain) {
                        "oifname"
                    } else {
                        "iifname"
                    },
                    r.interface
                )
            };
            let action = match r.action.as_str() {
                "mark" if policy.qos.enabled => format!(
                    "meta mark set (meta mark & 0x0fff0000) | {}",
                    r.value & !crate::qos::QOS_MARK_MASK
                ),
                "mark" => format!("meta mark set {}", r.value),
                "dscp" => format!(
                    "{} dscp set {}",
                    effective_family(policy, &r.family, &r.source, &r.destination, &r.protocol)?,
                    r.value
                ),
                "mss" => format!(
                    "tcp flags & (syn | rst) == syn tcp option maxseg size set {}",
                    r.value
                ),
                _ => unreachable!(),
            };
            s.push_str(&format!(
                "    {iface}{}counter {action} comment \"mangle:{}\"\n",
                matcher(policy, &r.family, &r.source, &r.destination, &r.protocol)?,
                r.id
            ));
        }
        s.push_str("  }\n");
    }
    s.push_str("  chain input {\n    type filter hook input priority filter; policy drop;\n    iifname \"lo\" accept\n    ct state invalid counter drop\n");
    let management_interfaces: Vec<&str> = std::iter::once(policy.management.interface.as_str())
        .chain(
            policy
                .management
                .additional_interfaces
                .iter()
                .map(String::as_str),
        )
        .collect();
    let management_set = management_interfaces
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");
    s.push_str(&format!("    iifname != {{ {management_set} }} tcp dport {} counter drop comment \"protected:management-ingress\"\n", policy.management.https_port));
    for interface in management_interfaces {
        for n in &policy.management.networks {
            let net = parse_net(n)?;
            s.push_str(&format!("    iifname \"{}\" {} saddr {} tcp dport {} counter accept comment \"protected:management\"\n",interface,family_of(&net),net.trunc(),policy.management.https_port));
            if policy.management.ssh_enabled {
                s.push_str(&format!("    iifname \"{}\" {} saddr {} tcp dport 22 counter accept comment \"protected:ssh\"\n",interface,family_of(&net),net.trunc()));
            }
        }
    }
    s.push_str(&format!(
        "    tcp dport {} counter drop comment \"protected:management-source\"\n    tcp dport 22 counter drop comment \"protected:ssh-source\"\n",
        policy.management.https_port,
    ));
    // Quarantine reaches the explicit proxy as well as routed traffic. Keep
    // protected administration ahead of this rule, and drop existing proxy
    // connections before the established-connection shortcut.
    if policy.utm.enabled {
        for (zone, action, family) in sets.keys().filter(|(_, action, _)| action == "block_host") {
            let nf = if family == "4" { "ip" } else { "ip6" };
            for interface in policy
                .effective_interfaces()
                .iter()
                .filter(|i| &i.zone == zone)
            {
                s.push_str(&format!("    iifname \"{}\" {nf} saddr @ai_{action}_{zone}_{family} tcp dport {} counter drop comment \"autonomous:proxy-containment\"\n", interface.name, policy.utm.proxy.port));
            }
        }
    }
    s.push_str(
        &crate::granular_firewall::emit("input", &policy.granular_rules, policy)
            .map_err(|e| e.to_string())?,
    );
    for r in policy
        .rules
        .iter()
        .filter(|r| r.enabled && r.chain == "input")
    {
        s.push_str(&emit_rule(policy, r)?);
    }
    s.push_str("    ct state established accept\n    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n    meta l4proto 58 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n");
    for i in policy
        .effective_interfaces()
        .iter()
        .filter(|i| i.dhcp_client)
    {
        s.push_str(&format!(
            "    iifname \"{}\" udp sport 67 udp dport 68 accept\n",
            i.name
        ));
    }
    if policy.dns.enabled {
        for i in &policy.dns.listen_interfaces {
            s.push_str(&format!("    iifname \"{i}\" udp dport 53 accept\n    iifname \"{i}\" tcp dport 53 accept\n"));
        }
    }
    for p in policy
        .dhcp
        .iter()
        .filter(|_| policy.dhcpv4_server_enabled())
    {
        s.push_str(&format!(
            "    iifname \"{}\" udp sport 68 udp dport 67 accept\n",
            p.interface
        ));
    }
    s.push_str(&crate::advanced::input_rules(&policy.advanced));
    s.push_str(&crate::utm::firewall_input_rules(&policy.utm).map_err(|e| e.to_string())?);
    s.push_str("  }\n  chain forward {\n    type filter hook forward priority filter; policy drop;\n    ct state invalid counter drop\n");
    s.push_str(&crate::sdwan::nft_forward_guard(policy));
    s.push_str(&crate::utm::firewall_forward_rules(&policy.utm).map_err(|e| e.to_string())?);
    for (zone, action, family) in sets.keys() {
        let nf = if family == "4" { "ip" } else { "ip6" };
        for i in policy
            .effective_interfaces()
            .iter()
            .filter(|i| &i.zone == zone)
        {
            let (outbound, inbound) = if action == "block_host" {
                ("saddr", "daddr")
            } else {
                ("daddr", "saddr")
            };
            s.push_str(&format!("    iifname \"{}\" {nf} {outbound} @ai_{action}_{zone}_{family} counter drop comment \"autonomous:containment\"\n    oifname \"{}\" {nf} {inbound} @ai_{action}_{zone}_{family} counter drop comment \"autonomous:containment\"\n",i.name,i.name));
        }
    }
    s.push_str(
        &crate::granular_firewall::emit("forward", &policy.granular_rules, policy)
            .map_err(|e| e.to_string())?,
    );
    for r in policy
        .rules
        .iter()
        .filter(|r| r.enabled && r.chain == "forward")
    {
        s.push_str(&emit_rule(policy, r)?);
    }
    s.push_str(
        "    ct state established accept\n    ct state related meta l4proto { 1, 58 } accept\n",
    );
    for h in policy.service_ports.iter().filter(|h| h.enabled) {
        s.push_str(&format!("    ct state related ct helper \"{}\" {}counter accept comment \"helper:{}\"\n    ct state related ct helper \"{}\" {}counter accept comment \"helper:{}\"\n", h.helper, matcher(policy,&h.family,&h.source,&h.destination,"any")?, h.name, h.helper, matcher(policy,&h.family,&h.destination,&h.source,"any")?, h.name));
    }
    s.push_str(
        "  }\n  chain output {\n    type filter hook output priority filter; policy accept;\n",
    );
    if policy.utm.enabled {
        // Local origin sockets must not turn an allowed proxy client into a
        // trusted local administrator. FIB classification includes loopback,
        // dynamic addresses and aliases for both IPv4 and IPv6.
        let ports = if policy.management.https_port == 22 {
            "22".into()
        } else {
            format!("22, {}", policy.management.https_port)
        };
        s.push_str(&format!(
            "    meta skuid {} fib daddr type local tcp dport {{ {ports} }} counter drop comment \"protected:proxy-management-boundary\"\n",
            crate::utm::PROXY_UID,
        ));
        for (zone, action, family) in sets.keys().filter(|(_, action, _)| action == "block_host") {
            let nf = if family == "4" { "ip" } else { "ip6" };
            for interface in policy
                .effective_interfaces()
                .iter()
                .filter(|i| &i.zone == zone)
            {
                s.push_str(&format!("    oifname \"{}\" {nf} daddr @ai_{action}_{zone}_{family} tcp sport {} counter drop comment \"autonomous:proxy-containment\"\n", interface.name, policy.utm.proxy.port));
            }
        }
    }
    s.push_str(&management_reply_exemptions(policy)?);
    s.push_str(
        &crate::granular_firewall::emit("output", &policy.granular_rules, policy)
            .map_err(|e| e.to_string())?,
    );
    for r in policy
        .rules
        .iter()
        .filter(|r| r.enabled && r.chain == "output")
    {
        s.push_str(&emit_rule(policy, r)?);
    }
    s.push_str("  }\n");
    if policy.ips.enabled {
        s.push_str("  chain ips {\n    type filter hook forward priority 10; policy accept;\n");
        let interfaces = policy
            .ips
            .interfaces
            .iter()
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let bypass = if policy.ips.fail_open { " bypass" } else { "" };
        // A flow crossing two selected interfaces must be queued only once.
        s.push_str(&format!("    iifname {{ {interfaces} }} queue num {}{bypass}\n    iifname != {{ {interfaces} }} oifname {{ {interfaces} }} queue num {}{bypass}\n",policy.ips.queue_num,policy.ips.queue_num));
        s.push_str("  }\n");
    }
    s.push_str("}\nadd table ip aegis_nat\ndelete table ip aegis_nat\ntable ip aegis_nat {\n  chain prerouting {\n    type nat hook prerouting priority dstnat; policy accept;\n");
    s.push_str(&management_early_exemptions(policy, true, "dnat")?);
    for n in policy
        .nat
        .iter()
        .filter(|n| n.enabled && ["dnat", "redirect"].contains(&n.kind.as_str()))
    {
        s.push_str(&emit_nat(policy, n)?);
    }
    s.push_str("  }\n  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n");
    s.push_str(&crate::sdwan::nft_nat(policy));
    for n in policy
        .nat
        .iter()
        .filter(|n| n.enabled && !["dnat", "redirect"].contains(&n.kind.as_str()))
    {
        s.push_str(&emit_nat(policy, n)?);
    }
    s.push_str("  }\n}\n");
    // IPv6 SNAT is in its own ip6-family NAT table, but shares the one
    // authoritative AEGIS nftables transaction and inspection/anti-leak path.
    if policy.sdwan.enabled && policy.sdwan.ipv6_enabled {
        s.push_str("add table ip6 aegis_nat6\ndelete table ip6 aegis_nat6\ntable ip6 aegis_nat6 {\n  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n");
        s.push_str(&crate::sdwan::nft_nat6(policy));
        s.push_str("  }\n}\n");
    }
    Ok(s)
}

fn emit_nat(policy: &Policy, n: &NatRule) -> Result<String, String> {
    let mut s = String::from("    ");
    if !n.in_interface.is_empty() {
        s.push_str(&format!("iifname \"{}\" ", n.in_interface));
    }
    if !n.out_interface.is_empty() {
        s.push_str(&format!("oifname \"{}\" ", n.out_interface));
    }
    let nat_match = matcher(policy, "ip", &n.source, &n.destination, &n.protocol)?;
    // An ip-family table already fixes the family; nft rejects nfproto here.
    s.push_str(
        nat_match
            .strip_prefix("meta nfproto ipv4 ")
            .ok_or("NAT matcher is not IPv4")?,
    );
    if let Some(port) = n.destination_port {
        s.push_str(&format!("{} dport {port} ", n.protocol));
    }
    let action = if n.kind == "masquerade" {
        "masquerade".to_string()
    } else if n.kind == "redirect" {
        format!(
            "redirect to :{}",
            n.to_port.ok_or("Redirect requires target port")?
        )
    } else {
        format!(
            "{} to {}{}",
            n.kind,
            n.to_address,
            n.to_port.map(|p| format!(":{p}")).unwrap_or_default()
        )
    };
    s.push_str(&format!("counter {action} comment \"nat:{}\"\n", n.id));
    Ok(s)
}

pub fn compile_dnsmasq(policy: &Policy) -> Result<String, String> {
    policy.validate()?;
    let mut s=String::from("# Generated by AEGIS. Interface-scoped DNS/DHCP; no shell interpolation.\nbind-dynamic\nno-resolv\ndomain-needed\nbogus-priv\nstop-dns-rebind\n");
    // The controlled launcher selects lease storage. dnsmasq's singleton
    // config-file settings override command-line arguments, so emitting a
    // lease path here would shadow both persistent appliance storage and an
    // isolated diagnostic launcher's private path.
    s.push_str(&format!("cache-size={}\n", policy.dns.cache_size));
    let mut interfaces: BTreeSet<&String> = policy
        .dhcp
        .iter()
        .filter(|_| policy.dhcpv4_server_enabled())
        .map(|p| &p.interface)
        .collect();
    interfaces.extend(
        policy
            .advanced
            .dhcp_relay
            .iter()
            .filter(|r| r.enabled && !r.local_address.contains(':'))
            .map(|r| &r.interface),
    );
    interfaces.extend(
        policy
            .advanced
            .dhcp_relay
            .iter()
            .filter(|r| r.enabled && !r.local_address.contains(':'))
            .map(|r| &r.server_interface),
    );
    if policy.dns.enabled {
        interfaces.extend(policy.dns.listen_interfaces.iter());
    }
    if interfaces.is_empty() {
        s.push_str("interface=lo\n");
    }
    for i in &interfaces {
        s.push_str(&format!("interface={i}\n"));
    }
    // dnsmasq includes loopback implicitly when interface= is used. Excluding
    // it is necessary when the LAN server is on but the router client is off.
    // Keeping the shared instance when both are on preserves DHCP lease names.
    if policy.dns.enabled && !policy.dns.system_resolver_enabled() {
        s.push_str("except-interface=lo\n");
    }
    if !policy.dns.enabled {
        s.push_str("port=0\n");
        if policy.dhcpv4_server_enabled() && !policy.dhcp.is_empty() {
            s.push_str(&format!("domain={}\n", policy.dns.local_domain));
        }
    } else {
        compile_dns_records(&mut s, &policy.dns)?;
    }
    for pool in policy
        .dhcp
        .iter()
        .filter(|_| policy.dhcpv4_server_enabled())
    {
        s.push_str(&format!("dhcp-range=set:{},{},{},{}s\ndhcp-option=tag:{},option:router,{}\ndhcp-option=tag:{},option:dns-server,{}\n",pool.interface,pool.start,pool.end,pool.lease_seconds,pool.interface,pool.gateway,pool.interface,pool.dns_servers.join(",")));
        if let Some(domain) = &pool.domain_name {
            s.push_str(&format!(
                "dhcp-option=tag:{},option:domain-name,{domain}\n",
                pool.interface
            ));
        }
        if !pool.ntp_servers.is_empty() {
            s.push_str(&format!(
                "dhcp-option=tag:{},option:ntp-server,{}\n",
                pool.interface,
                pool.ntp_servers.join(",")
            ));
        }
        if !pool.classless_routes.is_empty() {
            let mut routes = pool
                .classless_routes
                .iter()
                .map(|route| format!("{},{}", route.destination, route.gateway))
                .collect::<Vec<_>>();
            // RFC 3442 clients ignore option 3 if option 121 is present. Keep
            // their default route unless an explicit replacement was supplied.
            if !pool.classless_routes.iter().any(|route| {
                route
                    .destination
                    .parse::<ipnet::Ipv4Net>()
                    .is_ok_and(|n| n.prefix_len() == 0)
            }) {
                routes.push(format!("0.0.0.0/0,{}", pool.gateway));
            }
            s.push_str(&format!(
                "dhcp-option=tag:{},option:classless-static-route,{}\n",
                pool.interface,
                routes.join(",")
            ));
        }
    }
    for reservation in policy.dhcp_reservations.iter().filter(|r| {
        policy.dhcpv4_server_enabled() && policy.dhcp.iter().any(|p| p.interface == r.interface)
    }) {
        let hostname = if reservation.hostname.is_empty() {
            String::new()
        } else {
            format!(",{}", reservation.hostname)
        };
        // dnsmasq automatically tags each DHCP request with its incoming
        // interface. Requiring that tag prevents a reservation leaking to a
        // second LAN that happens to see the same client MAC.
        s.push_str(&format!(
            "dhcp-host=tag:{},{},{}{}\n",
            reservation.interface,
            reservation.mac.to_ascii_lowercase(),
            reservation.address,
            hostname
        ));
    }
    s.push_str(&crate::advanced::dnsmasq_ipv4(&policy.advanced));
    Ok(s)
}

/// DHCPv6/RA has its own native process, configuration and lease storage. DNS,
/// IPv4 pools and IPv4 relays can never enter this artifact.
pub fn compile_dhcpv6(policy: &Policy) -> Result<String, String> {
    policy.validate()?;
    let mut s = String::from("# Generated by AEGIS. Independent DHCPv6 and router advertisements.\nport=0\nbind-dynamic\nno-resolv\n");
    let mut interfaces = BTreeSet::new();
    for row in policy.advanced.ipv6.iter().filter(|r| r.enabled) {
        if policy.advanced.router_advertisements_enabled()
            || (policy.advanced.dhcpv6_server_enabled()
                && row.mode != crate::advanced::RaMode::Slaac)
        {
            interfaces.insert(&row.interface);
        }
    }
    for row in policy
        .advanced
        .dhcp_relay
        .iter()
        .filter(|r| r.enabled && r.local_address.contains(':'))
    {
        interfaces.insert(&row.interface);
        interfaces.insert(&row.server_interface);
    }
    if interfaces.is_empty() {
        s.push_str("interface=lo\n");
    }
    for interface in interfaces {
        s.push_str(&format!(
            "interface={interface}\nno-dhcpv4-interface={interface}\n"
        ));
    }
    s.push_str(&crate::advanced::dnsmasq_ipv6(
        &policy.advanced,
        &policy.dns,
    ));
    Ok(s)
}

/// A loopback-only resolver is needed only when LAN DNS is disabled while
/// router-local DNS is enabled. A disabled artifact is still valid dnsmasq
/// input, which lets the transaction validate both generated files uniformly.
pub fn compile_system_dns(policy: &Policy) -> Result<String, String> {
    policy.validate()?;
    let mut s = String::from("# Generated by AEGIS. Dedicated router-local resolver; loopback only.\nbind-dynamic\nno-resolv\ndomain-needed\nbogus-priv\nstop-dns-rebind\ninterface=lo\n");
    s.push_str(&format!("cache-size={}\n", policy.dns.cache_size));
    if policy.dns.dedicated_system_resolver_enabled() {
        compile_dns_records(&mut s, &policy.dns)?;
    } else {
        s.push_str("port=0\n");
    }
    Ok(s)
}

fn compile_dns_records(output: &mut String, dns: &DnsConfig) -> Result<(), String> {
    for server in &dns.upstream_servers {
        output.push_str(&format!("server={server}\n"));
    }
    output.push_str(&format!(
        "domain={}\nlocal=/{}/\n",
        dns.local_domain, dns.local_domain
    ));
    for zone in &dns.forward_zones {
        for server in &zone.servers {
            output.push_str(&format!("server=/{}/{server}\n", zone.domain));
        }
        if zone.allow_private_answers {
            output.push_str(&format!("rebind-domain-ok=/{}/\n", zone.domain));
        }
    }
    if dns.local_ttl != 0 {
        output.push_str(&format!("local-ttl={}\n", dns.local_ttl));
    }
    for record in &dns.local_records {
        output.push_str(&format!("host-record={},{}\n", record.name, record.address));
    }
    for alias in &dns.aliases {
        output.push_str(&format!("cname={},{}\n", alias.name, alias.target));
    }
    for record in &dns.ptr_records {
        let address = parse_ip(&record.address)?;
        // host-record already creates this PTR. Validation rejects conflicting
        // overrides; omitting a redundant explicit record avoids duplicate RRs.
        if !dns
            .local_records
            .iter()
            .any(|r| parse_ip(&r.address).ok() == Some(address))
        {
            output.push_str(&format!(
                "ptr-record={},{}\n",
                dns_reverse_name(address),
                record.target
            ));
        }
    }
    for record in &dns.srv_records {
        output.push_str(&format!(
            "srv-host={},{},{},{},{}\n",
            record.name, record.target, record.port, record.priority, record.weight
        ));
    }
    for record in &dns.txt_records {
        let quoted = record.text.replace('\\', "\\\\").replace('"', "\\\"");
        output.push_str(&format!("txt-record={},\"{quoted}\"\n", record.name));
    }
    if dns.dnssec {
        output.push_str("dnssec\nconf-file=/etc/dnsmasq.d/trust-anchors.conf\n");
    }
    Ok(())
}
