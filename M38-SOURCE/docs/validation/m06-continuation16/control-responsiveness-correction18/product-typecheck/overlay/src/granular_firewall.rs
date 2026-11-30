//! Typed advanced nftables filters. Stateful predicates execute once; logging
//! and tracing have independent bounded buckets and never gate a verdict.
//! Source admission guards fail closed when their bounded dynamic set is full.
use crate::policy::{Policy, PortRange};
use anyhow::{bail, ensure, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};

pub const MAX_RULES: usize = 1024;
const MAX_SOURCE_ENTRIES: u32 = 131_072;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Chain {
    Input,
    #[default]
    Forward,
    Output,
}
impl Chain {
    fn name(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Forward => "forward",
            Self::Output => "output",
        }
    }
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    #[default]
    Any,
    Ipv4,
    Ipv6,
}
impl Family {
    fn nft(self) -> &'static str {
        match self {
            Self::Ipv4 => "ip",
            Self::Ipv6 => "ip6",
            Self::Any => "",
        }
    }
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Sctp,
    Icmp,
    Icmpv6,
    Gre,
    Esp,
    Ah,
    Igmp,
    Ospf,
    Pim,
    Vrrp,
    Number(u8),
}
impl Protocol {
    fn number(self) -> Option<u8> {
        match self {
            Self::Any => None,
            Self::Tcp => Some(6),
            Self::Udp => Some(17),
            Self::Sctp => Some(132),
            Self::Icmp => Some(1),
            Self::Icmpv6 => Some(58),
            Self::Gre => Some(47),
            Self::Esp => Some(50),
            Self::Ah => Some(51),
            Self::Igmp => Some(2),
            Self::Ospf => Some(89),
            Self::Pim => Some(103),
            Self::Vrrp => Some(112),
            Self::Number(n) => Some(n),
        }
    }
    fn ports(self) -> Option<&'static str> {
        match self {
            Self::Tcp => Some("tcp"),
            Self::Udp => Some("udp"),
            Self::Sctp => Some("sctp"),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Accept,
    #[default]
    Drop,
    Reject,
    Continue,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RejectWith {
    #[default]
    Default,
    TcpReset,
    NoRoute,
    HostUnreachable,
    PortUnreachable,
    AdminProhibited,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AddressMatch {
    pub value: String,
    #[serde(default)]
    pub negate: bool,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MaskedValue {
    pub value: u32,
    pub mask: u32,
    #[serde(default)]
    pub negate: bool,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MarkAssignment {
    pub value: u32,
    pub mask: u32,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MarkCopyDirection {
    PacketToConnection,
    ConnectionToPacket,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MarkCopy {
    pub direction: MarkCopyDirection,
    pub mask: u32,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Invalid,
    New,
    Established,
    Related,
    Untracked,
}
impl ConnectionState {
    fn nft(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::New => "new",
            Self::Established => "established",
            Self::Related => "related",
            Self::Untracked => "untracked",
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStatus {
    Expected,
    SeenReply,
    Assured,
    Confirmed,
    Snat,
    Dnat,
    Dying,
}
impl ConnectionStatus {
    fn bit(self) -> u32 {
        match self {
            Self::Expected => 1,
            Self::SeenReply => 2,
            Self::Assured => 4,
            Self::Confirmed => 8,
            Self::Snat => 16,
            Self::Dnat => 32,
            Self::Dying => 512,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatusMatch {
    pub mask: Vec<ConnectionStatus>,
    pub value: Vec<ConnectionStatus>,
    #[serde(default)]
    pub negate: bool,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionDirection {
    Original,
    Reply,
}
impl ConnectionDirection {
    fn nft(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Reply => "reply",
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectionMatch {
    pub value: ConnectionDirection,
    #[serde(default)]
    pub negate: bool,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TcpFlag {
    Fin,
    Syn,
    Rst,
    Psh,
    Ack,
    Urg,
    Ecn,
    Cwr,
}
impl TcpFlag {
    fn bit(self) -> u8 {
        match self {
            Self::Fin => 1,
            Self::Syn => 2,
            Self::Rst => 4,
            Self::Psh => 8,
            Self::Ack => 16,
            Self::Urg => 32,
            Self::Ecn => 64,
            Self::Cwr => 128,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TcpFlags {
    pub mask: Vec<TcpFlag>,
    pub value: Vec<TcpFlag>,
    #[serde(default)]
    pub negate: bool,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ByteMatch {
    pub value: u8,
    #[serde(default)]
    pub negate: bool,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NumberRange {
    pub min: u64,
    pub max: u64,
    #[serde(default)]
    pub negate: bool,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionCounter {
    #[serde(default)]
    pub direction: Option<ConnectionDirection>,
    pub range: NumberRange,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Rule,
    Source,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TimeUnit {
    #[default]
    Second,
    Minute,
    Hour,
    Day,
}
impl TimeUnit {
    fn nft(self) -> &'static str {
        match self {
            Self::Second => "second",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }
    fn seconds(self) -> u64 {
        match self {
            Self::Second => 1,
            Self::Minute => 60,
            Self::Hour => 3600,
            Self::Day => 86400,
        }
    }
}
fn capacity() -> u32 {
    4096
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub amount: u32,
    #[serde(default)]
    pub unit: TimeUnit,
    pub burst: u32,
    #[serde(default)]
    pub bytes: bool,
    #[serde(default)]
    pub over: bool,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default = "capacity")]
    pub source_capacity: u32,
}
impl RateLimit {
    fn expression(&self, over: bool) -> String {
        format!(
            "limit rate {}{}{}{}/{} burst {} {}",
            if over { "over " } else { "" },
            self.amount,
            if self.bytes { " " } else { "" },
            if self.bytes { "bytes" } else { "" },
            self.unit.nft(),
            self.burst,
            if self.bytes { "bytes" } else { "packets" }
        )
    }
    fn source_timeout(&self) -> u64 {
        // A meter must not expire before its token bucket could refill; doing
        // so would grant a fresh burst early to a low-rate/high-burst source.
        (u64::from(self.burst).div_ceil(u64::from(self.amount)) + 2) * self.unit.seconds()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionLimit {
    pub maximum: u32,
    #[serde(default)]
    pub over: bool,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default = "capacity")]
    pub source_capacity: u32,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warning,
    #[default]
    Notice,
    Info,
    Debug,
}
impl LogLevel {
    fn nft(self) -> &'static str {
        match self {
            Self::Error => "err",
            Self::Warning => "warn",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Nflog {
    pub group: u16,
    pub snaplen: u16,
    pub queue_threshold: u16,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Logging {
    pub rate_per_second: u16,
    pub burst: u16,
    pub level: LogLevel,
    pub nflog: Option<Nflog>,
}
impl Default for Logging {
    fn default() -> Self {
        Self {
            rate_per_second: 5,
            burst: 10,
            level: LogLevel::Notice,
            nflog: None,
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Tracing {
    pub rate_per_second: u16,
    pub burst: u16,
}
impl Default for Tracing {
    fn default() -> Self {
        Self {
            rate_per_second: 1,
            burst: 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub chain: Chain,
    pub action: Action,
    pub reject_with: RejectWith,
    pub family: Family,
    pub protocol: Protocol,
    pub negate_protocol: bool,
    pub source: Option<AddressMatch>,
    pub destination: Option<AddressMatch>,
    pub in_interfaces: Vec<String>,
    pub negate_in_interfaces: bool,
    pub out_interfaces: Vec<String>,
    pub negate_out_interfaces: bool,
    pub source_ports: Vec<PortRange>,
    pub negate_source_ports: bool,
    pub destination_ports: Vec<PortRange>,
    pub negate_destination_ports: bool,
    pub connection_states: Vec<ConnectionState>,
    pub negate_connection_states: bool,
    pub connection_status: Option<StatusMatch>,
    pub connection_direction: Option<DirectionMatch>,
    pub connection_zone: Option<u16>,
    pub packet_mark: Option<MaskedValue>,
    pub connection_mark: Option<MaskedValue>,
    pub tcp_flags: Option<TcpFlags>,
    pub icmp_types: Vec<u8>,
    pub negate_icmp_types: bool,
    pub icmp_codes: Vec<u8>,
    pub negate_icmp_codes: bool,
    pub dscp: Option<ByteMatch>,
    pub ecn: Option<ByteMatch>,
    pub hop_limit: Option<ByteMatch>,
    pub packet_length: Option<NumberRange>,
    pub connection_bytes: Option<ConnectionCounter>,
    pub connection_packets: Option<ConnectionCounter>,
    pub rate_limit: Option<RateLimit>,
    pub connection_limit: Option<ConnectionLimit>,
    pub logging: Option<Logging>,
    pub tracing: Option<Tracing>,
    pub set_packet_mark: Option<MarkAssignment>,
    pub set_connection_mark: Option<MarkAssignment>,
    pub copy_mark: Option<MarkCopy>,
    pub set_dscp: Option<u8>,
    pub set_ecn: Option<u8>,
    pub set_packet_priority: Option<u32>,
}
impl Default for Rule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            chain: Chain::Forward,
            action: Action::Drop,
            reject_with: RejectWith::Default,
            family: Family::Any,
            protocol: Protocol::Any,
            negate_protocol: false,
            source: None,
            destination: None,
            in_interfaces: vec![],
            negate_in_interfaces: false,
            out_interfaces: vec![],
            negate_out_interfaces: false,
            source_ports: vec![],
            negate_source_ports: false,
            destination_ports: vec![],
            negate_destination_ports: false,
            connection_states: vec![],
            negate_connection_states: false,
            connection_status: None,
            connection_direction: None,
            connection_zone: None,
            packet_mark: None,
            connection_mark: None,
            tcp_flags: None,
            icmp_types: vec![],
            negate_icmp_types: false,
            icmp_codes: vec![],
            negate_icmp_codes: false,
            dscp: None,
            ecn: None,
            hop_limit: None,
            packet_length: None,
            connection_bytes: None,
            connection_packets: None,
            rate_limit: None,
            connection_limit: None,
            logging: None,
            tracing: None,
            set_packet_mark: None,
            set_connection_mark: None,
            copy_mark: None,
            set_dscp: None,
            set_ecn: None,
            set_packet_priority: None,
        }
    }
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn address(policy: &Policy, selector: &AddressMatch) -> Result<(Family, String)> {
    if let Some(name) = selector.value.strip_prefix('@') {
        ensure!(identifier(name), "invalid granular address-list name");
        let list = policy
            .address_lists
            .iter()
            .find(|l| l.name == name)
            .context("unknown granular address list")?;
        let family = match list.family.as_str() {
            "ip" => Family::Ipv4,
            "ip6" => Family::Ipv6,
            _ => bail!("invalid address-list family"),
        };
        return Ok((family, format!("@list_{name}")));
    }
    let net: IpNet = if let Ok(ip) = selector.value.parse::<IpAddr>() {
        IpNet::from(ip)
    } else {
        selector
            .value
            .parse()
            .context("granular address must be numeric CIDR/IP or @address_list")?
    };
    ensure!(
        net == net.trunc(),
        "granular address network must be canonical"
    );
    Ok((
        if net.addr().is_ipv4() {
            Family::Ipv4
        } else {
            Family::Ipv6
        },
        net.to_string(),
    ))
}
fn family(rule: &Rule, policy: &Policy) -> Result<Family> {
    let mut result = rule.family;
    let protocol_family = match rule.protocol {
        Protocol::Icmp | Protocol::Igmp => Some(Family::Ipv4),
        Protocol::Icmpv6 => Some(Family::Ipv6),
        _ => None,
    };
    for found in [
        rule.source
            .as_ref()
            .map(|s| address(policy, s).map(|v| v.0))
            .transpose()?,
        rule.destination
            .as_ref()
            .map(|s| address(policy, s).map(|v| v.0))
            .transpose()?,
        protocol_family,
    ]
    .into_iter()
    .flatten()
    {
        ensure!(
            result == Family::Any || result == found,
            "contradictory granular address/protocol family"
        );
        result = found;
    }
    Ok(result)
}
fn unique<T: Ord + Copy>(values: &[T], bound: usize) -> bool {
    values.len() <= bound && values.iter().copied().collect::<BTreeSet<_>>().len() == values.len()
}
fn validate_ports(ports: &[PortRange], negate: bool) -> Result<()> {
    ensure!(
        ports.len() <= 64 && (!negate || !ports.is_empty()),
        "invalid granular port count or empty negation"
    );
    let mut sorted: Vec<_> = ports.iter().map(|r| (r.start, r.end)).collect();
    sorted.sort();
    for (index, (start, end)) in sorted.iter().enumerate() {
        ensure!(start <= end, "reversed granular port range");
        if index > 0 {
            ensure!(
                sorted[index - 1].1 < *start,
                "overlapping granular port ranges"
            );
        }
    }
    Ok(())
}
fn validate_mask(value: u32, mask: u32) -> Result<()> {
    ensure!(
        mask != 0 && value & !mask == 0,
        "invalid granular masked value"
    );
    Ok(())
}
fn validate_range(range: &NumberRange, max: u64) -> Result<()> {
    ensure!(
        range.min <= range.max && range.max <= max,
        "invalid granular numeric range"
    );
    Ok(())
}
fn validate_source_capacity(cap: u32, total: &mut u32) -> Result<()> {
    ensure!(
        (16..=65_536).contains(&cap),
        "source admission capacity outside bounds"
    );
    *total = total
        .checked_add(cap)
        .context("source admission capacity overflow")?;
    ensure!(
        *total <= MAX_SOURCE_ENTRIES,
        "aggregate granular source admission capacity exceeds bound"
    );
    Ok(())
}

/// Does not call Policy::validate: safe for Policy's own validation path.
pub fn validate(rules: &[Rule], policy: &Policy) -> Result<()> {
    ensure!(rules.len() <= MAX_RULES, "too many granular firewall rules");
    let interfaces = policy.effective_interfaces();
    let mut ids = BTreeSet::new();
    let mut source_capacity = 0;
    for rule in rules {
        ensure!(
            identifier(&rule.id) && ids.insert(&rule.id),
            "invalid or duplicate granular rule ID"
        );
        ensure!(
            rule.name.len() <= 128 && !rule.name.chars().any(char::is_control),
            "invalid granular rule name"
        );
        let family = family(rule, policy)?;
        for (names, negative) in [
            (&rule.in_interfaces, rule.negate_in_interfaces),
            (&rule.out_interfaces, rule.negate_out_interfaces),
        ] {
            ensure!(
                names.len() <= 32 && (!negative || !names.is_empty()),
                "invalid granular interface selection"
            );
            let mut seen = BTreeSet::new();
            for name in names {
                ensure!(
                    seen.insert(name)
                        && name.len() <= 15
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
                        && interfaces.iter().any(|i| &i.name == name),
                    "unknown or duplicate granular interface"
                );
            }
        }
        ensure!(
            rule.chain != Chain::Input || rule.out_interfaces.is_empty(),
            "input has no output interface"
        );
        ensure!(
            rule.chain != Chain::Output || rule.in_interfaces.is_empty(),
            "output has no input interface"
        );
        validate_ports(&rule.source_ports, rule.negate_source_ports)?;
        validate_ports(&rule.destination_ports, rule.negate_destination_ports)?;
        let has_ports = !rule.source_ports.is_empty() || !rule.destination_ports.is_empty();
        ensure!(
            !has_ports || (rule.protocol.ports().is_some() && !rule.negate_protocol),
            "ports require a positive TCP/UDP/SCTP protocol"
        );
        ensure!(
            !rule.negate_protocol || rule.protocol != Protocol::Any,
            "cannot negate any protocol"
        );
        ensure!(
            unique(&rule.connection_states, 5)
                && (!rule.negate_connection_states || !rule.connection_states.is_empty()),
            "invalid granular connection states"
        );
        for mark in [rule.packet_mark, rule.connection_mark]
            .into_iter()
            .flatten()
        {
            validate_mask(mark.value, mark.mask)?;
        }
        if let Some(status) = &rule.connection_status {
            ensure!(
                !status.mask.is_empty() && unique(&status.mask, 7) && unique(&status.value, 7),
                "invalid connection-status flags"
            );
            ensure!(
                status.value.iter().all(|v| status.mask.contains(v)),
                "status value must be contained in its mask"
            );
        }
        if let Some(flags) = &rule.tcp_flags {
            ensure!(
                rule.protocol == Protocol::Tcp && !rule.negate_protocol,
                "TCP flags require positive TCP protocol"
            );
            ensure!(
                !flags.mask.is_empty()
                    && unique(&flags.mask, 8)
                    && unique(&flags.value, 8)
                    && flags.value.iter().all(|v| flags.mask.contains(v)),
                "invalid TCP flag mask/value"
            );
        }
        ensure!(
            unique(&rule.icmp_types, 64) && unique(&rule.icmp_codes, 32),
            "invalid ICMP selection"
        );
        ensure!(
            !rule.negate_icmp_types || !rule.icmp_types.is_empty(),
            "empty ICMP type negation"
        );
        ensure!(
            !rule.negate_icmp_codes || !rule.icmp_codes.is_empty(),
            "empty ICMP code negation"
        );
        if !rule.icmp_types.is_empty() || !rule.icmp_codes.is_empty() {
            ensure!(
                matches!(rule.protocol, Protocol::Icmp | Protocol::Icmpv6) && !rule.negate_protocol,
                "ICMP fields require positive ICMP protocol"
            );
        }
        if rule.dscp.is_some()
            || rule.ecn.is_some()
            || rule.hop_limit.is_some()
            || rule.set_dscp.is_some()
            || rule.set_ecn.is_some()
        {
            ensure!(
                family != Family::Any,
                "IP header fields require a concrete IPv4 or IPv6 family"
            );
        }
        for value in [rule.dscp.map(|v| v.value), rule.set_dscp]
            .into_iter()
            .flatten()
        {
            ensure!(value <= 63, "DSCP outside 0..63");
        }
        for value in [rule.ecn.map(|v| v.value), rule.set_ecn]
            .into_iter()
            .flatten()
        {
            ensure!(value <= 3, "ECN outside 0..3");
        }
        if let Some(range) = &rule.packet_length {
            validate_range(range, 65535)?;
        }
        for count in [rule.connection_bytes, rule.connection_packets]
            .into_iter()
            .flatten()
        {
            validate_range(&count.range, u64::MAX)?;
        }
        if let Some(rate) = &rule.rate_limit {
            ensure!(
                rate.amount > 0 && rate.burst > 0,
                "granular rate and burst must be positive"
            );
            ensure!(
                if rate.bytes {
                    rate.amount <= 1_073_741_824 && rate.burst <= 67_108_864
                } else {
                    rate.amount <= 1_000_000 && rate.burst <= 1_000_000
                },
                "granular rate or burst outside bounds"
            );
            if rate.scope == Scope::Source {
                ensure!(
                    rate.over && matches!(rule.action, Action::Drop | Action::Reject),
                    "per-source rate is a blocking over-limit admission guard"
                );
                ensure!(
                    family != Family::Any && rate.source_timeout() <= 604800,
                    "source rate requires concrete family and bounded refill time"
                );
                ensure!(
                    rule.connection_limit.is_none(),
                    "source rate and connection limit must use separate ordered rules"
                );
                validate_source_capacity(rate.source_capacity, &mut source_capacity)?;
            }
        }
        if let Some(limit) = &rule.connection_limit {
            ensure!(
                (1..=1_000_000).contains(&limit.maximum),
                "connection limit outside bounds"
            );
            ensure!(
                !rule.negate_connection_states
                    && (rule.connection_states.is_empty()
                        || rule.connection_states == [ConnectionState::New]),
                "connection admission limits require NEW state only"
            );
            ensure!(
                !rule
                    .connection_direction
                    .is_some_and(|d| d.value == ConnectionDirection::Reply && !d.negate),
                "connection admission cannot select reply direction"
            );
            if limit.scope == Scope::Source {
                ensure!(limit.over&&matches!(rule.action,Action::Drop|Action::Reject)&&family!=Family::Any,"per-source connection limit requires concrete-family blocking over-limit guard");
                ensure!(
                    rule.rate_limit.is_none(),
                    "source connection and rate limit must use separate ordered rules"
                );
                validate_source_capacity(limit.source_capacity, &mut source_capacity)?;
            }
        }
        if let Some(log) = &rule.logging {
            ensure!(
                (1..=100).contains(&log.rate_per_second) && (1..=1000).contains(&log.burst),
                "log rate or burst outside bounds"
            );
            if let Some(n) = &log.nflog {
                ensure!(
                    n.group > 0
                        && (1..=256).contains(&n.snaplen)
                        && (1..=64).contains(&n.queue_threshold),
                    "NFLOG group/snaplen/queue bounds invalid"
                );
            }
        }
        if let Some(trace) = rule.tracing {
            ensure!(
                (1..=10).contains(&trace.rate_per_second) && (1..=100).contains(&trace.burst),
                "trace rate or burst outside bounds"
            );
        }
        ensure!(
            rule.action == Action::Reject || rule.reject_with == RejectWith::Default,
            "reject mode requires reject action"
        );
        ensure!(
            rule.reject_with != RejectWith::TcpReset
                || (rule.protocol == Protocol::Tcp && !rule.negate_protocol),
            "TCP reset requires positive TCP protocol"
        );
        for set in [rule.set_packet_mark, rule.set_connection_mark]
            .into_iter()
            .flatten()
        {
            validate_mask(set.value, set.mask)?;
            ensure!(
                !policy.qos.enabled || set.mask & crate::qos::QOS_MARK_MASK == 0,
                "mark assignment overlaps active QoS class bits"
            );
        }
        if let Some(copy) = rule.copy_mark {
            ensure!(
                copy.mask != 0
                    && (!policy.qos.enabled || copy.mask & crate::qos::QOS_MARK_MASK == 0),
                "mark copy overlaps active QoS class bits or has empty mask"
            );
        }
    }
    Ok(())
}
fn comparison(negative: bool) -> &'static str {
    if negative {
        "!= "
    } else {
        ""
    }
}
fn masked(field: &str, value: u32, mask: u32, negative: bool) -> String {
    format!(
        "{field} & 0x{mask:08x} {} 0x{value:08x} ",
        if negative { "!=" } else { "==" }
    )
}
fn range(field: &str, value: &NumberRange) -> String {
    let numbers = if value.min == value.max {
        value.min.to_string()
    } else {
        format!("{}-{}", value.min, value.max)
    };
    format!("{field} {}{numbers} ", comparison(value.negate))
}
fn values<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}
fn matches(rule: &Rule, policy: &Policy) -> Result<String> {
    let family = family(rule, policy)?;
    let mut text = String::new();
    if family != Family::Any {
        text.push_str(&format!(
            "meta nfproto {} ",
            if family == Family::Ipv4 {
                "ipv4"
            } else {
                "ipv6"
            }
        ));
    }
    for (field, names, negative) in [
        ("iifname", &rule.in_interfaces, rule.negate_in_interfaces),
        ("oifname", &rule.out_interfaces, rule.negate_out_interfaces),
    ] {
        if !names.is_empty() {
            text.push_str(&format!(
                "{field} {}{{ {} }} ",
                comparison(negative),
                names
                    .iter()
                    .map(|n| format!("\"{n}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    for (field, selector) in [("saddr", &rule.source), ("daddr", &rule.destination)] {
        if let Some(selector) = selector {
            let (family, value) = address(policy, selector)?;
            text.push_str(&format!(
                "{} {field} {}{value} ",
                family.nft(),
                comparison(selector.negate)
            ));
        }
    }
    if let Some(protocol) = rule.protocol.number() {
        text.push_str(&format!(
            "meta l4proto {}{protocol} ",
            comparison(rule.negate_protocol)
        ));
    }
    for (field, ports, negative) in [
        ("sport", &rule.source_ports, rule.negate_source_ports),
        (
            "dport",
            &rule.destination_ports,
            rule.negate_destination_ports,
        ),
    ] {
        if !ports.is_empty() {
            text.push_str(&format!(
                "{} {field} {}{{ {} }} ",
                rule.protocol.ports().unwrap(),
                comparison(negative),
                ports
                    .iter()
                    .map(|r| if r.start == r.end {
                        r.start.to_string()
                    } else {
                        format!("{}-{}", r.start, r.end)
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if !rule.connection_states.is_empty() {
        text.push_str(&format!(
            "ct state {}{{ {} }} ",
            comparison(rule.negate_connection_states),
            rule.connection_states
                .iter()
                .map(|s| s.nft())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    } else if rule.connection_limit.is_some() {
        text.push_str("ct state new ");
    }
    if let Some(status) = &rule.connection_status {
        text.push_str(&masked(
            "ct status",
            status.value.iter().fold(0, |v, x| v | x.bit()),
            status.mask.iter().fold(0, |v, x| v | x.bit()),
            status.negate,
        ));
    }
    if let Some(direction) = rule.connection_direction {
        text.push_str(&format!(
            "ct direction {}{} ",
            comparison(direction.negate),
            direction.value.nft()
        ));
    }
    if let Some(zone) = rule.connection_zone {
        text.push_str(&format!("ct zone {zone} "));
    }
    for (field, mark) in [
        ("meta mark", rule.packet_mark),
        ("ct mark", rule.connection_mark),
    ] {
        if let Some(mark) = mark {
            text.push_str(&masked(field, mark.value, mark.mask, mark.negate));
        }
    }
    if let Some(flags) = &rule.tcp_flags {
        text.push_str(&format!(
            "tcp flags & 0x{:02x} {} 0x{:02x} ",
            flags.mask.iter().fold(0, |v, x| v | x.bit()),
            if flags.negate { "!=" } else { "==" },
            flags.value.iter().fold(0, |v, x| v | x.bit())
        ));
    }
    for (field, items, negative) in [
        ("type", &rule.icmp_types, rule.negate_icmp_types),
        ("code", &rule.icmp_codes, rule.negate_icmp_codes),
    ] {
        if !items.is_empty() {
            text.push_str(&format!(
                "{} {field} {}{{ {} }} ",
                if rule.protocol == Protocol::Icmp {
                    "icmp"
                } else {
                    "icmpv6"
                },
                comparison(negative),
                values(items)
            ));
        }
    }
    for (field, item) in [
        ("dscp", rule.dscp),
        ("ecn", rule.ecn),
        (
            if family == Family::Ipv4 {
                "ttl"
            } else {
                "hoplimit"
            },
            rule.hop_limit,
        ),
    ] {
        if let Some(item) = item {
            text.push_str(&format!(
                "{} {field} {}{} ",
                family.nft(),
                comparison(item.negate),
                item.value
            ));
        }
    }
    if let Some(length) = rule.packet_length {
        text.push_str(&range("meta length", &length));
    }
    for (field, item) in [
        ("bytes", rule.connection_bytes),
        ("packets", rule.connection_packets),
    ] {
        if let Some(item) = item {
            let selector = match item.direction {
                Some(d) => format!("ct {} {field}", d.nft()),
                None => format!("ct {field}"),
            };
            text.push_str(&range(&selector, &item.range));
        }
    }
    if let Some(rate) = &rule.rate_limit {
        if rate.scope == Scope::Rule {
            text.push_str(&rate.expression(rate.over));
            text.push(' ');
        }
    }
    if let Some(limit) = &rule.connection_limit {
        if limit.scope == Scope::Rule {
            text.push_str(&format!(
                "ct count {}{} ",
                if limit.over { "over " } else { "" },
                limit.maximum
            ));
        }
    }
    Ok(text)
}
fn verdict(rule: &Rule) -> &'static str {
    match rule.action {
        Action::Accept => "accept",
        Action::Drop => "drop",
        Action::Continue => "return",
        Action::Reject => match rule.reject_with {
            RejectWith::Default => "reject",
            RejectWith::TcpReset => "reject with tcp reset",
            RejectWith::NoRoute => "reject with icmpx type no-route",
            RejectWith::HostUnreachable => "reject with icmpx type host-unreachable",
            RejectWith::PortUnreachable => "reject with icmpx type port-unreachable",
            RejectWith::AdminProhibited => "reject with icmpx type admin-prohibited",
        },
    }
}
fn mark_assignment(field: &str, value: u32, mask: u32) -> String {
    format!("{field} set ({field} & 0x{:08x}) | 0x{value:08x} ", !mask)
}

/// Table-level objects and helper chains; insert inside the owned inet table.
pub fn emit_objects(rules: &[Rule], policy: &Policy) -> Result<String> {
    validate(rules, policy)?;
    let mut text = String::new();
    for rule in rules.iter().filter(|r| r.enabled) {
        let family = family(rule, policy)?;
        let id = &rule.id;
        if let Some(rate) = &rule.rate_limit {
            if rate.scope == Scope::Source {
                text.push_str(&format!("  set gf_rate_{id} {{ type {}_addr; flags dynamic,timeout; timeout {}s; size {}; }}\n",if family==Family::Ipv4{"ipv4"}else{"ipv6"},rate.source_timeout(),rate.source_capacity));
            }
        }
        if let Some(limit) = &rule.connection_limit {
            if limit.scope == Scope::Source {
                text.push_str(&format!(
                    "  set gf_conn_{id} {{ type {}_addr; flags dynamic; size {}; }}\n",
                    if family == Family::Ipv4 {
                        "ipv4"
                    } else {
                        "ipv6"
                    },
                    limit.source_capacity
                ));
            }
        }
        text.push_str(&format!("  chain gf_action_{id} {{\n"));
        // Matching the under-limit expression returns to the next policy rule.
        // Over-limit and failed bounded insertion reach the blocking verdict.
        if let Some(rate) = &rule.rate_limit {
            if rate.scope == Scope::Source {
                text.push_str(&format!(
                    "    update @gf_rate_{id} {{ {} saddr {} }} return\n",
                    family.nft(),
                    rate.expression(false)
                ));
            }
        }
        if let Some(limit) = &rule.connection_limit {
            if limit.scope == Scope::Source {
                text.push_str(&format!(
                    "    add @gf_conn_{id} {{ {} saddr ct count {} }} return\n",
                    family.nft(),
                    limit.maximum
                ));
            }
        }
        if let Some(log) = &rule.logging {
            text.push_str(&format!(
                "    limit rate {}/second burst {} packets log ",
                log.rate_per_second, log.burst
            ));
            if let Some(n) = &log.nflog {
                text.push_str(&format!(
                    "group {} prefix \"aegis:gf:{id} \" queue-threshold {} snaplen {}\n",
                    n.group, n.queue_threshold, n.snaplen
                ));
            } else {
                text.push_str(&format!(
                    "prefix \"aegis:gf:{id} \" level {}\n",
                    log.level.nft()
                ));
            }
        }
        if let Some(trace) = rule.tracing {
            text.push_str(&format!(
                "    limit rate {}/second burst {} packets meta nftrace set 1\n",
                trace.rate_per_second, trace.burst
            ));
        }
        if let Some(copy) = rule.copy_mark {
            let (source, dest) = match copy.direction {
                MarkCopyDirection::PacketToConnection => ("meta mark", "ct mark"),
                MarkCopyDirection::ConnectionToPacket => ("ct mark", "meta mark"),
            };
            if copy.mask != u32::MAX {
                // Linux 6.12 nft_bitwise cannot OR two dynamic registers. Clear
                // only the destination's selected bits, then copy each selected
                // source bit using constant masks. The source is a different
                // mark and is unchanged throughout these non-verdict rules.
                text.push_str(&format!("    {dest} set {dest} & 0x{:08x}\n", !copy.mask));
                for position in 0..32 {
                    let bit = 1u32 << position;
                    if copy.mask & bit != 0 {
                        text.push_str(&format!(
                            "    {source} & 0x{bit:08x} != 0 {dest} set {dest} | 0x{bit:08x}\n"
                        ));
                    }
                }
            }
        }
        text.push_str("    ");
        if let Some(copy) = rule.copy_mark.filter(|copy| copy.mask == u32::MAX) {
            let (source, dest) = match copy.direction {
                MarkCopyDirection::PacketToConnection => ("meta mark", "ct mark"),
                MarkCopyDirection::ConnectionToPacket => ("ct mark", "meta mark"),
            };
            text.push_str(&format!("{dest} set {source} "));
        }
        for (field, set) in [
            ("meta mark", rule.set_packet_mark),
            ("ct mark", rule.set_connection_mark),
        ] {
            if let Some(set) = set {
                text.push_str(&mark_assignment(field, set.value, set.mask));
            }
        }
        for (field, value) in [("dscp", rule.set_dscp), ("ecn", rule.set_ecn)] {
            if let Some(value) = value {
                text.push_str(&format!("{} {field} set {value} ", family.nft()));
            }
        }
        if let Some(priority) = rule.set_packet_priority {
            text.push_str(&format!("meta priority set 0x{priority:08x} "));
        }
        text.push_str(&format!(
            "counter {} comment \"granular:{id}\"\n  }}\n",
            verdict(rule)
        ));
    }
    Ok(text)
}

/// Ordered rules for an existing baseline chain. Protected platform guards
/// precede this fragment; ordinary user rules and established accepts follow.
pub fn emit(chain: &str, rules: &[Rule], policy: &Policy) -> Result<String> {
    ensure!(
        ["input", "forward", "output"].contains(&chain),
        "invalid granular target chain"
    );
    validate(rules, policy)?;
    let mut text = String::new();
    for rule in rules
        .iter()
        .filter(|r| r.enabled && r.chain.name() == chain)
    {
        text.push_str(&format!(
            "    {}jump gf_action_{} comment \"granular-match:{}\"\n",
            matches(rule, policy)?,
            rule.id,
            rule.id
        ));
    }
    Ok(text)
}

/// Nft syntax acceptance alone cannot establish that conntrack counters exist.
/// The appliance enables accounting before network services; reject live use
/// if that invariant is no longer true. Historical, unaccounted connections
/// must be re-established and cannot acquire past byte/packet observations.
pub fn native_preflight(rules: &[Rule]) -> Result<()> {
    if rules
        .iter()
        .any(|r| r.enabled && (r.connection_bytes.is_some() || r.connection_packets.is_some()))
    {
        let value = crate::storage::read_bounded(
            std::path::Path::new("/proc/sys/net/netfilter/nf_conntrack_acct"),
            16,
        )
        .context("conntrack accounting is unavailable")?;
        ensure!(std::str::from_utf8(&value)?.trim() == "1", "conntrack byte/packet predicates require nf_conntrack_acct=1 before flows are established");
    }
    Ok(())
}
