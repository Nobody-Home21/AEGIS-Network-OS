//! Typed, bounded HTB/FQ-CoDel queue trees and packet classification.
//!
//! A plan contains argv arrays, never shell commands. Egress classification is
//! emitted at postrouting; ingress is classified by TC before IFB redirection,
//! rather than relying on an nftables mark that does not exist yet. Bits 16-27
//! of skb/connection marks are reserved for queue classes; all other bits survive.

use crate::storage;
use anyhow::{bail, ensure, Context, Result};
use fs2::FileExt;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const QOS_MARK_MASK: u32 = 0x0fff0000;
const ROOT_HANDLE: &str = "ae61:";
const MAX_LINKS: usize = 16;
const MAX_CLASSES: usize = 256;
const MAX_RULES: usize = 1024;
const MAX_NATIVE_OUTPUT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Egress,
    Ingress,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    #[default]
    Any,
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Any,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct FqCodelConfig {
    pub limit_packets: u32,
    pub memory_limit_bytes: u32,
    pub flows: u32,
    pub target_ms: u32,
    pub interval_ms: u32,
    pub ecn: bool,
}
impl Default for FqCodelConfig {
    fn default() -> Self {
        Self {
            limit_packets: 4096,
            memory_limit_bytes: 4 * 1024 * 1024,
            flows: 1024,
            target_ms: 5,
            interval_ms: 100,
            ecn: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QosClass {
    pub id: u16,
    #[serde(default)]
    pub parent: Option<u16>,
    pub rate_kbit: u64,
    pub ceil_kbit: u64,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default = "default_burst")]
    pub burst_bytes: u32,
    #[serde(default = "default_quantum")]
    pub quantum: u32,
    #[serde(default)]
    pub fq_codel: FqCodelConfig,
    /// Explicit software selection of a reported NIC transmit queue. This is
    /// neither receive-side steering nor hardware offload.
    #[serde(default)]
    pub tx_queue: Option<u16>,
}
fn default_priority() -> u8 {
    4
}
fn default_burst() -> u32 {
    65536
}
fn default_quantum() -> u32 {
    1514
}
fn enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QosLink {
    pub interface: String,
    pub direction: Direction,
    pub bandwidth_kbit: u64,
    pub default_class: u16,
    pub classes: Vec<QosClass>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QosRule {
    pub id: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    pub interface: String,
    pub direction: Direction,
    #[serde(default)]
    pub family: Family,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub source_port: Option<u16>,
    #[serde(default)]
    pub destination_port: Option<u16>,
    #[serde(default)]
    pub dscp_match: Option<u8>,
    pub class_id: u16,
    #[serde(default)]
    pub set_dscp: Option<u8>,
    #[serde(default)]
    pub set_priority: Option<u32>,
    #[serde(default)]
    pub save_connection_mark: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct QosConfig {
    pub enabled: bool,
    pub links: Vec<QosLink>,
    pub rules: Vec<QosRule>,
    pub vlan_priority_maps: Vec<VlanPriorityMap>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PriorityPair {
    pub from: u8,
    pub to: u8,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VlanPriorityMap {
    pub interface: String,
    /// Received 802.1Q/802.1ad PCP (0..7) to skb priority (0..15).
    #[serde(default)]
    pub ingress: Vec<PriorityPair>,
    /// skb priority (0..15) to the emitted VLAN header PCP (0..7).
    #[serde(default)]
    pub egress: Vec<PriorityPair>,
}

fn interface_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
fn id_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn network(value: &str) -> Result<Option<IpNet>> {
    if value.is_empty() {
        return Ok(None);
    }
    let net: IpNet = value
        .parse()
        .context("QoS address matcher requires numeric CIDR")?;
    ensure!(
        net.trunc().to_string() == value,
        "QoS address matcher must use canonical CIDR"
    );
    Ok(Some(net))
}

fn families(rule: &QosRule) -> Result<Vec<Family>> {
    let mut selected = match rule.family {
        Family::Any => None,
        value => Some(value),
    };
    for net in [network(&rule.source)?, network(&rule.destination)?]
        .into_iter()
        .flatten()
    {
        let family = if net.addr().is_ipv4() {
            Family::Ipv4
        } else {
            Family::Ipv6
        };
        ensure!(
            selected.map(|f| f == family).unwrap_or(true),
            "conflicting QoS address families"
        );
        selected = Some(family);
    }
    Ok(selected
        .map(|f| vec![f])
        .unwrap_or_else(|| vec![Family::Ipv4, Family::Ipv6]))
}

fn leaves(link: &QosLink) -> BTreeSet<u16> {
    let parents: BTreeSet<_> = link.classes.iter().filter_map(|c| c.parent).collect();
    link.classes
        .iter()
        .filter(|c| !parents.contains(&c.id))
        .map(|c| c.id)
        .collect()
}

pub fn validate(config: &QosConfig, interfaces: &[String]) -> Result<()> {
    ensure!(
        config.links.len() <= MAX_LINKS
            && config.rules.len() <= MAX_RULES
            && config.vlan_priority_maps.len() <= 64,
        "QoS configuration exceeds bounds"
    );
    ensure!(
        !config.enabled || !config.links.is_empty() || !config.vlan_priority_maps.is_empty(),
        "enabled QoS requires a queue tree or an explicit VLAN priority map"
    );
    let mut link_keys = BTreeSet::new();
    for link in &config.links {
        ensure!(
            interface_valid(&link.interface) && interfaces.contains(&link.interface),
            "QoS references an unknown interface"
        );
        ensure!(
            !link.interface.starts_with("agifb"),
            "owned IFB interfaces cannot be QoS sources"
        );
        ensure!(
            link_keys.insert((&link.interface, link.direction)),
            "duplicate QoS interface/direction"
        );
        ensure!(
            (1..=100_000_000).contains(&link.bandwidth_kbit),
            "QoS bandwidth must be 1-100000000 kbit/s"
        );
        ensure!(
            !link.classes.is_empty() && link.classes.len() <= MAX_CLASSES,
            "invalid QoS class count"
        );
        let mut classes = BTreeMap::new();
        let leaf_ids = leaves(link);
        for class in &link.classes {
            if let Some(queue) = class.tx_queue {
                ensure!(
                    link.direction == Direction::Egress
                        && leaf_ids.contains(&class.id)
                        && queue < 4096,
                    "TX queue selection requires an egress leaf and a queue index below4096"
                );
            }
            ensure!(
                (2..=4095).contains(&class.id) && classes.insert(class.id, class).is_none(),
                "QoS class id must be unique and 2-4095"
            );
            ensure!(
                class.rate_kbit > 0
                    && class.rate_kbit <= class.ceil_kbit
                    && class.ceil_kbit <= link.bandwidth_kbit,
                "invalid QoS rate/ceiling"
            );
            ensure!(class.priority <= 7, "HTB priority must be 0-7");
            ensure!(
                (1600..=16 * 1024 * 1024).contains(&class.burst_bytes),
                "QoS burst is out of bounds"
            );
            ensure!(
                (256..=65536).contains(&class.quantum),
                "QoS quantum is out of bounds"
            );
            let fq = &class.fq_codel;
            ensure!(
                (16..=1_000_000).contains(&fq.limit_packets)
                    && (65536..=256 * 1024 * 1024).contains(&fq.memory_limit_bytes),
                "FQ-CoDel queue bounds are invalid"
            );
            ensure!(
                (16..=65536).contains(&fq.flows)
                    && (1..=1000).contains(&fq.target_ms)
                    && (fq.target_ms..=10_000).contains(&fq.interval_ms),
                "FQ-CoDel timing/flow settings are invalid"
            );
        }
        for class in &link.classes {
            let mut visited = BTreeSet::from([class.id]);
            let mut parent = class.parent;
            while let Some(id) = parent {
                ensure!(visited.insert(id), "cyclic QoS class hierarchy");
                let p = classes
                    .get(&id)
                    .context("QoS parent class does not exist")?;
                ensure!(
                    class.ceil_kbit <= p.ceil_kbit,
                    "QoS child ceiling exceeds ancestor ceiling"
                );
                parent = p.parent;
            }
        }
        let mut guarantees: BTreeMap<Option<u16>, u64> = BTreeMap::new();
        for class in &link.classes {
            *guarantees.entry(class.parent).or_default() += class.rate_kbit;
        }
        for (parent, total) in guarantees {
            let rate = parent
                .map(|id| classes[&id].rate_kbit)
                .unwrap_or(link.bandwidth_kbit);
            ensure!(
                total <= rate,
                "QoS child guarantees exceed their parent rate"
            );
        }
        ensure!(
            leaves(link).contains(&link.default_class),
            "QoS default class must name a leaf"
        );
    }
    let mut mapped = BTreeSet::new();
    for map in &config.vlan_priority_maps {
        ensure!(
            interface_valid(&map.interface)
                && interfaces.contains(&map.interface)
                && mapped.insert(&map.interface),
            "VLAN priority map requires a unique known interface"
        );
        ensure!(
            map.ingress.len() <= 8
                && map.egress.len() <= 16
                && (!map.ingress.is_empty() || !map.egress.is_empty()),
            "VLAN priority map bounds exceeded or empty map"
        );
        for (pairs, from_max, to_max) in [(&map.ingress, 7, 15), (&map.egress, 15, 7)] {
            let mut sources = BTreeSet::new();
            for p in pairs {
                ensure!(
                    p.from <= from_max && p.to <= to_max && sources.insert(p.from),
                    "VLAN PCP/priority value is out of bounds or a source is duplicated"
                );
            }
        }
    }
    let mut ids = BTreeSet::new();
    for rule in &config.rules {
        ensure!(
            id_valid(&rule.id) && ids.insert(&rule.id),
            "invalid or duplicate QoS rule id"
        );
        let link = config
            .links
            .iter()
            .find(|l| l.interface == rule.interface && l.direction == rule.direction)
            .context("QoS rule references an absent queue tree")?;
        ensure!(
            leaves(link).contains(&rule.class_id),
            "QoS classifier must select a leaf class"
        );
        families(rule)?;
        ensure!(
            (rule.source_port.is_none() && rule.destination_port.is_none())
                || rule.protocol != Protocol::Any,
            "QoS port matching needs TCP or UDP"
        );
        ensure!(
            rule.source_port != Some(0) && rule.destination_port != Some(0),
            "QoS ports must be nonzero"
        );
        ensure!(
            rule.dscp_match.map(|n| n <= 63).unwrap_or(true)
                && rule.set_dscp.map(|n| n <= 63).unwrap_or(true),
            "DSCP is a six-bit value"
        );
        ensure!(
            rule.set_priority.map(|n| n <= 15).unwrap_or(true),
            "packet priority must be 0-15; class-handle injection is forbidden"
        );
        ensure!(
            !rule.save_connection_mark || rule.direction == Direction::Egress,
            "ingress classification precedes conntrack; save_connection_mark requires egress"
        );
    }
    Ok(())
}

fn class_mark(id: u16) -> u32 {
    u32::from(id) << 16
}
fn class_id(id: u16) -> String {
    format!("ae61:{id:x}")
}
pub fn ifb_name(interface: &str) -> String {
    format!("agifb{}", &storage::digest(interface.as_bytes())[..8])
}

pub fn compile_nft(config: &QosConfig, interfaces: &[String]) -> Result<String> {
    validate(config, interfaces)?;
    let mut text = String::from("# AEGIS queue classification v1\nadd table inet aegis_qos\ndelete table inet aegis_qos\ntable inet aegis_qos {\n  comment \"aegis:qos:v1\"\n");
    if config.enabled {
        for (index, link) in config
            .links
            .iter()
            .enumerate()
            .filter(|(_, l)| l.direction == Direction::Egress)
        {
            text.push_str(&format!("  chain classify_{index} {{\n"));
            for rule in config.rules.iter().filter(|r| {
                r.enabled && r.interface == link.interface && r.direction == Direction::Egress
            }) {
                for family in families(rule)? {
                    let ip = if family == Family::Ipv4 { "ip" } else { "ip6" };
                    let mut matcher = format!(
                        "meta nfproto {} ",
                        if family == Family::Ipv4 {
                            "ipv4"
                        } else {
                            "ipv6"
                        }
                    );
                    if !rule.source.is_empty() {
                        matcher.push_str(&format!("{ip} saddr {} ", rule.source));
                    }
                    if !rule.destination.is_empty() {
                        matcher.push_str(&format!("{ip} daddr {} ", rule.destination));
                    }
                    let protocol = match rule.protocol {
                        Protocol::Any => None,
                        Protocol::Tcp => Some("tcp"),
                        Protocol::Udp => Some("udp"),
                    };
                    if let Some(protocol) = protocol {
                        matcher.push_str(&format!("meta l4proto {protocol} "));
                        if let Some(port) = rule.source_port {
                            matcher.push_str(&format!("{protocol} sport {port} "));
                        }
                        if let Some(port) = rule.destination_port {
                            matcher.push_str(&format!("{protocol} dport {port} "));
                        }
                    }
                    if let Some(dscp) = rule.dscp_match {
                        matcher.push_str(&format!("{ip} dscp {dscp} "));
                    }
                    let mut actions = format!(
                        "counter meta mark set (meta mark & 0xf000ffff) | 0x{:08x} ",
                        class_mark(rule.class_id)
                    );
                    if let Some(dscp) = rule.set_dscp {
                        actions.push_str(&format!("{ip} dscp set {dscp} "));
                    }
                    if let Some(priority) = rule.set_priority {
                        actions.push_str(&format!("meta priority set {priority} "));
                    }
                    if rule.save_connection_mark {
                        // A constant selected class preserves unrelated CT
                        // bits without newer two-register bitwise support.
                        actions.push_str(&format!(
                            "ct mark set (ct mark & 0xf000ffff) | 0x{:08x} ",
                            class_mark(rule.class_id)
                        ));
                    }
                    text.push_str(&format!(
                        "    {matcher}{actions}return comment \"qos:{}\"\n",
                        rule.id
                    ));
                }
            }
            text.push_str(&format!(
                "    meta mark set (meta mark & 0xf000ffff) | 0x{:08x}\n  }}\n",
                class_mark(link.default_class)
            ));
        }
        text.push_str("  chain classify_egress {\n    type filter hook postrouting priority -140; policy accept;\n");
        for (index, link) in config
            .links
            .iter()
            .enumerate()
            .filter(|(_, l)| l.direction == Direction::Egress)
        {
            text.push_str(&format!(
                "    oifname \"{}\" jump classify_{index}\n",
                link.interface
            ));
        }
        text.push_str("  }\n");
    }
    text.push_str("}\n");
    Ok(text)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NativeTool {
    Tc,
    Ip,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeCommand {
    pub tool: NativeTool,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlannedLink {
    pub interface: String,
    pub direction: Direction,
    pub device: String,
    pub commands: Vec<NativeCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QosPlan {
    pub schema_version: u32,
    pub links: Vec<PlannedLink>,
    pub vlan_priority_maps: Vec<VlanPriorityMap>,
}

fn tc(args: Vec<String>) -> NativeCommand {
    NativeCommand {
        tool: NativeTool::Tc,
        args,
    }
}
fn ip(args: Vec<String>) -> NativeCommand {
    NativeCommand {
        tool: NativeTool::Ip,
        args,
    }
}
fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).into()).collect()
}

fn ordered_classes(link: &QosLink) -> Vec<&QosClass> {
    let mut output = Vec::new();
    let mut seen = BTreeSet::new();
    while output.len() < link.classes.len() {
        for class in &link.classes {
            if !seen.contains(&class.id) && class.parent.map(|p| seen.contains(&p)).unwrap_or(true)
            {
                seen.insert(class.id);
                output.push(class);
            }
        }
    }
    output
}

fn ingress_actions(
    rule: Option<&QosRule>,
    class: u16,
    family: Family,
    destination: &str,
) -> Vec<String> {
    let mut result = argv(&[
        "action",
        "skbedit",
        "mark",
        &format!("0x{:08x}/0x{QOS_MARK_MASK:08x}", class_mark(class)),
    ]);
    if let Some(rule) = rule {
        if let Some(priority) = rule.set_priority {
            result.extend(argv(&["priority", &priority.to_string()]));
        }
    }
    // Chained TC actions do not share a uniform default control result.
    // In particular pedit and csum default to pass, which ends the chain:
    // IPv4 would reach routing with its old header checksum and both families
    // could skip IFB shaping. Every mutation must explicitly continue until
    // the final redirect consumes the packet.
    result.push("pipe".into());
    if let Some(rule) = rule {
        if let Some(dscp) = rule.set_dscp {
            let (protocol, field) = if family == Family::Ipv4 {
                ("ip", "dsfield")
            } else {
                ("ip6", "traffic_class")
            };
            result.extend(argv(&[
                "action",
                "pedit",
                "ex",
                "munge",
                protocol,
                field,
                "set",
                &(u16::from(dscp) << 2).to_string(),
                "retain",
                "0xfc",
                "pipe",
            ]));
            if family == Family::Ipv4 {
                result.extend(argv(&["action", "csum", "ip4h", "pipe"]));
            }
        }
    }
    result.extend(argv(&[
        "action",
        "mirred",
        "egress",
        "redirect",
        "dev",
        destination,
    ]));
    result
}

pub fn plan(config: &QosConfig, interfaces: &[String]) -> Result<QosPlan> {
    validate(config, interfaces)?;
    let mut planned = QosPlan {
        schema_version: 1,
        links: Vec::new(),
        vlan_priority_maps: Vec::new(),
    };
    if !config.enabled {
        return Ok(planned);
    }
    planned.vlan_priority_maps = config.vlan_priority_maps.clone();
    for link in &config.links {
        let device = if link.direction == Direction::Ingress {
            ifb_name(&link.interface)
        } else {
            link.interface.clone()
        };
        let mut commands = Vec::new();
        if link.direction == Direction::Ingress {
            commands.push(ip(argv(&["link", "add", "name", &device, "type", "ifb"])));
            commands.push(ip(argv(&[
                "link",
                "set",
                "dev",
                &device,
                "alias",
                &format!("aegis:qos:v1:{}", link.interface),
            ])));
            commands.push(ip(argv(&["link", "set", "dev", &device, "up"])));
        }
        commands.push(tc(argv(&[
            "qdisc",
            "replace",
            "dev",
            &device,
            "root",
            "handle",
            ROOT_HANDLE,
            "htb",
            "default",
            &format!("{:x}", link.default_class),
            "r2q",
            "10",
        ])));
        commands.push(tc(argv(&[
            "class",
            "replace",
            "dev",
            &device,
            "parent",
            ROOT_HANDLE,
            "classid",
            "ae61:1",
            "htb",
            "rate",
            &format!("{}kbit", link.bandwidth_kbit),
            "ceil",
            &format!("{}kbit", link.bandwidth_kbit),
        ])));
        let leaf = leaves(link);
        for class in ordered_classes(link) {
            commands.push(tc(argv(&[
                "class",
                "replace",
                "dev",
                &device,
                "parent",
                &class_id(class.parent.unwrap_or(1)),
                "classid",
                &class_id(class.id),
                "htb",
                "rate",
                &format!("{}kbit", class.rate_kbit),
                "ceil",
                &format!("{}kbit", class.ceil_kbit),
                "prio",
                &class.priority.to_string(),
                "burst",
                &class.burst_bytes.to_string(),
                "cburst",
                &class.burst_bytes.to_string(),
                "quantum",
                &class.quantum.to_string(),
            ])));
            if leaf.contains(&class.id) {
                let fq = &class.fq_codel;
                commands.push(tc(argv(&[
                    "qdisc",
                    "replace",
                    "dev",
                    &device,
                    "parent",
                    &class_id(class.id),
                    "handle",
                    &format!("{:x}:", class.id),
                    "fq_codel",
                    "limit",
                    &fq.limit_packets.to_string(),
                    "memory_limit",
                    &fq.memory_limit_bytes.to_string(),
                    "flows",
                    &fq.flows.to_string(),
                    "target",
                    &format!("{}ms", fq.target_ms),
                    "interval",
                    &format!("{}ms", fq.interval_ms),
                    if fq.ecn { "ecn" } else { "noecn" },
                ])));
                let mut filter = argv(&[
                    "filter",
                    "replace",
                    "dev",
                    &device,
                    "parent",
                    ROOT_HANDLE,
                    "protocol",
                    "all",
                    "pref",
                    &class.id.to_string(),
                    "handle",
                    &format!("0x{:08x}/0x{QOS_MARK_MASK:08x}", class_mark(class.id)),
                    "fw",
                    "classid",
                    &class_id(class.id),
                ]);
                if let Some(queue) = class.tx_queue {
                    filter.extend(argv(&[
                        "action",
                        "skbedit",
                        "queue_mapping",
                        &queue.to_string(),
                    ]));
                }
                commands.push(tc(filter));
            }
        }
        if link.direction == Direction::Ingress {
            commands.push(tc(argv(&[
                "qdisc",
                "add",
                "dev",
                &link.interface,
                "handle",
                "ffff:",
                "ingress",
            ])));
            let mut preference = 1000u16;
            for rule in config.rules.iter().filter(|r| {
                r.enabled && r.interface == link.interface && r.direction == Direction::Ingress
            }) {
                for family in families(rule)? {
                    let mut args = argv(&[
                        "filter",
                        "add",
                        "dev",
                        &link.interface,
                        "parent",
                        "ffff:",
                        "protocol",
                        if family == Family::Ipv4 { "ip" } else { "ipv6" },
                        "pref",
                        &preference.to_string(),
                        "flower",
                        "skip_hw",
                    ]);
                    if !rule.source.is_empty() {
                        args.extend(argv(&["src_ip", &rule.source]));
                    }
                    if !rule.destination.is_empty() {
                        args.extend(argv(&["dst_ip", &rule.destination]));
                    }
                    if rule.protocol != Protocol::Any {
                        args.extend(argv(&[
                            "ip_proto",
                            if rule.protocol == Protocol::Tcp {
                                "tcp"
                            } else {
                                "udp"
                            },
                        ]));
                        if let Some(port) = rule.source_port {
                            args.extend(argv(&["src_port", &port.to_string()]));
                        }
                        if let Some(port) = rule.destination_port {
                            args.extend(argv(&["dst_port", &port.to_string()]));
                        }
                    }
                    if let Some(dscp) = rule.dscp_match {
                        args.extend(argv(&["ip_tos", &format!("0x{:02x}/0xfc", dscp << 2)]));
                    }
                    args.extend(ingress_actions(Some(rule), rule.class_id, family, &device));
                    commands.push(tc(args));
                    preference += 1;
                }
            }
            let mut default = argv(&[
                "filter",
                "add",
                "dev",
                &link.interface,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "pref",
                "65534",
                "matchall",
                "skip_hw",
            ]);
            default.extend(ingress_actions(
                None,
                link.default_class,
                Family::Any,
                &device,
            ));
            commands.push(tc(default));
        }
        planned.links.push(PlannedLink {
            interface: link.interface.clone(),
            direction: link.direction,
            device,
            commands,
        });
    }
    ensure!(
        planned
            .links
            .iter()
            .map(|l| l.commands.len())
            .sum::<usize>()
            <= 16384,
        "QoS native plan exceeds bound"
    );
    Ok(planned)
}

fn run(command: &NativeCommand) -> Result<Vec<u8>> {
    let paths = match command.tool {
        NativeTool::Tc => ["/usr/sbin/tc", "/sbin/tc", "/usr/bin/tc", "/bin/tc"],
        NativeTool::Ip => ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"],
    };
    let binary = paths
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .context("required QoS native tool is unavailable")?;
    let mut child = Command::new(binary)
        .args(&command.args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().context("QoS tool stdout unavailable")?;
    let stderr = child.stderr.take().context("QoS tool stderr unavailable")?;
    let output = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_NATIVE_OUTPUT as u64 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.take(8193).read_to_end(&mut bytes).map(|_| bytes)
    });
    let deadline = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if deadline.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = output.join();
            let _ = errors.join();
            bail!("QoS native operation timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let bytes = output
        .join()
        .map_err(|_| anyhow::anyhow!("QoS output reader failed"))??;
    let diagnostic = errors
        .join()
        .map_err(|_| anyhow::anyhow!("QoS error reader failed"))??;
    ensure!(
        bytes.len() <= MAX_NATIVE_OUTPUT && diagnostic.len() <= 8192,
        "QoS native output exceeded bound"
    );
    ensure!(
        status.success(),
        "QoS native command failed: {}",
        String::from_utf8_lossy(&diagnostic)
            .chars()
            .filter(|c| !c.is_control())
            .take(512)
            .collect::<String>()
    );
    Ok(bytes)
}

fn fq_codel_flow_observation(item: &Value, qdiscs: &[Value]) -> bool {
    let Some(object) = item.as_object() else {
        return false;
    };
    if item["class"] != "fq_codel"
        || object
            .keys()
            .any(|key| !matches!(key.as_str(), "class" | "handle" | "parent"))
    {
        return false;
    }
    let (Some(parent), Some(handle)) = (item["parent"].as_str(), item["handle"].as_str()) else {
        return false;
    };
    let Some((major, flow)) = handle.split_once(':') else {
        return false;
    };
    let Ok(flow) = (if flow.is_empty() {
        Ok(0)
    } else {
        u32::from_str_radix(flow, 16)
    }) else {
        return false;
    };
    // fq_codel's class walker emits ephemeral flow buckets as traffic arrives.
    // They are not configurable HTB classes. Ignore only the documented shape
    // under an observed fq_codel leaf, with the exact handle and flow bounds.
    parent == format!("{major}:")
        && flow <= u16::MAX as u32
        && qdiscs.iter().any(|q| {
            q["kind"] == "fq_codel"
                && q["handle"] == parent
                && q["options"]["flows"].as_u64().is_some_and(|count| {
                    // The kernel walks i+1 and applies TC_H_MIN. With the
                    // supported maximum 65,536 flows, its final bucket
                    // therefore appears as minor zero (often printed "").
                    (1..=65_536).contains(&count)
                        && if flow == 0 {
                            count == 65_536
                        } else {
                            u64::from(flow) <= count
                        }
                })
        })
}

fn configuration_observation(mut value: Value) -> Result<Value> {
    let qdiscs = value["qdisc"]
        .as_array()
        .context("missing QoS qdisc observation")?
        .clone();
    value["class"]
        .as_array_mut()
        .context("missing QoS class observation")?
        .retain(|item| !fq_codel_flow_observation(item, &qdiscs));
    for qdisc in value["qdisc"].as_array_mut().unwrap() {
        // iproute2 prints this packet counter even without -s. It is not an
        // HTB setting. Keep all actual settings, including direct_qlen, exact.
        if qdisc["kind"] == "htb" && qdisc["options"]["direct_packets_stat"].is_u64() {
            qdisc["options"]
                .as_object_mut()
                .unwrap()
                .remove("direct_packets_stat");
        }
    }
    Ok(value)
}

fn observe_configuration(device: &str, ingress: bool) -> Result<Value> {
    configuration_observation(observe(device, ingress)?)
}

fn observe(device: &str, ingress: bool) -> Result<Value> {
    let mut result = serde_json::Map::new();
    for kind in ["qdisc", "class", "filter"] {
        let mut args = argv(&["-j", kind, "show", "dev", device]);
        if kind == "filter" {
            args.extend(argv(&[
                "parent",
                if ingress { "ffff:" } else { ROOT_HANDLE },
            ]));
        }
        let mut value: Value =
            serde_json::from_slice(&run(&tc(args))?).context("QoS readback is not valid JSON")?;
        let items = value
            .as_array_mut()
            .context("QoS readback is not an array")?;
        if kind == "qdisc" {
            // The same physical interface may have independent ingress and
            // egress trees. Do not make one journal entry claim the other.
            items.retain(|q| matches!(q["kind"].as_str(), Some("ingress" | "clsact")) == ingress);
        } else if kind == "class" && ingress {
            items.clear();
        }
        result.insert(kind.into(), value);
    }
    Ok(Value::Object(result))
}

fn device_details(device: &str) -> Result<Value> {
    let links: Vec<Value> = serde_json::from_slice(&run(&ip(argv(&[
        "-d", "-j", "link", "show", "dev", device,
    ])))?)?;
    ensure!(
        links.len() == 1 && links[0]["ifname"].as_str() == Some(device),
        "QoS device identity unavailable"
    );
    Ok(links.into_iter().next().expect("one link was checked"))
}
fn read_link(device: &str) -> Result<Value> {
    let link = device_details(device)?;
    Ok(
        json!({"ifindex":link["ifindex"],"ifname":link["ifname"],"address":link["address"],"kind":link["linkinfo"]["info_kind"],"ifalias":link["ifalias"],"parent":link["link"],"vlan_id":link["linkinfo"]["info_data"]["id"],"vlan_protocol":link["linkinfo"]["info_data"]["protocol"],"tx_queues":link["num_tx_queues"]}),
    )
}

fn validate_tx_queues(config: &QosConfig) -> Result<()> {
    if !config.enabled {
        return Ok(());
    }
    for link in &config.links {
        if link.classes.iter().any(|c| c.tx_queue.is_some()) {
            let details = device_details(&link.interface)?;
            let queues = details["num_tx_queues"]
                .as_u64()
                .context("device does not report its transmit queue count")?;
            ensure!(queues > 0, "device reports no transmit queues");
            for class in &link.classes {
                if let Some(queue) = class.tx_queue {
                    ensure!(
                        u64::from(queue) < queues,
                        "requested transmit queue exceeds the device's reported queue count"
                    );
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedLink {
    link: PlannedLink,
    identity: Value,
    device_identity: Value,
    observed: Value,
    ingress_observed: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    boot_id: String,
    config: QosConfig,
    interfaces: Vec<String>,
    links: Vec<OwnedLink>,
}

fn journal_directory() -> Result<(PathBuf, String)> {
    let ns = fs::read_link("/proc/self/ns/net")?;
    let inode: u64 = ns
        .to_str()
        .and_then(|v| v.strip_prefix("net:["))
        .and_then(|v| v.strip_suffix(']'))
        .context("network namespace unavailable for QoS ownership")?
        .parse()?;
    ensure!(inode != 0, "invalid QoS namespace");
    let boot = String::from_utf8(storage::read_bounded(
        Path::new("/proc/sys/kernel/random/boot_id"),
        64,
    )?)?
    .trim()
    .to_string();
    ensure!(
        boot.len() == 36 && boot.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'),
        "invalid boot identity"
    );
    Ok((
        Path::new("/run/aegis/qos").join(format!("net-{inode}")),
        boot,
    ))
}

fn check_owned(owned: &OwnedLink) -> Result<()> {
    ensure!(
        read_link(&owned.link.interface)? == owned.identity
            && read_link(&owned.link.device)? == owned.device_identity,
        "QoS interface identity changed; refusing ownership adoption"
    );
    ensure!(
        observe_configuration(&owned.link.device, false)?
            == configuration_observation(owned.observed.clone())?,
        "QoS tree changed outside AEGIS; refusing destructive reconciliation"
    );
    if let Some(previous) = &owned.ingress_observed {
        ensure!(
            observe_configuration(&owned.link.interface, true)?
                == configuration_observation(previous.clone())?,
            "QoS ingress filters changed outside AEGIS"
        );
    }
    Ok(())
}

fn ensure_unowned_available(link: &PlannedLink) -> Result<()> {
    read_link(&link.interface)?;
    let qdiscs: Vec<Value> = serde_json::from_slice(&run(&tc(argv(&[
        "-j",
        "qdisc",
        "show",
        "dev",
        &link.interface,
    ])))?)?;
    if link.direction == Direction::Ingress {
        ensure!(
            !qdiscs
                .iter()
                .any(|q| matches!(q["kind"].as_str(), Some("ingress" | "clsact"))),
            "foreign ingress qdisc exists; not replacing it"
        );
        let all: Vec<Value> = serde_json::from_slice(&run(&ip(argv(&["-j", "link", "show"])))?)?;
        ensure!(
            !all.iter()
                .any(|l| l["ifname"].as_str() == Some(&link.device)),
            "unowned IFB name conflict"
        );
    } else {
        ensure!(
            qdiscs.iter().all(|q| q["root"].as_bool() != Some(true)
                || (q["handle"].as_str() == Some("0:")
                    && matches!(
                        q["kind"].as_str(),
                        Some("noqueue" | "mq" | "fq_codel" | "pfifo_fast" | "fq")
                    ))),
            "foreign root qdisc exists; not replacing it"
        );
    }
    Ok(())
}

fn remove_owned(link: &PlannedLink) -> Result<()> {
    if link.direction == Direction::Ingress {
        run(&tc(argv(&[
            "qdisc",
            "del",
            "dev",
            &link.interface,
            "ingress",
        ])))?;
        run(&ip(argv(&["link", "del", "dev", &link.device])))?;
    } else {
        run(&tc(argv(&["qdisc", "del", "dev", &link.device, "root"])))?;
    }
    Ok(())
}

fn link_exists(device: &str) -> Result<bool> {
    let links: Vec<Value> = serde_json::from_slice(&run(&ip(argv(&["-j", "link", "show"])))?)?;
    Ok(links.iter().any(|l| l["ifname"].as_str() == Some(device)))
}

fn has_root(device: &str) -> Result<bool> {
    let qdiscs: Vec<Value> =
        serde_json::from_slice(&run(&tc(argv(&["-j", "qdisc", "show", "dev", device])))?)?;
    if let Some(root) = qdiscs.iter().find(|q| q["root"] == true) {
        if root["handle"] == "0:" {
            return Ok(false);
        }
        ensure!(
            root["kind"] == "htb" && root["handle"] == ROOT_HANDLE,
            "QoS rollback encountered an unknown root qdisc"
        );
        return Ok(true);
    }
    Ok(false)
}

fn has_ingress(device: &str) -> Result<bool> {
    let qdiscs: Vec<Value> =
        serde_json::from_slice(&run(&tc(argv(&["-j", "qdisc", "show", "dev", device])))?)?;
    if let Some(q) = qdiscs
        .iter()
        .find(|q| matches!(q["kind"].as_str(), Some("ingress" | "clsact")))
    {
        ensure!(
            q["kind"] == "ingress" && q["handle"] == "ffff:",
            "QoS rollback encountered unknown ingress ownership"
        );
        return Ok(true);
    }
    Ok(false)
}

struct Progress {
    link: PlannedLink,
    source_identity: Value,
    ifb_identity: Option<Value>,
    root_created: bool,
    ingress_created: bool,
}

impl Progress {
    fn new(link: &PlannedLink) -> Result<Self> {
        Ok(Self {
            link: link.clone(),
            source_identity: read_link(&link.interface)?,
            ifb_identity: None,
            root_created: false,
            ingress_created: false,
        })
    }
    fn record(&mut self, command: &NativeCommand) -> Result<()> {
        if command.tool == NativeTool::Ip
            && command.args.first().map(String::as_str) == Some("link")
        {
            self.ifb_identity = Some(read_link(&self.link.device)?);
        }
        if command.tool == NativeTool::Tc
            && command.args.first().map(String::as_str) == Some("qdisc")
        {
            if command.args.get(4).map(String::as_str) == Some("root") {
                self.root_created = true;
            }
            if command.args.last().map(String::as_str) == Some("ingress") {
                self.ingress_created = true;
            }
        }
        Ok(())
    }
    fn cleanup(&self) -> Result<()> {
        ensure!(
            read_link(&self.link.interface)? == self.source_identity,
            "QoS candidate source identity changed during rollback"
        );
        if self.ingress_created && has_ingress(&self.link.interface)? {
            run(&tc(argv(&[
                "qdisc",
                "del",
                "dev",
                &self.link.interface,
                "ingress",
            ])))?;
        }
        if let Some(identity) = &self.ifb_identity {
            if link_exists(&self.link.device)? {
                ensure!(
                    &read_link(&self.link.device)? == identity,
                    "QoS candidate IFB identity changed during rollback"
                );
                run(&ip(argv(&["link", "del", "dev", &self.link.device])))?;
            }
        } else if self.root_created && has_root(&self.link.device)? {
            run(&tc(argv(&[
                "qdisc",
                "del",
                "dev",
                &self.link.device,
                "root",
            ])))?;
        }
        Ok(())
    }
}

fn finish_previous_removal(owned: &OwnedLink) -> Result<()> {
    ensure!(
        read_link(&owned.link.interface)? == owned.identity,
        "previous QoS interface identity changed during rollback"
    );
    if owned.link.direction == Direction::Ingress {
        if has_ingress(&owned.link.interface)? {
            run(&tc(argv(&[
                "qdisc",
                "del",
                "dev",
                &owned.link.interface,
                "ingress",
            ])))?;
        }
        if link_exists(&owned.link.device)? {
            ensure!(
                read_link(&owned.link.device)? == owned.device_identity,
                "previous QoS IFB identity changed during rollback"
            );
            run(&ip(argv(&["link", "del", "dev", &owned.link.device])))?;
        }
    } else if has_root(&owned.link.device)? {
        run(&tc(argv(&[
            "qdisc",
            "del",
            "dev",
            &owned.link.device,
            "root",
        ])))?;
    }
    Ok(())
}

fn capture(link: &PlannedLink) -> Result<OwnedLink> {
    let observed = observe_configuration(&link.device, false)?;
    ensure!(
        observed["qdisc"]
            .as_array()
            .context("missing qdisc readback")?
            .iter()
            .any(|q| q["kind"] == "htb" && q["handle"] == ROOT_HANDLE && q["root"] == true),
        "configured HTB root missing from readback"
    );
    let device_identity = read_link(&link.device)?;
    if link.direction == Direction::Ingress {
        ensure!(
            device_identity["kind"] == "ifb"
                && device_identity["ifalias"] == format!("aegis:qos:v1:{}", link.interface),
            "IFB identity proof failed"
        );
    }
    Ok(OwnedLink {
        link: link.clone(),
        identity: read_link(&link.interface)?,
        device_identity,
        observed,
        ingress_observed: if link.direction == Direction::Ingress {
            Some(observe_configuration(&link.interface, true)?)
        } else {
            None
        },
    })
}

/// Apply only inside a dedicated appliance. Lab callers should expose `plan`
/// and `compile_nft` without invoking this function. The ownership journal is
/// deliberately outside exchangeable configuration/backup banks.
fn apply_trees(config: &QosConfig, interfaces: &[String]) -> Result<Value> {
    let next = plan(config, interfaces)?;
    let (directory, boot) = journal_directory()?;
    storage::private_dir(Path::new("/run/aegis"))?;
    storage::private_dir(Path::new("/run/aegis/qos"))?;
    storage::private_dir(&directory)?;
    let journal_path = directory.join("owned.json");
    let previous = if journal_path.exists() {
        let value: Journal =
            serde_json::from_slice(&storage::read_bounded(&journal_path, storage::MAX_STATE)?)?;
        ensure!(
            value.version == 1 && value.boot_id == boot,
            "QoS ownership journal belongs to a different boot"
        );
        validate(&value.config, &value.interfaces)?;
        ensure!(
            plan(&value.config, &value.interfaces)?.links
                == value
                    .links
                    .iter()
                    .map(|l| l.link.clone())
                    .collect::<Vec<_>>(),
            "QoS journal plan does not match its typed policy"
        );
        value
    } else {
        Journal {
            version: 1,
            boot_id: boot.clone(),
            config: QosConfig::default(),
            interfaces: Vec::new(),
            links: Vec::new(),
        }
    };
    for owned in &previous.links {
        check_owned(owned)?;
    }
    if previous.config == *config && previous.interfaces == interfaces {
        return Ok(
            json!({"applied":true,"changed":false,"links":previous.links.len(),"mark_mask":QOS_MARK_MASK}),
        );
    }
    for link in &next.links {
        if !previous
            .links
            .iter()
            .any(|o| o.link.interface == link.interface && o.link.direction == link.direction)
        {
            ensure_unowned_available(link)?;
        }
    }
    let mut removed = Vec::new();
    let mut installed = Vec::new();
    let mut progress = Vec::new();
    let operation = (|| -> Result<()> {
        for owned in previous.links.iter().rev() {
            removed.push(owned.link.clone());
            remove_owned(&owned.link)?;
        }
        for link in &next.links {
            progress.push(Progress::new(link)?);
            for command in &link.commands {
                run(command)?;
                progress
                    .last_mut()
                    .expect("progress was just added")
                    .record(command)?;
            }
            installed.push(capture(link)?);
        }
        let receipt = Journal {
            version: 1,
            boot_id: boot.clone(),
            config: config.clone(),
            interfaces: interfaces.to_vec(),
            links: installed.clone(),
        };
        storage::atomic_json(&journal_path, &receipt)?;
        Ok(())
    })();
    if let Err(error) = operation {
        // Only completed mutating commands establish candidate ownership.
        // A failed qdisc/class/filter command does not authorize adopting a
        // preexisting tree; its successfully installed parent may be removed.
        let rollback = (|| -> Result<()> {
            for candidate in progress.iter().rev() {
                candidate.cleanup()?;
            }
            let mut restored = Vec::new();
            for old in &previous.links {
                if removed.iter().any(|l| l == &old.link) {
                    finish_previous_removal(old)?;
                    ensure_unowned_available(&old.link)?;
                    for command in &old.link.commands {
                        run(command)?;
                    }
                    restored.push(capture(&old.link)?);
                } else {
                    check_owned(old)?;
                    restored.push(old.clone());
                }
            }
            storage::atomic_json(
                &journal_path,
                &Journal {
                    links: restored,
                    ..previous.clone()
                },
            )?;
            Ok(())
        })();
        if let Err(rollback) = rollback {
            bail!("QoS candidate failed ({error}); recovery also failed ({rollback}); preserve journal and inspect native state");
        }
        bail!("QoS candidate failed and the previous owned trees were restored: {error}");
    }
    Ok(json!({"applied":true,"changed":true,"links":next.links.len(),"mark_mask":QOS_MARK_MASK}))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct VlanState {
    ingress: BTreeMap<u32, u32>,
    egress: BTreeMap<u32, u32>,
}
fn desired_vlan(map: &VlanPriorityMap) -> VlanState {
    VlanState {
        ingress: map
            .ingress
            .iter()
            .filter(|p| p.to != 0)
            .map(|p| (u32::from(p.from), u32::from(p.to)))
            .collect(),
        egress: map
            .egress
            .iter()
            .filter(|p| p.to != 0)
            .map(|p| (u32::from(p.from), u32::from(p.to)))
            .collect(),
    }
}
fn observe_vlan(interface: &str) -> Result<VlanState> {
    let link = device_details(interface)?;
    ensure!(
        link["linkinfo"]["info_kind"].as_str() == Some("vlan"),
        "PCP mapping requires a native VLAN interface"
    );
    let parse = |name: &str| -> Result<BTreeMap<u32, u32>> {
        let value = &link["linkinfo"]["info_data"][name];
        if value.is_null() {
            return Ok(BTreeMap::new());
        }
        let values = value
            .as_array()
            .context("unexpected VLAN priority map JSON")?;
        ensure!(
            values.len() <= 4096,
            "VLAN priority map readback exceeds bounds"
        );
        let mut output = BTreeMap::new();
        for pair in values {
            let from = u32::try_from(
                pair["from"]
                    .as_u64()
                    .context("VLAN mapping has no source")?,
            )?;
            let to = u32::try_from(pair["to"].as_u64().context("VLAN mapping has no target")?)?;
            if to != 0 {
                ensure!(
                    output.insert(from, to).is_none(),
                    "duplicate native VLAN priority mapping"
                );
            }
        }
        Ok(output)
    };
    Ok(VlanState {
        ingress: parse("ingress_qos")?,
        egress: parse("egress_qos")?,
    })
}
fn set_vlan(interface: &str, state: &VlanState) -> Result<()> {
    // Complete bounded maps clear entries removed from the policy. No VLAN ID,
    // protocol,parent,admission or link lifecycle operation is changed here.
    ensure!(
        state.ingress.iter().all(|(a, b)| *a <= 7 && *b <= 15)
            && state.egress.iter().all(|(a, b)| *a <= 15 && *b <= 7),
        "cannot replay unbounded VLAN priorities"
    );
    let mut args = argv(&[
        "link",
        "set",
        "dev",
        interface,
        "type",
        "vlan",
        "ingress-qos-map",
    ]);
    for from in 0..8 {
        args.push(format!(
            "{from}:{}",
            state.ingress.get(&from).copied().unwrap_or(0)
        ));
    }
    args.push("egress-qos-map".into());
    for from in 0..16 {
        args.push(format!(
            "{from}:{}",
            state.egress.get(&from).copied().unwrap_or(0)
        ));
    }
    run(&ip(args))?;
    ensure!(
        observe_vlan(interface)? == *state,
        "VLAN priority readback differs from requested mapping"
    );
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedVlan {
    config: VlanPriorityMap,
    identity: Value,
    observed: VlanState,
    original: VlanState,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VlanJournal {
    version: u32,
    boot_id: String,
    maps: Vec<OwnedVlan>,
}
fn check_vlan(owned: &OwnedVlan) -> Result<()> {
    ensure!(
        read_link(&owned.config.interface)? == owned.identity,
        "VLAN interface identity changed; refusing mapping ownership"
    );
    ensure!(
        observe_vlan(&owned.config.interface)? == owned.observed,
        "VLAN priority maps were changed by another owner"
    );
    Ok(())
}

/// One serialized transaction covers queue trees, software TX queue selection,
/// and VLAN PCP maps. Native packet admission remains a caller-owned nft batch.
pub fn apply(_state_dir: &Path, config: &QosConfig, interfaces: &[String]) -> Result<Value> {
    crate::maintenance::require_appliance()?;
    let next = plan(config, interfaces)?;
    let (directory, boot) = journal_directory()?;
    storage::private_dir(Path::new("/run/aegis"))?;
    storage::private_dir(Path::new("/run/aegis/qos"))?;
    storage::private_dir(&directory)?;
    let guard = storage::private_file(&directory.join("transaction.lock"), false)?;
    guard
        .try_lock_exclusive()
        .context("another QoS transaction is active")?;
    validate_tx_queues(config)?;
    let previous: Option<Journal> = if directory.join("owned.json").exists() {
        Some(serde_json::from_slice(&storage::read_bounded(
            &directory.join("owned.json"),
            storage::MAX_STATE,
        )?)?)
    } else {
        None
    };
    if let Some(p) = &previous {
        ensure!(
            p.version == 1 && p.boot_id == boot,
            "queue ownership does not match this boot"
        );
        validate(&p.config, &p.interfaces)?;
    }
    let map_file = directory.join("vlan-owned.json");
    let maps: VlanJournal = if map_file.exists() {
        serde_json::from_slice(&storage::read_bounded(&map_file, storage::MAX_STATE)?)?
    } else {
        VlanJournal {
            version: 1,
            boot_id: boot.clone(),
            maps: vec![],
        }
    };
    ensure!(
        maps.version == 1 && maps.boot_id == boot && maps.maps.len() <= 64,
        "invalid VLAN mapping receipt"
    );
    let expected = previous
        .as_ref()
        .filter(|p| p.config.enabled)
        .map(|p| p.config.vlan_priority_maps.clone())
        .unwrap_or_default();
    ensure!(
        expected
            == maps
                .maps
                .iter()
                .map(|m| m.config.clone())
                .collect::<Vec<_>>(),
        "VLAN mapping and queue receipts disagree; explicit recovery is required"
    );
    for m in &maps.maps {
        ensure!(
            m.observed == desired_vlan(&m.config) && m.original == VlanState::default(),
            "invalid VLAN mapping ownership proof"
        );
        check_vlan(m)?;
    }
    let mut prepared = Vec::new();
    for map in &next.vlan_priority_maps {
        let identity = read_link(&map.interface)?;
        let observed = observe_vlan(&map.interface)?;
        let original = if let Some(old) = maps
            .maps
            .iter()
            .find(|m| m.config.interface == map.interface)
        {
            old.original.clone()
        } else {
            ensure!(
                observed == VlanState::default(),
                "refusing to replace preexisting unowned VLAN priority maps"
            );
            observed.clone()
        };
        prepared.push(OwnedVlan {
            config: map.clone(),
            identity,
            observed: desired_vlan(map),
            original,
        });
    }
    let mut result = apply_trees(config, interfaces)?;
    let same_maps = expected == next.vlan_priority_maps;
    let operation = (|| -> Result<()> {
        if !same_maps {
            for old in &maps.maps {
                set_vlan(&old.config.interface, &old.original)?;
            }
            for map in &prepared {
                ensure!(
                    read_link(&map.config.interface)? == map.identity,
                    "VLAN device changed during apply"
                );
                set_vlan(&map.config.interface, &map.observed)?;
            }
        }
        storage::atomic_json(
            &map_file,
            &VlanJournal {
                version: 1,
                boot_id: boot.clone(),
                maps: prepared.clone(),
            },
        )?;
        Ok(())
    })();
    if let Err(error) = operation {
        let recovery = (|| -> Result<()> {
            for map in &prepared {
                ensure!(
                    read_link(&map.config.interface)? == map.identity,
                    "cannot restore a replaced VLAN device"
                );
                let current = observe_vlan(&map.config.interface)?;
                let old = maps
                    .maps
                    .iter()
                    .find(|m| m.config.interface == map.config.interface);
                ensure!(current==map.original||current==map.observed||old.is_some_and(|m|current==m.observed),"VLAN mapping changed outside the failed transaction; refusing rollback adoption");
                set_vlan(&map.config.interface, &map.original)?;
            }
            for map in &maps.maps {
                ensure!(
                    read_link(&map.config.interface)? == map.identity,
                    "cannot restore a replaced VLAN device"
                );
                let current = observe_vlan(&map.config.interface)?;
                ensure!(
                    current == map.original || current == map.observed,
                    "retired VLAN mapping changed outside the failed transaction"
                );
                set_vlan(&map.config.interface, &map.observed)?;
            }
            if let Some(previous) = &previous {
                apply_trees(&previous.config, &previous.interfaces)?;
            } else {
                apply_trees(&QosConfig::default(), interfaces)?;
            }
            storage::atomic_json(&map_file, &maps)?;
            Ok(())
        })();
        if let Err(recovery) = recovery {
            bail!("QoS/VLAN apply failed ({error}); rollback incomplete ({recovery})")
        }
        bail!("QoS/VLAN apply failed and the previous owned configuration was restored: {error}")
    }
    result["changed"] = json!(result["changed"].as_bool().unwrap_or(true) || !same_maps);
    result["vlan_priority_maps"] = json!(prepared.len());
    result["tx_queue_selection"]=json!("software selection with observed device bounds; hardware offload and RX steering are separate capabilities");
    Ok(result)
}

/// Read-only health proof. A successful native query alone is not sufficient:
/// the current boot receipt, exact typed plan, device identities, all owned
/// qdisc/class/filter configuration and VLAN mappings must still agree. Native
/// packet counters and FQ-CoDel's ephemeral flow buckets are observations.
pub fn healthy(config: &QosConfig, interfaces: &[String]) -> Result<bool> {
    let expected = plan(config, interfaces)?;
    let check = (|| -> Result<bool> {
        let (directory, boot) = journal_directory()?;
        let receipt = directory.join("owned.json");
        if !receipt.exists() {
            return Ok(!config.enabled && !directory.join("vlan-owned.json").exists());
        }
        let lock_path = directory.join("transaction.lock");
        ensure!(
            fs::symlink_metadata(&lock_path)?.is_file(),
            "invalid QoS transaction lock"
        );
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW);
        let lock = options.open(&lock_path)?;
        FileExt::try_lock_shared(&lock).context("QoS transaction is in progress")?;
        let previous: Journal =
            serde_json::from_slice(&storage::read_bounded(&receipt, storage::MAX_STATE)?)?;
        if previous.version != 1
            || previous.boot_id != boot
            || previous.config != *config
            || previous.interfaces != interfaces
        {
            return Ok(false);
        }
        if expected.links
            != previous
                .links
                .iter()
                .map(|l| l.link.clone())
                .collect::<Vec<_>>()
        {
            return Ok(false);
        }
        validate_tx_queues(config)?;
        for owned in &previous.links {
            check_owned(owned)?;
        }
        let path = directory.join("vlan-owned.json");
        let maps: VlanJournal = if path.exists() {
            serde_json::from_slice(&storage::read_bounded(&path, storage::MAX_STATE)?)?
        } else {
            VlanJournal {
                version: 1,
                boot_id: boot.clone(),
                maps: vec![],
            }
        };
        if maps.version != 1
            || maps.boot_id != boot
            || maps
                .maps
                .iter()
                .map(|m| m.config.clone())
                .collect::<Vec<_>>()
                != expected.vlan_priority_maps
        {
            return Ok(false);
        }
        for map in &maps.maps {
            if map.observed != desired_vlan(&map.config) || map.original != VlanState::default() {
                return Ok(false);
            }
            check_vlan(map)?;
        }
        Ok(true)
    })();
    Ok(check.unwrap_or(false))
}

pub fn status(config: &QosConfig, interfaces: &[String], live: bool) -> Result<Value> {
    let plan = plan(config, interfaces)?;
    if !live {
        return Ok(
            json!({"configured":config,"live":false,"available":false,"plan":plan,"mark_mask":QOS_MARK_MASK}),
        );
    }
    let mut observed = Vec::new();
    for link in &plan.links {
        match observe(&link.device, false) {
            Ok(state) => observed.push(json!({"interface":link.interface,"direction":link.direction,"device":link.device,"available":true,"state":state})),
            Err(error) => observed.push(json!({"interface":link.interface,"direction":link.direction,"device":link.device,"available":false,"error":error.to_string()})),
        }
    }
    let vlans: Vec<_> = plan
        .vlan_priority_maps
        .iter()
        .map(|m| match observe_vlan(&m.interface) {
            Ok(value) => json!({"interface":m.interface,"available":true,"state":value}),
            Err(error) => {
                json!({"interface":m.interface,"available":false,"error":error.to_string()})
            }
        })
        .collect();
    Ok(
        json!({"configured":config,"live":true,"links":observed,"vlan_priority_maps":vlans,"mark_mask":QOS_MARK_MASK,"tx_queue_selection":"software, bounded by reported TX queues"}),
    )
}

#[cfg(test)]
mod native_observation_tests {
    use super::*;

    fn receipt() -> Value {
        json!({
            "qdisc":[
                {"kind":"htb","handle":"ae61:","root":true,"refcnt":2,
                 "options":{"r2q":10,"default":"0x2","direct_packets_stat":0,"direct_qlen":1000}},
                {"kind":"fq_codel","handle":"2a:","parent":"ae61:2a",
                 "options":{"limit":4096,"flows":1024,"quantum":1514,"ecn":true}}
            ],
            "class":[{"class":"htb","handle":"ae61:2a","parent":"ae61:1",
                      "leaf":"0x2a","prio":1,"rate":250000,"ceil":1250000,"burst":65536}],
            "filter":[{"kind":"fw","pref":42,"options":{
                "fw":{"mark":"0x2a0000","mask":"0xfff0000"},"classid":"ae61:2a",
                "actions":[{"kind":"skbedit","queue_mapping":0,"control_action":{"type":"pipe"}}]
            }}]
        })
    }

    #[test]
    fn traffic_observations_do_not_invalidate_native_ownership() {
        let original = receipt();
        let mut current = original.clone();
        current["class"].as_array_mut().unwrap().push(json!({
            "class":"fq_codel","handle":"2a:395","parent":"2a:"
        }));
        current["qdisc"][0]["options"]["direct_packets_stat"] = json!(17);
        assert_eq!(
            configuration_observation(current).unwrap(),
            configuration_observation(original).unwrap()
        );
    }

    #[test]
    fn native_ownership_still_detects_queue_classifier_and_action_changes() {
        let original = configuration_observation(receipt()).unwrap();
        for pointer in [
            "/class/0/rate",
            "/class/0/ceil",
            "/class/0/handle",
            "/class/0/parent",
            "/qdisc/0/options/direct_qlen",
            "/qdisc/1/options/flows",
            "/filter/0/options/fw/mask",
            "/filter/0/options/classid",
            "/filter/0/options/actions/0/queue_mapping",
            "/filter/0/options/actions/0/control_action/type",
        ] {
            let mut changed = receipt();
            *changed.pointer_mut(pointer).unwrap() = json!("foreign");
            assert_ne!(
                configuration_observation(changed).unwrap(),
                original,
                "ownership lost {pointer}"
            );
        }
        for flow in [
            json!({"class":"fq_codel","handle":"2a:401","parent":"2a:"}),
            json!({"class":"fq_codel","handle":"77:1","parent":"77:"}),
            json!({"class":"fq_codel","handle":"2a:0","parent":"2a:"}),
            json!({"class":"fq_codel","handle":"2a:395","parent":"2a:","rate":10}),
            json!({"class":"htb","handle":"2a:395","parent":"2a:"}),
        ] {
            let mut changed = receipt();
            changed["class"].as_array_mut().unwrap().push(flow);
            assert_ne!(configuration_observation(changed).unwrap(), original);
        }
    }

    #[test]
    fn final_fq_codel_bucket_wraps_only_at_the_native_maximum() {
        let mut maximum = receipt();
        maximum["qdisc"][1]["options"]["flows"] = json!(65_536);
        let expected = configuration_observation(maximum.clone()).unwrap();
        for handle in ["2a:", "2a:0", "2a:ffff"] {
            let mut current = maximum.clone();
            current["class"].as_array_mut().unwrap().push(json!({
                "class":"fq_codel", "handle":handle, "parent":"2a:"
            }));
            assert_eq!(configuration_observation(current).unwrap(), expected);
        }
        for (flows, handle) in [(65_535, "2a:"), (65_535, "2a:0"), (65_536, "2a:10000")] {
            let mut current = maximum.clone();
            current["qdisc"][1]["options"]["flows"] = json!(flows);
            let before = configuration_observation(current.clone()).unwrap();
            current["class"].as_array_mut().unwrap().push(json!({
                "class":"fq_codel", "handle":handle, "parent":"2a:"
            }));
            assert_ne!(configuration_observation(current).unwrap(), before);
        }
    }
}
