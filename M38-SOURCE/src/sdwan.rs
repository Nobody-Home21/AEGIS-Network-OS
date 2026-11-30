//! M33: native, connection-affine IPv4 SD-WAN policy projection.
//!
//! This module deliberately has no independent firewall hook or policy-accept
//! verdict. The existing AEGIS nft transaction owns every generated rule.
//! A per-WAN routing table retains an unreachable default when an uplink fails.
//! Established NAT sessions are *not* moved to another ISP after failure.
use crate::policy::Policy;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Low nibble routing marks do not intersect QoS's 0x0fff0000 class bits.
/// This is intentionally not operator-configurable: multiple owners of the
/// same skb/conntrack mark field would silently break affinity.
pub const MARK_MASK: u32 = 0x0000_00f0;
pub const MARK_CLEAR: u32 = !MARK_MASK;
/// Probe traffic has a distinct bit that normal forwarded flows cannot set.
pub const PROBE_FLAG: u32 = 0x0000_0100;
/// 0x90 is outside the eight physical-WAN IDs (0x10..0x80).
/// New anchored internet sessions retain this mark throughout underlay roaming.
pub const ANCHOR_MARK: u32 = 0x0000_0090;
pub const ANCHOR_TABLE: u32 = 2200;
pub const ANCHOR_PROBE_TABLE: u32 = 2201;
pub const ANCHOR_PRIORITY: u32 = 18998;
pub const ANCHOR_PROBE_PRIORITY: u32 = 18898;
fn is_false(value: &bool) -> bool { !*value }
pub const OWNED_MARK_MASK: u32 = MARK_MASK | PROBE_FLAG;
pub const QUARANTINE_MARK: u32 = 0x0000_00f0;
pub const QUARANTINE_TABLE: u32 = 2199;
pub const PROBE_TABLE_BASE: u32 = 2300;
pub const PROBE_PRIORITY_BASE: u32 = 18900;
pub const QUARANTINE_PRIORITY: u32 = 18999;
const MAX_WANS: usize = 8;
const MAX_WEIGHT_SLOTS: u32 = 256;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SdwanConfig {
    pub enabled: bool,
    pub lan: Vec<String>,
    pub uplinks: Vec<Uplink>,
    /// Off by default for wire-compatible upgrades from M33. When enabled,
    /// independent IPv6 health and route tables are mandatory for every WAN.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ipv6_enabled: bool,
    /// Only the secured, stable-egress overlay can retain ordinary Internet
    /// session identity across public ISP changes. Direct WAN failover cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_anchor: Option<EgressAnchor>,
    /// Existing AEGIS-managed WireGuard tunnels whose outer UDP packets must
    /// fail over with the WAN. Absence preserves M32/M33 compatibility.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wireguard_overlays: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uplink {
    pub name: String,
    pub device: String,
    pub gateway4: String,
    pub source4: String,
    pub table: u32,
    pub weight: u16,
    pub probes4: Vec<Probe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Path>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Path {
    pub source6: String,
    pub gateway6: String,
    pub probes6: Vec<Probe>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressAnchor {
    /// Existing, locally managed WireGuard interface, never a physical WAN.
    pub tunnel: String,
    /// Fixed tunnel interface IPv4 and IPv6 address/prefixes.
    pub source4: String,
    pub source6: String,
    /// Stable remote tunnel interface addresses (NOT public ISP addresses).
    pub peer4: String,
    pub peer6: String,
    pub probe_port: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub host: String,
    pub port: u16,
}

pub fn is_disabled(value: &SdwanConfig) -> bool {
    !value.enabled && value.lan.is_empty() && value.uplinks.is_empty() && value.wireguard_overlays.is_empty() && !value.ipv6_enabled && value.egress_anchor.is_none()
}

pub fn mark(index: usize) -> u32 { ((index as u32) + 1) << 4 }

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 15 && value.bytes().all(|b|
        b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn parse_source(value: &str) -> Result<Ipv4Net, String> {
    let net = value.parse::<Ipv4Net>()
        .map_err(|_| "SD-WAN source4 must be an IPv4 address/prefix".to_string())?;
    let a = net.addr();
    if a.is_unspecified() || a.is_loopback() || a.is_multicast()
        || a.is_broadcast() || a.octets()[0] == 0 {
        return Err("SD-WAN source must be usable unicast IPv4".into());
    }
    Ok(net)
}

fn parse_source6(value: &str) -> Result<Ipv6Net, String> {
    let source = value.parse::<Ipv6Net>().map_err(|_| "SD-WAN source6 requires IPv6/CIDR".to_string())?;
    let ip = source.addr();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_unicast_link_local() {
        return Err("SD-WAN IPv6 source must be non-link-local unicast".into());
    }
    Ok(source)
}

fn validate_ipv6_path(v6: &Ipv6Path, interface_addresses: &[String]) -> Result<(), String> {
    let source = parse_source6(&v6.source6)?;
    // A directly attached Internet WAN must have a global-scope source,
    // not a ULA/link-local address that cannot be routed as its egress SNAT.
    if source.addr().octets()[0] & 0xe0 != 0x20 {
        return Err("Direct IPv6 WAN source6 must use a globally routable IPv6 prefix".into());
    }
    if !interface_addresses.contains(&v6.source6) {
        return Err("SD-WAN source6 must match the configured WAN interface".into());
    }
    let gateway = v6.gateway6.parse::<Ipv6Addr>().map_err(|_| "SD-WAN gateway6 must be numeric IPv6".to_string())?;
    if gateway.is_unspecified() || gateway.is_loopback() || gateway.is_multicast()
        || gateway == source.addr() || !(gateway.is_unicast_link_local() || source.contains(&gateway)) {
        return Err("SD-WAN gateway6 must be link-local or an on-link unicast peer".into());
    }
    if !(2..=4).contains(&v6.probes6.len()) {
        return Err("SD-WAN IPv6 requires two to four independent probes".into());
    }
    let mut endpoints = BTreeSet::new();
    for probe in &v6.probes6 {
        let host = probe.host.parse::<Ipv6Addr>().map_err(|_| "SD-WAN probe6 must be numeric IPv6".to_string())?;
        if probe.port == 0 || host.is_unspecified() || host.is_loopback() || host.is_multicast()
            || host.is_unicast_link_local() || host == source.addr() || !endpoints.insert((host, probe.port)) {
            return Err("SD-WAN IPv6 probe endpoint invalid/duplicated".into());
        }
    }
    Ok(())
}

fn validate_anchor(config: &SdwanConfig, policy: &Policy) -> Result<(), String> {
    let Some(anchor) = &config.egress_anchor else { return Ok(()); };
    if !config.ipv6_enabled {return Err("Dual-stack egress anchor requires IPv6 SD-WAN enabled".into());}
    if !valid_id(&anchor.tunnel) || !config.wireguard_overlays.contains(&anchor.tunnel) {
        return Err("Egress anchor must be bound to an explicitly managed WireGuard overlay".into());
    }
    let wg = policy.advanced.wireguard.iter().find(|w|w.enabled && w.name==anchor.tunnel)
        .ok_or("Egress anchor tunnel not configured in the native WireGuard manager")?;
    if wg.peers.len()!=1 || wg.peers[0].install_routes || !(1..=25).contains(&wg.peers[0].keepalive_seconds) {
        return Err("Egress anchor requires one peer, kernel routes disabled and keepalive 1-25 seconds".into());
    }
    if !wg.peers[0].allowed_ips.contains(&"0.0.0.0/0".to_string())
        || !wg.peers[0].allowed_ips.contains(&"::/0".to_string()) {
        return Err("Anchor peer must permit both IPv4 and IPv6 default prefixes".into());
    }
    if !wg.addresses.contains(&anchor.source4) || !wg.addresses.contains(&anchor.source6) {
        return Err("Anchor tunnel source addresses must match configured WireGuard addresses".into());
    }
    let a4 = parse_source(&anchor.source4)?;
    let a6 = parse_source6(&anchor.source6)?;
    let p4 = anchor.peer4.parse::<Ipv4Addr>().map_err(|_|"Anchor peer4 invalid".to_string())?;
    let p6 = anchor.peer6.parse::<Ipv6Addr>().map_err(|_|"Anchor peer6 invalid".to_string())?;
    if !a4.contains(&p4) || p4==a4.addr() || p4.is_unspecified() || p4.is_multicast()
        || (a4.prefix_len()<31 && (p4==a4.network() || p4==a4.broadcast()))
        || !a6.contains(&p6) || p6==a6.addr() || p6.is_unspecified() || p6.is_multicast()
        || p6.is_unicast_link_local() || anchor.probe_port==0 {
        return Err("Anchor probe endpoints must be distinct on-link peers with a TCP health port".into());
    }
    Ok(())
}

pub fn validate(config: &SdwanConfig, policy: &Policy) -> Result<(), String> {
    if !config.enabled {
        if !config.lan.is_empty() || !config.uplinks.is_empty() || !config.wireguard_overlays.is_empty() || config.ipv6_enabled || config.egress_anchor.is_some() {
            return Err("disabled SD-WAN must have no steering configuration".into());
        }
        return Ok(());
    }
    if config.lan.is_empty() || config.lan.len() > 16
        || !(2..=MAX_WANS).contains(&config.uplinks.len()) {
        return Err("SD-WAN requires 1-16 LANs and 2-8 uplinks".into());
    }
    let mut names = BTreeSet::new();
    for lan in &config.lan {
        if !valid_id(lan) || !names.insert(lan.as_str()) {
            return Err("SD-WAN LAN name invalid/duplicated".into());
        }
        let iface = policy.interfaces.iter().find(|i| i.name == *lan)
            .ok_or("SD-WAN LAN interface missing from effective policy")?;
        if iface.zone != "lan" || iface.addresses.iter().all(|a|
            a.parse::<IpNet>().map_or(true, |n| !n.addr().is_ipv4())) || (config.ipv6_enabled && iface.addresses.iter().all(|a| a.parse::<IpNet>().map_or(true, |n| !matches!(n, IpNet::V6(ref v) if !v.addr().is_unicast_link_local())))) {
            return Err("SD-WAN LAN requires an addressed LAN zone".into());
        }
    }
    let mut overlay_names = BTreeSet::new();
    if config.wireguard_overlays.len()>8 {return Err("SD-WAN supports at most eight managed WireGuard overlays".into());}
    for tunnel in &config.wireguard_overlays {
        if !valid_id(tunnel) || !overlay_names.insert(tunnel.as_str()) || names.contains(tunnel.as_str()) {
            return Err("SD-WAN WireGuard overlay identity invalid or duplicates a physical interface".into());
        }
        let wg = policy.advanced.wireguard.iter().find(|w|w.enabled && w.name==*tunnel)
            .ok_or("SD-WAN overlay must be an existing enabled managed WireGuard interface")?;
        if wg.peers.is_empty() || wg.peers.iter().any(|peer| {
            peer.endpoint.as_deref().and_then(|value|
                value.parse::<std::net::SocketAddrV4>().ok()).is_none_or(|address|
                address.port() == 0 || address.ip().is_unspecified() ||
                address.ip().is_multicast() || address.ip().is_loopback() ||
                address.ip().is_broadcast() || address.ip().is_link_local())
        }) {
            return Err("SD-WAN WireGuard overlay peers require fixed usable IPv4 endpoints".into());
        }
    }
    let mut tables = BTreeSet::new();
    let mut gateway_sources = BTreeSet::new();
    let mut sources6 = BTreeSet::new();
    let mut total = 0u32;
    for (index, wan) in config.uplinks.iter().enumerate() {
        if !valid_id(&wan.name) || !valid_id(&wan.device)
            || !names.insert(wan.device.as_str())
            || !tables.insert(wan.table)
            || !(2100..=2198).contains(&wan.table)
            || !(1..=100).contains(&wan.weight) {
            return Err("SD-WAN WAN ID, interface, table or weight invalid/duplicated".into());
        }
        if wan.name != wan.device || policy.management.interface == wan.device
            || policy.management.additional_interfaces.contains(&wan.device) {
            return Err("SD-WAN uplinks must use dedicated, non-management interface names".into());
        }
        let iface = policy.interfaces.iter().find(|i| i.name == wan.device)
            .ok_or("SD-WAN WAN interface missing from effective policy")?;
        if iface.zone != "wan" || iface.dhcp_client {
            return Err("SD-WAN requires an addressed, statically configured WAN zone".into());
        }
        let source = parse_source(&wan.source4)?;
        let gateway: Ipv4Addr = wan.gateway4.parse()
            .map_err(|_| "SD-WAN gateway4 is not numeric IPv4".to_string())?;
        if gateway == source.addr() || !source.contains(&gateway)
            || gateway.is_unspecified() || gateway.is_loopback() || gateway.is_multicast()
            || (source.prefix_len() < 31 &&
                (gateway == source.network() || gateway == source.broadcast())) {
            return Err("SD-WAN gateway must be a usable directly connected peer".into());
        }
        if !iface.addresses.iter().any(|s| s == &wan.source4) {
            return Err("SD-WAN source4 must match the active WAN interface address".into());
        }
        if !(2..=4).contains(&wan.probes4.len()) {
            return Err("SD-WAN requires two to four per-WAN IPv4 TCP probes".into());
        }
        let mut targets = BTreeSet::new();
        for probe in &wan.probes4 {
            let target = probe.host.parse::<Ipv4Addr>()
                .map_err(|_| "SD-WAN probe host must be numeric IPv4".to_string())?;
            if probe.port == 0 || target.is_unspecified() || target.is_multicast()
                || target.is_loopback() || target == source.addr()
                || !targets.insert((target, probe.port)) {
                return Err("SD-WAN probe endpoints must be distinct usable hosts and ports".into());
            }
        }
        if config.ipv6_enabled {
            let v6 = wan.ipv6.as_ref().ok_or("IPv6 SD-WAN requires IPv6 details on every uplink")?;
            validate_ipv6_path(v6, &iface.addresses)?;
            let v6source = parse_source6(&v6.source6)?;
            if !sources6.insert(v6source.addr()) {
                return Err("IPv6 WAN sources must be unique across independent ISPs".into());
            }
            for lan_name in &config.lan {
                let iface_lan = policy.interfaces.iter().find(|i|i.name==*lan_name).ok_or("SD-WAN LAN missing")?;
                for net in iface_lan.addresses.iter().filter_map(|s|s.parse::<Ipv6Net>().ok()) {
                    if net.contains(&v6source.addr()) || v6source.contains(&net.addr()) {
                        return Err("WAN IPv6 prefix overlaps an SD-WAN LAN prefix".into());
                    }
                }
            }
        } else if wan.ipv6.is_some() {
            return Err("IPv6 uplink details require ipv6_enabled".into());
        }
        if !gateway_sources.insert(source.addr()) {
            return Err("SD-WAN WAN source4 duplicated".into());
        }
        if mark(index) & !MARK_MASK != 0 {
            return Err("SD-WAN mark field exhausted".into());
        }
        total += u32::from(wan.weight);
    }
    if total > MAX_WEIGHT_SLOTS {
        return Err("SD-WAN aggregate weights exceed bounded 256-slot kernel map".into());
    }
    // Preserve the SD-WAN mark field against every competing native writer.
    if policy.mangle.iter().any(|r| r.enabled && r.action == "mark") {
        return Err("SD-WAN conflicts with legacy unmasked mangle mark rules".into());
    }
    for rule in policy.granular_rules.iter().filter(|r| r.enabled) {
        if rule.set_packet_mark.is_some_and(|m| m.mask & OWNED_MARK_MASK != 0)
            || rule.set_connection_mark.is_some_and(|m| m.mask & OWNED_MARK_MASK != 0)
            || rule.copy_mark.is_some_and(|m| m.mask & OWNED_MARK_MASK != 0) {
            return Err("SD-WAN reserved marks overlap granular firewall writers".into());
        }
    }
    if policy.raw.iter().any(|r| r.enabled && r.action == "notrack") {
        return Err("SD-WAN requires conntrack; active NOTRACK rules are incompatible".into());
    }
    validate_anchor(config,policy)?;
    if OWNED_MARK_MASK & crate::qos::QOS_MARK_MASK != 0 {
        return Err("SD-WAN and QoS mark ownership overlap".into());
    }
    Ok(())
}

/// Preflight on the persisted *network topology* before accepting a guarded
/// network transaction. The runtime policy subsequently checks observed WAN
/// addresses again, so a lost/incorrect lease cannot activate SD-WAN.
pub fn validate_network(config: &SdwanConfig, network: &crate::network::NetworkConfig) -> Result<(), String> {
    if !config.enabled {
        return if is_disabled(config) { Ok(()) } else {
            Err("disabled SD-WAN cannot retain active configuration".into())
        };
    }
    if config.lan.is_empty() || config.lan.len() > 16 || !(2..=MAX_WANS).contains(&config.uplinks.len()) {
        return Err("SD-WAN topology requires LAN and 2-8 static WANs".into());
    }
    let mut used = BTreeSet::new();
    let mut overlays = BTreeSet::new();
    if config.wireguard_overlays.len()>8 || config.wireguard_overlays.iter().any(|w|
        !valid_id(w) || !overlays.insert(w)) {
        return Err("SD-WAN overlay names invalid or duplicated".into());
    }
    let mut tables = BTreeSet::new();
    let mut total = 0u32;
    for lan in &config.lan {
        let i = network.interfaces.iter().find(|i| i.name == *lan)
            .ok_or("SD-WAN LAN is missing")?;
        if !used.insert(lan.as_str()) || !i.enabled || i.role != "lan" ||
            i.ipv4_mode != "static" || !valid_id(lan) || i.addresses.iter().all(|a|
                a.parse::<IpNet>().map_or(true, |n| !n.addr().is_ipv4())) || (config.ipv6_enabled && i.addresses.iter().all(|a|a.parse::<IpNet>().map_or(true, |n|!matches!(n, IpNet::V6(ref v) if !v.addr().is_unicast_link_local())))) {
            return Err("SD-WAN LAN must be enabled, unique and statically addressed".into());
        }
    }
    for w in &config.uplinks {
        let i = network.interfaces.iter().find(|i| i.name == w.device)
            .ok_or("SD-WAN WAN is missing")?;
        if !used.insert(w.device.as_str()) || !tables.insert(w.table)
            || w.name != w.device || !i.enabled || i.role != "wan"
            || i.ipv4_mode != "static" || !i.addresses.contains(&w.source4)
            || !valid_id(&w.device) || !(2100..=2198).contains(&w.table)
            || !(1..=100).contains(&w.weight)
            || network.management.interfaces.contains(&i.id) {
            return Err("SD-WAN WAN must be distinct, static, non-management and table-owned".into());
        }
        let source = parse_source(&w.source4)?;
        let gateway = w.gateway4.parse::<Ipv4Addr>()
            .map_err(|_| "SD-WAN gateway4 must be IPv4".to_string())?;
        if !source.contains(&gateway) || gateway == source.addr()
            || gateway.is_unspecified() || gateway.is_multicast() || gateway.is_loopback()
            || (source.prefix_len() < 31 &&
                (gateway == source.network() || gateway == source.broadcast())) {
            return Err("SD-WAN gateway is not a valid directly connected peer".into());
        }
        if !(2..=4).contains(&w.probes4.len()) {
            return Err("SD-WAN needs two to four independent probes on each WAN".into());
        }
        let mut probes = BTreeSet::new();
        for endpoint in &w.probes4 {
            let ip = endpoint.host.parse::<Ipv4Addr>().map_err(|_| "invalid probe IPv4".to_string())?;
            if endpoint.port == 0 || ip.is_unspecified() || ip.is_multicast()
                || ip.is_loopback() || !probes.insert((ip, endpoint.port)) {
                return Err("invalid or duplicate SD-WAN probe endpoint".into());
            }
        }
        if config.ipv6_enabled {
            validate_ipv6_path(w.ipv6.as_ref().ok_or("WAN missing mandatory IPv6 uplink profile")?, &i.addresses)?;
        } else if w.ipv6.is_some() {
            return Err("IPv6 WAN profile provided but IPv6 is not enabled".into());
        }
        total += u32::from(w.weight);
    }
    if config.egress_anchor.as_ref().is_some_and(|a|!config.ipv6_enabled || !valid_id(&a.tunnel) || !config.wireguard_overlays.contains(&a.tunnel)) {
        return Err("Egress anchor requires enabled dual-stack and bound managed WireGuard".into());
    }
    if total > MAX_WEIGHT_SLOTS {
        return Err("SD-WAN weighted map requires at most 256 slots".into());
    }
    Ok(())
}

/// WAN identity-to-mark bindings are stable across revisions. Offline per-WAN
/// egress tables must be installed *before* firewall classification is enabled.
pub fn routing_plan(config: &SdwanConfig) -> Vec<(Vec<String>, Vec<String>)> {
    if !config.enabled { return vec![]; }
    config.uplinks.iter().enumerate().map(|(idx, w)| {
        let table = w.table.to_string();
        let route = vec!["-4", "route", "replace", "default", "via", &w.gateway4,
            "dev", &w.device, "table", &table, "metric", "1"]
            .into_iter().map(str::to_owned).collect();
        let rule = vec!["-4", "rule", "add", "priority", &format!("{}", 19000 + idx),
            "fwmark", &format!("0x{:08x}/0x{MARK_MASK:08x}", mark(idx)),
            "lookup", &table]
            .into_iter().map(str::to_owned).collect();
        (route, rule)
    }).collect()
}

pub fn routing_plan6(config: &SdwanConfig) -> Vec<(Vec<String>, Vec<String>)> {
    if !config.enabled || !config.ipv6_enabled {return vec![];}
    config.uplinks.iter().enumerate().map(|(idx,wan)| {
        let v6=wan.ipv6.as_ref().expect("validated IPv6 WAN");
        (vec!["-6","route","replace","default","via",&v6.gateway6,"dev",&wan.device,"table",&wan.table.to_string()].into_iter().map(str::to_owned).collect(),
         vec!["-6","rule","add","priority",&format!("{}",19000+idx),"fwmark",&format!("0x{:08x}/0x{MARK_MASK:08x}",mark(idx)),"lookup",&wan.table.to_string()].into_iter().map(str::to_owned).collect())
    }).collect()
}

fn lan_sources(policy: &Policy, device: &str, ipv6: bool) -> Vec<String> {
    let mut nets = BTreeSet::new();
    if let Some(i) = policy.interfaces.iter().find(|i| i.name == device) {
        for addr in &i.addresses {
            match addr.parse::<IpNet>() {
                Ok(IpNet::V4(net)) if !ipv6 => { nets.insert(net.trunc().to_string()); }
                Ok(IpNet::V6(net)) if ipv6 => { nets.insert(net.trunc().to_string()); }
                _ => {}
            }
        }
    }
    nets.into_iter().collect()
}

pub fn verdict_chain_for_mark(mark_value: u32, cfg: &SdwanConfig) -> Result<String, String> {
    if mark_value == QUARANTINE_MARK {return Ok("sdwan_quarantine".into());}
    for idx in 0..cfg.uplinks.len() {
        if mark(idx) == mark_value {return Ok(format!("sdwan_wan_{idx}"));}
    }
    Err("unrecognized SD-WAN routing mark".into())
}

/// Every physical WAN, anchor and fail-closed destination is declared before
/// either family-specific verdict map references it. Initial slots are always
/// quarantined; only the privileged health controller can make them active.
pub fn nft_map(policy: &Policy) -> String {
    if !policy.sdwan.enabled {return String::new();}
    let c=&policy.sdwan;
    let mut values=Vec::new();
    for wan in &c.uplinks {
        for _ in 0..wan.weight {
            values.push(format!("{} : jump sdwan_quarantine",values.len()));
        }
    }
    let mut output=String::new();
    output.push_str(&format!("  chain sdwan_quarantine {{\n    meta mark set (meta mark & 0x{MARK_CLEAR:08x}) | 0x{QUARANTINE_MARK:08x}\n    ct mark set (ct mark & 0x{MARK_CLEAR:08x}) | 0x{QUARANTINE_MARK:08x}\n  }}\n"));
    output.push_str(&format!("  chain sdwan_anchor {{\n    meta mark set (meta mark & 0x{MARK_CLEAR:08x}) | 0x{ANCHOR_MARK:08x}\n    ct mark set (ct mark & 0x{MARK_CLEAR:08x}) | 0x{ANCHOR_MARK:08x}\n  }}\n"));
    for idx in 0..c.uplinks.len() {
        output.push_str(&format!("  chain sdwan_wan_{idx} {{\n    meta mark set (meta mark & 0x{MARK_CLEAR:08x}) | 0x{:08x}\n    ct mark set (ct mark & 0x{MARK_CLEAR:08x}) | 0x{:08x}\n  }}\n",mark(idx),mark(idx)));
    }
    // No verdict-map entry is permitted to reference an undeclared chain.
    output.push_str(&format!("  map sdwan_choice {{\n    type integer : verdict\n    elements = {{ {} }}\n  }}\n",values.join(", ")));
    if c.ipv6_enabled {
        output.push_str(&format!("  map sdwan_choice6 {{\n    type integer : verdict\n    elements = {{ {} }}\n  }}\n",values.join(", ")));
    }
    output
}

pub fn healthy_map(cfg: &SdwanConfig, healthy: &[bool]) -> Result<Vec<(usize,u32)>,String> {
    if !cfg.enabled || cfg.uplinks.len()!=healthy.len() {return Err("SD-WAN health vector mismatches uplinks".into());}
    let active=cfg.uplinks.iter().enumerate().filter(|(i,_)|healthy[*i])
        .flat_map(|(i,w)|std::iter::repeat(mark(i)).take(w.weight as usize)).collect::<Vec<_>>();
    let slots=cfg.uplinks.iter().map(|w|w.weight as usize).sum::<usize>();
    if slots==0 || slots>MAX_WEIGHT_SLOTS as usize {return Err("SD-WAN weight slots invalid".into());}
    Ok((0..slots).map(|i|(i, if active.is_empty(){QUARANTINE_MARK}else{active[i%active.len()]})).collect())
}

pub fn nft_mangle(policy: &Policy) -> String {
    if !policy.sdwan.enabled {return String::new();}
    let cfg=&policy.sdwan;
    let slots=cfg.uplinks.iter().map(|w|u32::from(w.weight)).sum::<u32>();
    let mut s=String::from("    # AEGIS M34: dual-stack conntrack-affine steering; no direct ISP migration of existing flows\n");
    for lan in &cfg.lan {
        s.push_str(&format!("    iifname \"{lan}\" ct mark & 0x{MARK_MASK:08x} == 0x{ANCHOR_MARK:08x} jump sdwan_anchor comment \"sdwan:anchor-restore\"\n"));
        for idx in 0..cfg.uplinks.len() {
            s.push_str(&format!("    iifname \"{lan}\" ct mark & 0x{MARK_MASK:08x} == 0x{:08x} jump sdwan_wan_{idx} comment \"sdwan:restore\"\n",mark(idx)));
        }
        s.push_str(&format!("    iifname \"{lan}\" ct mark & 0x{MARK_MASK:08x} == 0x{QUARANTINE_MARK:08x} jump sdwan_quarantine comment \"sdwan:restore-quarantine\"\n"));
        for ipv6 in [false,true] {
            if ipv6 && !cfg.ipv6_enabled {continue;}
            let family=if ipv6 {"ip6"}else{"ip"};
            let public=if ipv6 {"ip6 daddr 2000::/3"} else {"ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }"};
            let action=if cfg.egress_anchor.is_some(){"jump sdwan_anchor".into()}else{
                if ipv6 {format!("numgen random mod {slots} vmap @sdwan_choice6")} else {format!("numgen random mod {slots} vmap @sdwan_choice")}
            };
            for net in lan_sources(policy,lan,ipv6) {
                s.push_str(&format!("    iifname \"{lan}\" {family} saddr {net} {public} fib daddr type != local ct state new ct mark & 0x{MARK_MASK:08x} == 0 {action} comment \"sdwan:{}new\"\n",if ipv6{"ipv6-"}else{""}));
            }
        }
    }
    s
}

pub fn nft_forward_guard(policy: &Policy) -> String {
    if !policy.sdwan.enabled {return String::new();}
    let cfg=&policy.sdwan;
    let mut s=String::new();
    for lan in &cfg.lan {
        if let Some(anchor)=&cfg.egress_anchor {
            for wan in &cfg.uplinks {
                s.push_str(&format!("    iifname \"{lan}\" oifname \"{}\" counter drop comment \"sdwan:anchor-no-direct-isp\"\n",wan.device));
            }
            s.push_str(&format!("    iifname \"{lan}\" oifname \"{}\" ct mark & 0x{MARK_MASK:08x} != 0x{ANCHOR_MARK:08x} counter drop comment \"sdwan:anchor-unclassified\"\n",anchor.tunnel));
            s.push_str(&format!("    iifname \"{lan}\" ct mark & 0x{MARK_MASK:08x} == 0x{ANCHOR_MARK:08x} oifname != \"{}\" counter drop comment \"sdwan:anchor-antileak\"\n",anchor.tunnel));
        } else {
            for wan in &cfg.uplinks {
                if !cfg.ipv6_enabled {
                    s.push_str(&format!("    meta nfproto ipv6 iifname \"{lan}\" oifname \"{}\" counter drop comment \"sdwan:ipv6-not-yet-steered\"\n",wan.device));
                } else {
                    s.push_str(&format!("    meta nfproto ipv6 iifname \"{lan}\" oifname \"{}\" ct mark & 0x{MARK_MASK:08x} == 0 counter drop comment \"sdwan:ipv6-unclassified-egress\"\n",wan.device));
                }
                s.push_str(&format!("    meta nfproto ipv4 iifname \"{lan}\" oifname \"{}\" ct mark & 0x{MARK_MASK:08x} == 0 counter drop comment \"sdwan:unclassified-egress\"\n",wan.device));
            }
            for (idx,wan) in cfg.uplinks.iter().enumerate(){
                s.push_str(&format!("    iifname \"{lan}\" ct mark & 0x{MARK_MASK:08x} == 0x{:08x} oifname != \"{}\" counter drop comment \"sdwan:anti-leak\"\n",mark(idx),wan.device));
            }
        }
        s.push_str(&format!("    iifname \"{lan}\" ct mark & 0x{MARK_MASK:08x} == 0x{QUARANTINE_MARK:08x} counter drop comment \"sdwan:no-qualified-wan\"\n"));
    }
    s
}

pub fn nft_nat(policy: &Policy) -> String {
    if !policy.sdwan.enabled {return String::new();}
    let cfg=&policy.sdwan;
    let mut s=String::new();
    for lan in &cfg.lan {
        if let Some(anchor)=&cfg.egress_anchor {
            let source=parse_source(&anchor.source4).expect("validated anchor").addr();
            for net in lan_sources(policy,lan,false) {
                s.push_str(&format!("    iifname \"{lan}\" oifname \"{}\" ip saddr {net} ct mark & 0x{MARK_MASK:08x} == 0x{ANCHOR_MARK:08x} counter snat to {source} comment \"sdwan:anchor-nat4\"\n",anchor.tunnel));
            }
        } else {
            for (idx,wan) in cfg.uplinks.iter().enumerate(){
                let source=parse_source(&wan.source4).expect("validated WAN").addr();
                for net in lan_sources(policy,lan,false) {
                    s.push_str(&format!("    iifname \"{lan}\" oifname \"{}\" ip saddr {net} ct mark & 0x{MARK_MASK:08x} == 0x{:08x} counter snat to {source} comment \"sdwan:nat\"\n",wan.device,mark(idx)));
                }
            }
        }
    }
    s
}

pub fn nft_nat6(policy: &Policy) -> String {
    if !policy.sdwan.enabled || !policy.sdwan.ipv6_enabled {return String::new();}
    let cfg=&policy.sdwan;
    let mut s=String::new();
    for lan in &cfg.lan {
        if let Some(anchor)=&cfg.egress_anchor {
            let source=parse_source6(&anchor.source6).expect("validated anchor6").addr();
            for net in lan_sources(policy,lan,true) {
                s.push_str(&format!("    iifname \"{lan}\" oifname \"{}\" ip6 saddr {net} ct mark & 0x{MARK_MASK:08x} == 0x{ANCHOR_MARK:08x} counter snat to {source} comment \"sdwan:anchor-nat6\"\n",anchor.tunnel));
            }
        } else {
            for (idx,wan) in cfg.uplinks.iter().enumerate(){
                let source=parse_source6(&wan.ipv6.as_ref().expect("validated IPv6 WAN").source6).expect("source6").addr();
                for net in lan_sources(policy,lan,true) {
                    s.push_str(&format!("    iifname \"{lan}\" oifname \"{}\" ip6 saddr {net} ct mark & 0x{MARK_MASK:08x} == 0x{:08x} counter snat to {source} comment \"sdwan:nat6\"\n",wan.device,mark(idx)));
                }
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_stays_zero_effect() {
        let p = Policy::example();
        assert_eq!(p.sdwan, SdwanConfig::default());
        assert!(nft_mangle(&p).is_empty());
        assert!(nft_forward_guard(&p).is_empty());
        assert!(nft_nat(&p).is_empty());
        assert!(routing_plan(&p.sdwan).is_empty());
    }
    #[test]
    fn duplicate_wan_is_rejected() {
        let mut p = Policy::example();
        p.interfaces.push(crate::policy::Interface {name:"wan1".into(), zone:"wan".into(), addresses:vec!["198.51.100.2/24".into()],dhcp_client:false});
        p.interfaces.iter_mut().find(|i| i.name=="wan0").unwrap().addresses=vec!["192.0.2.2/24".into()];
        p.interfaces.iter_mut().find(|i| i.name=="wan0").unwrap().dhcp_client=false;
        p.sdwan=SdwanConfig {enabled:true,lan:vec!["lan0".into()],wireguard_overlays:vec![],ipv6_enabled:false,egress_anchor:None,uplinks: vec![
            Uplink{name:"wan0".into(),device:"wan0".into(),gateway4:"192.0.2.1".into(),source4:"192.0.2.2/24".into(),table:2100,weight:1,probes4: vec![Probe{host:"1.1.1.1".into(),port:443},Probe{host:"9.9.9.9".into(),port:443}],ipv6:None},
            Uplink{name:"wan1".into(),device:"wan0".into(),gateway4:"198.51.100.1".into(),source4:"198.51.100.2/24".into(),table:2100,weight:1,probes4: vec![Probe{host:"1.1.1.1".into(),port:443},Probe{host:"9.9.9.9".into(),port:443}],ipv6:None}
        ]};
        assert!(validate(&p.sdwan,&p).is_err());
    }
}
