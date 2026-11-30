//! Typed operational services. Native configuration is generated from validated
//! data; no caller-controlled shell snippets are accepted.
use crate::{policy::Policy, storage};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use fs2::FileExt;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::{
    fs::{MetadataExt, PermissionsExt},
    process::CommandExt,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const TIME_UID: u32 = 65524;
pub const ROUTING_UID: u32 = 65525;
pub const DHCP_UID: u32 = 65526;
const MAX_NATIVE_OUTPUT: u64 = 2 * 1024 * 1024;
const GENERATION_KEEP: usize = 8;
const GENERATION_LIMIT: usize = 256;
const OWNED_ALIAS: &str = "aegis:advanced:v1:";
const INTENT_ALIAS: &str = "aegis:advanced:v2:";
const BIRTH_MAGIC: &[u8; 8] = b"AGBIR02\0";
const SSH_SERVICE: &str = "management-ssh";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AdvancedConfig {
    pub time: TimeConfig,
    pub dhcp_relay: Vec<DhcpRelay>,
    /// Missing fields retain legacy enabled-row intent. New configurations
    /// explicitly start both optional services disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcpv6_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_advertisements_enabled: Option<bool>,
    pub ipv6: Vec<Ipv6Lan>,
    pub prefix_delegation: Vec<PrefixDelegation>,
    pub wireguard: Vec<WireGuard>,
    pub tunnels: Vec<Tunnel>,
    pub vrfs: Vec<Vrf>,
    pub routing: DynamicRouting,
    pub ha: HaConfig,
    pub logging: RemoteLogging,
}
impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            time: Default::default(),
            dhcp_relay: vec![],
            dhcpv6_enabled: Some(false),
            router_advertisements_enabled: Some(false),
            ipv6: vec![],
            prefix_delegation: vec![],
            wireguard: vec![],
            tunnels: vec![],
            vrfs: vec![],
            routing: Default::default(),
            ha: Default::default(),
            logging: Default::default(),
        }
    }
}
impl AdvancedConfig {
    pub fn dhcpv6_server_enabled(&self) -> bool {
        self.dhcpv6_enabled.unwrap_or_else(|| {
            self.ipv6
                .iter()
                .any(|r| r.enabled && r.mode != RaMode::Slaac)
        })
    }
    pub fn router_advertisements_enabled(&self) -> bool {
        self.router_advertisements_enabled
            .unwrap_or_else(|| self.ipv6.iter().any(|r| r.enabled))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TimeConfig {
    pub enabled: bool,
    pub servers: Vec<TimeServer>,
    pub require_nts: bool,
    pub serve_networks: Vec<String>,
    pub max_step_seconds: u32,
    /// Public CA certificates for explicitly selected NTS sources. System roots
    /// remain the default trust set; private key material is never accepted.
    pub trusted_ca_certificates_pem: Vec<String>,
}
impl Default for TimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            servers: vec![],
            require_nts: true,
            serve_networks: vec![],
            max_step_seconds: 1,
            trusted_ca_certificates_pem: vec![],
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TimeServer {
    pub host: String,
    #[serde(default = "yes")]
    pub nts: bool,
    #[serde(default)]
    pub use_custom_trust: bool,
}
fn yes() -> bool {
    true
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DhcpRelay {
    pub interface: String,
    pub local_address: String,
    pub servers: Vec<String>,
    pub server_interface: String,
    #[serde(default)]
    pub enabled: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RaMode {
    Slaac,
    Stateless,
    Stateful,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Lan {
    pub interface: String,
    pub mode: RaMode,
    pub lease_seconds: u32,
    pub ra_interval: u32,
    pub router_lifetime: u32,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrefixDelegation {
    pub uplink: String,
    pub iaid: u32,
    pub downstream: Vec<DelegatedPrefix>,
    #[serde(default)]
    pub enabled: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DelegatedPrefix {
    pub interface: String,
    pub subnet_id: u16,
    pub prefix_length: u8,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WireGuard {
    pub name: String,
    #[serde(default = "vpn_zone")]
    pub zone: String,
    pub private_key_id: String,
    pub listen_port: u16,
    pub addresses: Vec<String>,
    pub mtu: u16,
    pub peers: Vec<WireGuardPeer>,
    #[serde(default)]
    pub enabled: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeer {
    pub public_key: String,
    #[serde(default)]
    pub preshared_key_id: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub keepalive_seconds: u16,
    #[serde(default)]
    pub install_routes: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    Gre,
    Gretap,
    Ipip,
    Sit,
    Vxlan,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    pub name: String,
    #[serde(default = "vpn_zone")]
    pub zone: String,
    pub kind: TunnelKind,
    pub local: String,
    pub remote: String,
    pub parent: String,
    pub mtu: u16,
    #[serde(default)]
    pub key: u32,
    #[serde(default)]
    pub destination_port: u16,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Vrf {
    pub name: String,
    pub table: u32,
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DynamicRouting {
    pub enabled: bool,
    pub router_id: String,
    pub local_as: u32,
    pub bgp: Vec<BgpPeer>,
    pub originate: Vec<String>,
    pub ospf: Vec<OspfInterface>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BgpPeer {
    pub address: String,
    pub remote_as: u32,
    pub import_prefixes: Vec<String>,
    pub export_prefixes: Vec<String>,
    pub maximum_prefix: u32,
    #[serde(default)]
    pub multihop: u8,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OspfInterface {
    pub interface: String,
    pub area: String,
    pub cost: u16,
    #[serde(default = "yes")]
    pub passive: bool,
    #[serde(default)]
    pub ipv6: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HaConfig {
    pub enabled: bool,
    pub interface: String,
    pub router_id: u8,
    pub priority: u8,
    pub local_address: String,
    pub peer_address: String,
    pub virtual_addresses: Vec<String>,
    pub state_sync: bool,
    pub sync_interface: String,
    pub sync_local: String,
    pub sync_peer: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteLogging {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub server_name: String,
    pub trusted_ca_certificates_pem: Vec<String>,
}

fn vpn_zone() -> String {
    "vpn".into()
}

/// Managed topology is visible to firewall, Geo, QoS and IDS policy, while the
/// base network publisher continues to own physical interfaces only.
pub fn virtual_interfaces(c: &AdvancedConfig) -> Vec<crate::policy::Interface> {
    c.wireguard
        .iter()
        .filter(|x| x.enabled)
        .map(|w| crate::policy::Interface {
            name: w.name.clone(),
            zone: w.zone.clone(),
            addresses: w.addresses.clone(),
            dhcp_client: false,
        })
        .chain(
            c.tunnels
                .iter()
                .filter(|x| x.enabled)
                .map(|t| crate::policy::Interface {
                    name: t.name.clone(),
                    zone: t.zone.clone(),
                    addresses: t.addresses.clone(),
                    dhcp_client: false,
                }),
        )
        .chain(
            c.vrfs
                .iter()
                .filter(|x| x.enabled)
                .map(|v| crate::policy::Interface {
                    name: v.name.clone(),
                    zone: "vrf".into(),
                    addresses: vec![],
                    dhcp_client: false,
                }),
        )
        .collect()
}

pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
fn interface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
fn host(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
        || (!s.is_empty()
            && s.len() <= 253
            && s.split('.').all(|x| {
                !x.is_empty()
                    && x.len() <= 63
                    && !x.starts_with('-')
                    && !x.ends_with('-')
                    && x.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }))
}
fn address(s: &str) -> Result<IpAddr> {
    let a = s.parse::<IpAddr>()?;
    if a.is_unspecified() || a.is_multicast() || a.is_loopback() {
        bail!("a usable unicast address is required")
    }
    Ok(a)
}
fn nets(items: &[String], max: usize) -> Result<()> {
    if items.len() > max {
        bail!("too many networks")
    }
    let mut seen = BTreeSet::new();
    for n in items {
        let p = n.parse::<IpNet>()?;
        if p != p.trunc() || !seen.insert(p) {
            bail!("networks must be canonical and unique")
        }
    }
    Ok(())
}
fn key(s: &str) -> bool {
    s.len() == 44
        && STANDARD
            .decode(s)
            .is_ok_and(|b| b.len() == 32 && b.iter().any(|v| *v != 0) && STANDARD.encode(&b) == s)
}
pub fn validate(c: &AdvancedConfig, p: &Policy) -> Result<()> {
    let names: BTreeSet<_> = p.interfaces.iter().map(|x| x.name.as_str()).collect();
    let virtuals = virtual_interfaces(c);
    let effective: BTreeSet<_> = names
        .iter()
        .copied()
        .chain(virtuals.iter().map(|x| x.name.as_str()))
        .collect();
    let assigned = |iface: &str, a: IpAddr| {
        p.interfaces
            .iter()
            .chain(&virtuals)
            .filter(|i| i.name == iface)
            .flat_map(|i| &i.addresses)
            .any(|n| n.parse::<IpNet>().is_ok_and(|n| n.addr() == a))
    };
    let require_iface = |s: &str| -> Result<()> {
        if !interface(s) || !names.contains(s) {
            bail!("unknown configured interface: {s}")
        }
        Ok(())
    };
    if c.time.servers.len() > 8 || c.time.serve_networks.len() > 32 || c.time.max_step_seconds > 60
    {
        bail!("time service bounds exceeded")
    }
    nets(&c.time.serve_networks, 32)?;
    crate::utm::validate_public_ca_certificates(&c.time.trusted_ca_certificates_pem)?;
    if c.time.enabled && c.time.servers.is_empty() {
        bail!("time service requires at least one explicit source")
    }
    for s in &c.time.servers {
        if !host(&s.host) || (c.time.require_nts && !s.nts) {
            bail!("invalid time source or NTS is required")
        }
        if s.use_custom_trust && (!s.nts || c.time.trusted_ca_certificates_pem.is_empty()) {
            bail!("custom NTS trust requires NTS and at least one public CA certificate")
        }
    }
    if c.dhcp_relay.len() > 32
        || c.ipv6.len() > 32
        || c.prefix_delegation.len() > 4
        || c.wireguard.len() > 16
        || c.tunnels.len() > 32
        || c.vrfs.len() > 16
    {
        bail!("network service object limit exceeded")
    }
    let mut relay_ifaces = BTreeSet::new();
    for r in c.dhcp_relay.iter().filter(|x| x.enabled) {
        require_iface(&r.interface)?;
        require_iface(&r.server_interface)?;
        let local = address(&r.local_address)?;
        if r.servers.is_empty()
            || r.servers.len() > 4
            || !relay_ifaces.insert((r.interface.clone(), local.is_ipv4()))
        {
            bail!("duplicate relay family/interface or invalid servers")
        }
        if local.is_ipv4()
            && p.dhcpv4_server_enabled()
            && p.dhcp.iter().any(|x| x.interface == r.interface)
        {
            bail!("DHCP server and relay cannot share a client interface")
        }
        if !p
            .interfaces
            .iter()
            .filter(|x| x.name == r.interface)
            .flat_map(|x| &x.addresses)
            .any(|n| {
                n.parse::<IpNet>()
                    .map(|x| x.addr() == local)
                    .unwrap_or(false)
            })
        {
            bail!("relay local address must be assigned on its client interface")
        }
        for s in &r.servers {
            let a = address(s)?;
            if a.is_ipv4() != local.is_ipv4() || a == local {
                bail!("relay server family mismatch or self relay")
            }
        }
    }
    let mut ra_ifaces = BTreeSet::new();
    for r in c.ipv6.iter().filter(|x| x.enabled) {
        require_iface(&r.interface)?;
        if !ra_ifaces.insert(&r.interface)
            || (c.dhcpv6_server_enabled()
                && r.mode != RaMode::Slaac
                && relay_ifaces.contains(&(r.interface.clone(), false)))
        {
            bail!("IPv6 server/relay interface conflict")
        }
        if !(120..=604800).contains(&r.lease_seconds)
            || !(4..=1800).contains(&r.ra_interval)
            || r.router_lifetime > 9000
            || (r.router_lifetime != 0 && r.router_lifetime < r.ra_interval)
        {
            bail!("invalid IPv6 lease or RA lifetimes")
        }
        if r.dns_servers.len() > 4 {
            bail!("too many IPv6 DNS servers")
        };
        for a in &r.dns_servers {
            if address(a)?.is_ipv4() {
                bail!("IPv6 DNS address required")
            }
        }
    }
    let mut pd_ifaces = BTreeSet::new();
    let mut delegated = BTreeSet::new();
    for d in c.prefix_delegation.iter().filter(|x| x.enabled) {
        require_iface(&d.uplink)?;
        if !pd_ifaces.insert(&d.uplink) || d.downstream.is_empty() || d.downstream.len() > 16 {
            bail!("invalid delegation configuration")
        }
        let mut ids = BTreeSet::new();
        for a in &d.downstream {
            require_iface(&a.interface)?;
            if a.interface == d.uplink
                || a.prefix_length != 64
                || !ids.insert(a.subnet_id)
                || !delegated.insert(&a.interface)
            {
                bail!("delegated LANs require unique /64 assignments")
            }
        }
    }
    let mut newnames = BTreeSet::new();
    let mut wg_ports = BTreeSet::new();
    let mut installed_routes = BTreeSet::new();
    for w in c.wireguard.iter().filter(|x| x.enabled) {
        if !interface(&w.name)
            || names.contains(w.name.as_str())
            || !newnames.insert(&w.name)
            || !identifier(&w.private_key_id)
            || !identifier(&w.zone)
            || w.zone.len() > 32
            || w.listen_port == 0
            || !wg_ports.insert(w.listen_port)
            || !(1280..=9000).contains(&w.mtu)
            || w.peers.is_empty()
            || w.peers.len() > 128
        {
            bail!("invalid WireGuard interface")
        }
        if w.addresses.len() > 16 {
            bail!("too many tunnel addresses")
        };
        for a in &w.addresses {
            address(&a.parse::<IpNet>()?.addr().to_string())?;
        }
        let mut keys = BTreeSet::new();
        let mut all_ranges = Vec::<IpNet>::new();
        for q in &w.peers {
            if !key(&q.public_key)
                || !keys.insert(&q.public_key)
                || q.keepalive_seconds > 3600
                || q.allowed_ips.is_empty()
            {
                bail!("invalid WireGuard peer")
            };
            nets(&q.allowed_ips, 128)?;
            for n in &q.allowed_ips {
                let n = n.parse::<IpNet>()?;
                if q.install_routes && !installed_routes.insert(n) {
                    bail!("duplicate installed WireGuard route")
                }
                if all_ranges
                    .iter()
                    .any(|old| old.contains(&n.addr()) || n.contains(&old.addr()))
                {
                    bail!("overlapping WireGuard peer allowed IPs")
                };
                all_ranges.push(n)
            }
            if q.preshared_key_id
                .as_deref()
                .is_some_and(|x| !identifier(x))
            {
                bail!("invalid preshared key identity")
            }
            if let Some(e) = &q.endpoint {
                let (h, port) = e.rsplit_once(':').context("endpoint needs host:port")?;
                let h = if h.starts_with('[') && h.ends_with(']') {
                    let inner = &h[1..h.len() - 1];
                    if !inner.parse::<IpAddr>().is_ok_and(|a| a.is_ipv6()) {
                        bail!("invalid bracketed IPv6 endpoint")
                    }
                    inner
                } else {
                    if h.contains(':') {
                        bail!("IPv6 endpoint must use brackets")
                    }
                    h
                };
                if !host(h) || port.parse::<u16>().unwrap_or(0) == 0 {
                    bail!("invalid peer endpoint")
                }
            }
        }
    }
    for t in c.tunnels.iter().filter(|x| x.enabled) {
        require_iface(&t.parent)?;
        if !interface(&t.name)
            || !identifier(&t.zone)
            || t.zone.len() > 32
            || names.contains(t.name.as_str())
            || !newnames.insert(&t.name)
            || !(1280..=9000).contains(&t.mtu)
        {
            bail!("invalid tunnel name or MTU")
        };
        let a = address(&t.local)?;
        let b = address(&t.remote)?;
        if a == b || a.is_ipv4() != b.is_ipv4() {
            bail!("tunnel endpoint mismatch")
        };
        if !assigned(&t.parent, a) {
            bail!("tunnel local endpoint must be assigned to its parent interface")
        }
        if matches!(t.kind, TunnelKind::Ipip | TunnelKind::Sit) && t.key != 0 {
            bail!("IPIP/SIT do not support a GRE key or VNI")
        }
        if !matches!(t.kind, TunnelKind::Vxlan) && (!a.is_ipv4() || t.destination_port != 0) {
            bail!("GRE/IPIP/SIT outer endpoints require IPv4")
        }
        if matches!(t.kind, TunnelKind::Vxlan)
            && (t.key == 0 || t.key > 16777215 || t.destination_port == 0)
        {
            bail!("VXLAN needs a 24-bit VNI and destination port")
        }
        if t.addresses.len() > 16 {
            bail!("too many tunnel addresses")
        };
        for a in &t.addresses {
            let a = a.parse::<IpNet>()?.addr();
            address(&a.to_string())?;
            if matches!(t.kind, TunnelKind::Ipip) && a.is_ipv6()
                || matches!(t.kind, TunnelKind::Sit) && a.is_ipv4()
            {
                bail!("tunnel inner address family does not match IPIP/SIT mode")
            }
        }
    }
    let mut tables = BTreeSet::new();
    let mut members = BTreeSet::new();
    for v in c.vrfs.iter().filter(|x| x.enabled) {
        if !interface(&v.name)
            || names.contains(v.name.as_str())
            || !newnames.insert(&v.name)
            || v.table < 10000
            || v.table == u32::MAX
            || !tables.insert(v.table)
            || v.interfaces.is_empty()
        {
            bail!("VRF requires a unique name, table >=10000, and members")
        };
        for m in &v.interfaces {
            if !interface(m)
                || !effective.contains(m.as_str())
                || c.vrfs.iter().any(|v| v.enabled && v.name == *m)
            {
                bail!("invalid VRF member")
            }
            if m == &p.management.interface
                || p.management.additional_interfaces.contains(m)
                || !members.insert(m)
            {
                bail!("VRF member is duplicate or carries management")
            }
        }
    }
    let r = &c.routing;
    if r.bgp.len() > 32 || r.ospf.len() > 64 {
        bail!("dynamic routing limits exceeded")
    };
    nets(&r.originate, 128)?;
    if r.enabled {
        let id = r.router_id.parse::<Ipv4Addr>()?;
        if id.is_unspecified() || id.is_multicast() {
            bail!("invalid routing router ID")
        };
        if !r.bgp.is_empty() && r.local_as == 0 {
            bail!("BGP requires a local ASN")
        }
    }
    let mut peers = BTreeSet::new();
    for b in &r.bgp {
        let a = address(&b.address)?;
        if !peers.insert(a)
            || b.remote_as == 0
            || b.maximum_prefix == 0
            || b.maximum_prefix > 1000000
            || b.multihop > 64
        {
            bail!("invalid BGP peer bounds")
        };
        nets(&b.import_prefixes, 256)?;
        nets(&b.export_prefixes, 256)?;
        for n in b.import_prefixes.iter().chain(&b.export_prefixes) {
            if n.parse::<IpNet>()?.addr().is_ipv4() != a.is_ipv4() {
                bail!("BGP prefix and transport family mismatch")
            }
        }
    }
    let mut ospf = BTreeSet::new();
    for o in &r.ospf {
        if !interface(&o.interface) || !effective.contains(o.interface.as_str()) {
            bail!("unknown OSPF interface")
        }
        o.area.parse::<Ipv4Addr>()?;
        if o.cost == 0 || !ospf.insert((&o.interface, o.ipv6)) {
            bail!("invalid or duplicate OSPF interface")
        }
    }
    let h = &c.ha;
    if h.enabled {
        require_iface(&h.interface)?;
        if h.router_id == 0
            || h.priority == 0
            || h.priority == 255
            || h.virtual_addresses.is_empty()
            || h.virtual_addresses.len() > 16
        {
            bail!("invalid HA election settings")
        };
        let a = address(&h.local_address)?;
        let b = address(&h.peer_address)?;
        if a == b || a.is_ipv4() != b.is_ipv4() {
            bail!("invalid HA peer addresses")
        };
        if !assigned(&h.interface, a) {
            bail!("HA source must be assigned on the election interface")
        }
        let mut vip = BTreeSet::new();
        for n in &h.virtual_addresses {
            let n = n.parse::<IpNet>()?;
            address(&n.addr().to_string())?;
            if n.addr().is_ipv4() != a.is_ipv4()
                || n.addr() == a
                || n.addr() == b
                || !vip.insert(n.addr())
            {
                bail!("HA virtual-address family mismatch")
            }
        }
        if h.state_sync {
            let sync_wireguard = c
                .wireguard
                .iter()
                .find(|w| w.enabled && w.name == h.sync_interface);
            if !interface(&h.sync_interface)
                || (!names.contains(h.sync_interface.as_str()) && sync_wireguard.is_none())
            {
                bail!("state-sync interface must be configured or an enabled managed WireGuard interface")
            }
            let a = address(&h.sync_local)?;
            let b = address(&h.sync_peer)?;
            if a == b || !a.is_ipv4() || !b.is_ipv4() {
                bail!("state synchronization requires distinct IPv4 peers")
            }
            if !assigned(&h.sync_interface, a) {
                bail!("state-sync source must be assigned on sync interface")
            }
            if sync_wireguard.is_some_and(|w| {
                !w.peers.iter().any(|peer| {
                    peer.allowed_ips
                        .iter()
                        .any(|prefix| prefix.parse::<IpNet>().is_ok_and(|n| n.contains(&b)))
                })
            }) {
                bail!("state-sync peer must be covered by the WireGuard peer allowed prefixes")
            }
        }
    }
    if c.logging.enabled
        && (!host(&c.logging.host)
            || c.logging.port == 0
            || !c.logging.tls
            || !host(&c.logging.server_name))
    {
        bail!("remote audit logging requires a valid TLS destination and verified server name")
    }
    crate::utm::validate_public_ca_certificates(&c.logging.trusted_ca_certificates_pem)?;
    if c.logging.enabled && !c.logging.host.eq_ignore_ascii_case(&c.logging.server_name) {
        bail!("TLS audit destination host must equal the verified server name (use a DNS record for address overrides)")
    }
    for r in c.ipv6.iter().filter(|r| r.enabled) {
        if !delegated.contains(&r.interface)
            && !p
                .interfaces
                .iter()
                .filter(|i| i.name == r.interface)
                .flat_map(|i| &i.addresses)
                .any(|n| {
                    n.parse::<IpNet>()
                        .is_ok_and(|n| n.addr().is_ipv6() && n.prefix_len() == 64)
                })
        {
            bail!("IPv6 LAN needs an assigned /64 or an explicit delegated /64")
        }
    }
    Ok(())
}

/// IPv4 relays share the core DNS/DHCPv4 engine only.
pub fn dnsmasq_ipv4(c: &AdvancedConfig) -> String {
    let mut s = String::new();
    for r in c
        .dhcp_relay
        .iter()
        .filter(|x| x.enabled && !x.local_address.contains(':'))
    {
        for server in &r.servers {
            s.push_str(&format!(
                "dhcp-relay={},{},{}\n",
                r.local_address, server, r.server_interface
            ));
        }
    }
    s
}

/// IPv6 relays, IA_NA/stateless DHCP and RA use a distinct native process.
/// The public service switches never remove their configured interface rows.
pub fn dnsmasq_ipv6(c: &AdvancedConfig, dns: &crate::policy::DnsConfig) -> String {
    let mut s = String::new();
    for r in c
        .dhcp_relay
        .iter()
        .filter(|x| x.enabled && x.local_address.contains(':'))
    {
        for server in &r.servers {
            s.push_str(&format!(
                "dhcp-relay={},{},{}\n",
                r.local_address, server, r.server_interface
            ));
        }
    }
    let ra = c.router_advertisements_enabled();
    let server = c.dhcpv6_server_enabled();
    if ra && c.ipv6.iter().any(|x| x.enabled) {
        s.push_str("enable-ra\n");
    }
    for (n, r) in c.ipv6.iter().filter(|x| x.enabled).enumerate() {
        let mode = match (&r.mode, server, ra) {
            (_, false, false) | (RaMode::Slaac, _, false) => continue,
            (RaMode::Slaac, _, true) | (_, false, true) => {
                "::,constructor:".to_owned() + &r.interface + ",ra-only,64"
            }
            (RaMode::Stateless, true, true) => {
                "::,constructor:".to_owned() + &r.interface + ",ra-stateless,64"
            }
            (RaMode::Stateless, true, false) => {
                "::,constructor:".to_owned() + &r.interface + ",static,64"
            }
            (RaMode::Stateful, true, _) => {
                "::100,::ffff,constructor:".to_owned() + &r.interface + ",64"
            }
        };
        s.push_str(&format!(
            "dhcp-range=set:av6_{n},{mode},{}s\n",
            r.lease_seconds
        ));
        if ra {
            s.push_str(&format!(
                "ra-param={},{},{}\n",
                r.interface, r.ra_interval, r.router_lifetime
            ));
        }
        if !r.dns_servers.is_empty() {
            s.push_str(&format!(
                "dhcp-option=tag:av6_{n},option6:dns-server,{}\n",
                r.dns_servers
                    .iter()
                    .map(|a| format!("[{a}]"))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        } else if dns.enabled && dns.listen_interfaces.contains(&r.interface) {
            // The separate IPv6 engine has port=0, which suppresses dnsmasq's
            // implicit DNS defaults. Preserve automatic router DNS only where
            // the core service listens. The explicit fe80:: placeholder uses
            // this interface's observed link-local address in both DHCPv6 and RA.
            s.push_str(&format!(
                "dhcp-option=tag:av6_{n},option6:dns-server,[fe80::]\n"
            ));
        }
    }
    s
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeCommand {
    pub binary: String,
    pub arguments: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Service {
    pub id: String,
    pub binary: String,
    pub arguments: Vec<String>,
    pub check: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Plan {
    pub files: BTreeMap<String, String>,
    pub commands: Vec<NativeCommand>,
    pub services: Vec<Service>,
    pub capabilities: Vec<String>,
}
fn cmd(args: Vec<String>) -> NativeCommand {
    NativeCommand {
        binary: "/usr/sbin/ip".into(),
        arguments: args,
    }
}
fn arg(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}
fn path(dir: &Path, name: &str) -> Result<String> {
    let s = dir
        .join(name)
        .to_str()
        .context("invalid native path")?
        .to_string();
    if s.bytes().any(|c| c <= 32 || b"\"'\\;{}".contains(&c)) {
        bail!("native service directory contains unsupported characters")
    };
    Ok(s)
}
pub fn compile(c: &AdvancedConfig, p: &Policy, dir: &Path) -> Result<Plan> {
    validate(c, p)?;
    let mut out = Plan {
        files: BTreeMap::new(),
        commands: vec![],
        services: vec![],
        capabilities: vec![],
    };
    if c.time.enabled {
        let conf = path(dir, "time/chrony.conf")?;
        let mut s = format!(
            "driftfile {}\nntsdumpdir {}\npidfile {}\nbindcmdaddress {}\nrtcsync\ncmdport 0\n",
            path(dir, "time/state/chrony.drift")?,
            path(dir, "time/state/nts")?,
            path(dir, "time/state/chrony.pid")?,
            path(dir, "time/state/chrony.sock")?
        );
        if c.time.max_step_seconds > 0 {
            s.push_str(&format!("makestep {} 3\n", c.time.max_step_seconds));
        }
        if !c.time.trusted_ca_certificates_pem.is_empty() {
            let mut bundle = String::new();
            for (index, certificate) in c.time.trusted_ca_certificates_pem.iter().enumerate() {
                out.files
                    .insert(format!("time/ca-{index}.pem"), certificate.clone());
                bundle.push_str(certificate.trim());
                bundle.push('\n');
            }
            out.files.insert("time/trusted-ca.pem".into(), bundle);
            s.push_str(&format!(
                "ntstrustedcerts 1 {}\n",
                path(dir, "time/trusted-ca.pem")?
            ));
        }
        for server in &c.time.servers {
            s.push_str(&format!(
                "server {} iburst{}{}\n",
                server.host,
                if server.nts { " nts" } else { "" },
                if server.use_custom_trust {
                    " certset 1"
                } else {
                    ""
                }
            ));
        }
        for n in &c.time.serve_networks {
            s.push_str(&format!("allow {n}\n"));
        }
        out.files.insert("time/chrony.conf".into(), s);
        out.services.push(Service {
            id: "chrony".into(),
            binary: "/usr/sbin/chronyd".into(),
            arguments: vec![
                "-n".into(),
                "-u".into(),
                "aegis-time".into(),
                "-f".into(),
                conf.clone(),
            ],
            check: vec!["-p".into(), "-f".into(), conf],
        });
        out.capabilities
            .push("NTS time client and scoped NTP server".into());
    }
    let pd: Vec<_> = c.prefix_delegation.iter().filter(|x| x.enabled).collect();
    if !pd.is_empty() {
        let mut s = String::from("noipv4\nnoipv6rs\nnohook resolv.conf,hostname,ntp.conf\n");
        let mut allowed = BTreeSet::new();
        for d in &pd {
            allowed.insert(d.uplink.clone());
            for a in &d.downstream {
                allowed.insert(a.interface.clone());
            }
        }
        s.push_str(&format!(
            "allowinterfaces {}\n",
            allowed.into_iter().collect::<Vec<_>>().join(" ")
        ));
        for d in &pd {
            s.push_str(&format!(
                "interface {}\n ipv6rs\n ia_na {}\n ia_pd {} {}\n",
                d.uplink,
                d.iaid,
                d.iaid,
                d.downstream
                    .iter()
                    .map(|a| format!("{}/{}/{}", a.interface, a.subnet_id, a.prefix_length))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        for d in &pd {
            for a in &d.downstream {
                s.push_str(&format!("interface {}\n noipv6rs\n\n", a.interface));
            }
        }
        let conf = path(dir, "dhcpcd.conf")?;
        out.files.insert("dhcpcd.conf".into(), s);
        out.services.push(Service {
            id: "prefix-delegation".into(),
            binary: "/usr/sbin/dhcpcd".into(),
            arguments: vec!["-B".into(), "-6".into(), "-f".into(), conf],
            check: vec![],
        });
        out.capabilities.push("DHCPv6 prefix delegation".into());
    }
    for w in c.wireguard.iter().filter(|x| x.enabled) {
        let mut s = format!(
            "[Interface]\nListenPort = {}\nPrivateKey = @secret:{}@\n",
            w.listen_port, w.private_key_id
        );
        // SD-WAN-owned WireGuard transport must never start unmarked: native
        // health reconciler changes this socket mark only after WAN recovery.
        if p.sdwan.enabled && p.sdwan.wireguard_overlays.contains(&w.name) {
            s.push_str(&format!("FwMark = 0x{:08x}\n",crate::sdwan::QUARANTINE_MARK));
        }
        for q in &w.peers {
            s.push_str(&format!(
                "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nPersistentKeepalive = {}\n",
                q.public_key,
                q.allowed_ips.join(", "),
                q.keepalive_seconds
            ));
            if let Some(k) = &q.preshared_key_id {
                s.push_str(&format!("PresharedKey = @secret:{k}@\n"));
            }
            if let Some(e) = &q.endpoint {
                s.push_str(&format!("Endpoint = {e}\n"));
            }
        }
        let f = format!("wg-{}.conf", w.name);
        out.files.insert(f.clone(), s);
        out.commands.push(cmd(arg(&[
            "link",
            "add",
            &w.name,
            "alias",
            &format!("{OWNED_ALIAS}{}", w.name),
            "type",
            "wireguard",
        ])));
        out.commands.push(NativeCommand {
            binary: "/usr/bin/wg".into(),
            arguments: vec!["setconf".into(), w.name.clone(), path(dir, &f)?],
        });
        out.commands.push(cmd(arg(&[
            "link",
            "set",
            "dev",
            &w.name,
            "alias",
            &format!("{OWNED_ALIAS}{}", w.name),
            "mtu",
            &w.mtu.to_string(),
        ])));
        for a in &w.addresses {
            out.commands
                .push(cmd(arg(&["address", "add", a, "dev", &w.name])));
        }
        out.commands
            .push(cmd(arg(&["link", "set", "dev", &w.name, "up"])));
        for q in &w.peers {
            if q.install_routes {
                for n in &q.allowed_ips {
                    out.commands.push(cmd(arg(&[
                        if n.contains(':') { "-6" } else { "-4" },
                        "route",
                        "add",
                        n,
                        "dev",
                        &w.name,
                        "proto",
                        "243",
                    ])));
                }
            }
        }
        out.capabilities.push(format!("WireGuard {}", w.name));
    }
    for t in c.tunnels.iter().filter(|x| x.enabled) {
        let mut a = arg(&[
            "link",
            "add",
            &t.name,
            "alias",
            &format!("{OWNED_ALIAS}{}", t.name),
            "type",
            match t.kind {
                TunnelKind::Gre => "gre",
                TunnelKind::Gretap => "gretap",
                TunnelKind::Ipip => "ipip",
                TunnelKind::Sit => "sit",
                TunnelKind::Vxlan => "vxlan",
            },
        ]);
        if matches!(t.kind, TunnelKind::Vxlan) {
            a.extend(arg(&[
                "id",
                &t.key.to_string(),
                "dstport",
                &t.destination_port.to_string(),
            ]));
        }
        a.extend(arg(&[
            "local", &t.local, "remote", &t.remote, "dev", &t.parent,
        ]));
        if matches!(t.kind, TunnelKind::Gre | TunnelKind::Gretap) && t.key != 0 {
            a.extend(arg(&["key", &t.key.to_string()]));
        }
        out.commands.push(cmd(a));
        out.commands.push(cmd(arg(&[
            "link",
            "set",
            "dev",
            &t.name,
            "alias",
            &format!("{OWNED_ALIAS}{}", t.name),
            "mtu",
            &t.mtu.to_string(),
        ])));
        for a in &t.addresses {
            out.commands
                .push(cmd(arg(&["address", "add", a, "dev", &t.name])));
        }
        out.commands
            .push(cmd(arg(&["link", "set", "dev", &t.name, "up"])));
        out.capabilities.push(format!("tunnel {}", t.name));
    }
    for v in c.vrfs.iter().filter(|x| x.enabled) {
        out.commands.push(cmd(arg(&[
            "link",
            "add",
            &v.name,
            "alias",
            &format!("{OWNED_ALIAS}{}", v.name),
            "type",
            "vrf",
            "table",
            &v.table.to_string(),
        ])));
        out.commands.push(cmd(arg(&[
            "link",
            "set",
            "dev",
            &v.name,
            "alias",
            &format!("{OWNED_ALIAS}{}", v.name),
            "up",
        ])));
        for m in &v.interfaces {
            out.commands
                .push(cmd(arg(&["link", "set", "dev", m, "master", &v.name])));
        }
        out.capabilities.push(format!("VRF {}", v.name));
    }
    if c.routing.enabled {
        let r = &c.routing;
        let header = "frr defaults traditional\nhostname aegis\nlog stdout\n";
        let mut bgp = String::from(header);
        for (i, b) in r.bgp.iter().enumerate() {
            let family = if b.address.contains(':') {
                "ipv6"
            } else {
                "ip"
            };
            for (direction, prefixes) in [("in", &b.import_prefixes), ("out", &b.export_prefixes)] {
                for (n, net) in prefixes.iter().enumerate() {
                    bgp.push_str(&format!(
                        "{family} prefix-list p{i}_{direction} seq {} permit {net}\n",
                        (n + 1) * 10
                    ));
                }
                bgp.push_str(&format!(
                    "{family} prefix-list p{i}_{direction} seq 100000 deny {}\n",
                    if family == "ip" {
                        "0.0.0.0/0 le 32"
                    } else {
                        "::/0 le 128"
                    }
                ));
            }
        }
        if !r.bgp.is_empty() {
            bgp.push_str(&format!(
                "router bgp {}\n bgp router-id {}\n no bgp default ipv4-unicast\n",
                r.local_as, r.router_id
            ));
            for b in &r.bgp {
                bgp.push_str(&format!(
                    " neighbor {} remote-as {}\n",
                    b.address, b.remote_as
                ));
                if b.multihop > 0 {
                    bgp.push_str(&format!(
                        " neighbor {} ebgp-multihop {}\n",
                        b.address, b.multihop
                    ));
                }
            }
            for family in ["ipv4", "ipv6"] {
                bgp.push_str(&format!(" address-family {family} unicast\n"));
                for n in &r.originate {
                    if n.contains(':') == (family == "ipv6") {
                        bgp.push_str(&format!("  network {n}\n"));
                    }
                }
                for (i, b) in r
                    .bgp
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| b.address.contains(':') == (family == "ipv6"))
                {
                    bgp.push_str(&format!("  neighbor {} activate\n  neighbor {} prefix-list p{i}_in in\n  neighbor {} prefix-list p{i}_out out\n  neighbor {} maximum-prefix {}\n",b.address,b.address,b.address,b.address,b.maximum_prefix));
                }
                bgp.push_str(" exit-address-family\n");
            }
            bgp.push_str("exit\n");
        }
        let mut ospf4 = String::from(header);
        let mut ospf6 = String::from(header);
        for o in &r.ospf {
            let (target, family, daemon) = if o.ipv6 {
                (&mut ospf6, "ipv6", "ospf6")
            } else {
                (&mut ospf4, "ip", "ospf")
            };
            target.push_str(&format!(
                "interface {}\n {family} {daemon} area {}\n {family} {daemon} cost {}\n",
                o.interface, o.area, o.cost
            ));
            if o.passive {
                target.push_str(&format!(" {family} {daemon} passive\n"));
            }
            target.push_str("exit\n");
        }
        for (target, v6) in [(&mut ospf4, false), (&mut ospf6, true)] {
            if r.ospf.iter().any(|o| o.ipv6 == v6) {
                let daemon = if v6 { "ospf6" } else { "ospf" };
                target.push_str(&format!(
                    "router {daemon}\n {daemon} router-id {}\nexit\n",
                    r.router_id
                ));
            }
        }
        // Keep an integrated preview, but each daemon receives only syntax it owns.
        out.files
            .insert("frr.conf".into(), format!("{bgp}\n{ospf4}\n{ospf6}"));
        for (daemon, config, enabled) in [
            ("zebra", String::from(header), true),
            ("bgpd", bgp, !r.bgp.is_empty()),
            ("ospfd", ospf4, r.ospf.iter().any(|o| !o.ipv6)),
            ("ospf6d", ospf6, r.ospf.iter().any(|o| o.ipv6)),
        ] {
            if !enabled {
                continue;
            }
            let name = format!("routing/{daemon}.conf");
            let conf = path(dir, &name)?;
            out.files.insert(name, config);
            let args = vec![
                "-u".into(),
                "aegis-routing".into(),
                "-g".into(),
                "aegis-routing".into(),
                "-f".into(),
                conf.clone(),
                "-i".into(),
                path(dir, &format!("routing/state/{daemon}.pid"))?,
                "-z".into(),
                path(dir, "routing/state/zserv.api")?,
                "--vty_socket".into(),
                path(dir, "routing/state")?,
                "-P".into(),
                "0".into(),
            ];
            let mut check = vec!["-C".into()];
            check.extend(args.clone());
            out.services.push(Service {
                id: daemon.into(),
                binary: format!("/usr/lib/frr/{daemon}"),
                arguments: args,
                check,
            });
        }
        out.capabilities.push("BGP and OSPF native engines".into());
    }
    let h = &c.ha;
    if h.enabled {
        let hooks = if h.state_sync {
            format!(" notify_master \"/usr/bin/aegis advanced-ha-transition --config {} --state master\"\n notify_backup \"/usr/bin/aegis advanced-ha-transition --config {} --state backup\"\n notify_fault \"/usr/bin/aegis advanced-ha-transition --config {} --state fault\"\n",path(dir,"conntrackd.conf")?,path(dir,"conntrackd.conf")?,path(dir,"conntrackd.conf")?)
        } else {
            String::new()
        };
        let (health_script, health_tracker) = if p.sdwan.enabled {
            ("vrrp_script AEGIS_SD_WAN_READY {\n script \"/usr/bin/aegis sdwan-ha-ready --state-dir /var/lib/aegis/controller\"\n interval 5\n timeout 2\n fall 1\n rise 2\n weight 0\n init_fail\n}\n",
             " track_script { AEGIS_SD_WAN_READY }\n")
        } else {("", "")};
        let s=format!("global_defs {{\n router_id AEGIS\n vrrp_version 3\n enable_script_security\n script_user root\n}}\n{health_script}vrrp_instance AEGIS_HA {{\n state BACKUP\n interface {}\n virtual_router_id {}\n priority {}\n advert_int 1\n nopreempt\n unicast_src_ip {}\n unicast_peer {{\n {}\n }}\n virtual_ipaddress {{\n {}\n }}\n{health_tracker}{hooks}}}\n",h.interface,h.router_id,h.priority,h.local_address,h.peer_address,h.virtual_addresses.join("\n "));
        let conf = path(dir, "keepalived.conf")?;
        out.files.insert("keepalived.conf".into(), s);
        out.services.push(Service {
            id: "keepalived".into(),
            binary: "/usr/sbin/keepalived".into(),
            arguments: vec![
                "--dont-fork".into(),
                "--log-console".into(),
                "--use-file".into(),
                conf.clone(),
                "--pid".into(),
                path(dir, "keepalived.pid")?,
                "--vrrp_pid".into(),
                path(dir, "vrrp.pid")?,
            ],
            check: vec!["--config-test".into(), "--use-file".into(), conf],
        });
        out.capabilities.push("VRRP address election".into());
        if h.state_sync {
            let s=format!("General {{\n HashSize 32768\n HashLimit 131072\n LockFile {}\n UNIX {{\n Path {}\n Backlog 20\n }}\n Syslog on\n Systemd off\n}}\nSync {{\n Mode FTFW {{\n DisableExternalCache Off\n }}\n UDP {{\n IPv4_address {}\n IPv4_Destination_Address {}\n Port 3780\n Interface {}\n Checksum on\n }}\n}}\n",path(dir,"conntrackd.lock")?,path(dir,"conntrackd.sock")?,h.sync_local,h.sync_peer,h.sync_interface);
            let conf = path(dir, "conntrackd.conf")?;
            out.files.insert("conntrackd.conf".into(), s);
            out.services.push(Service {
                id: "conntrackd".into(),
                binary: "/usr/sbin/conntrackd".into(),
                arguments: vec!["-C".into(), conf],
                check: vec![],
            });
            out.capabilities
                .push("conntrack FTFW synchronization".into());
        }
    }
    if c.logging.enabled {
        let l = &c.logging;
        let mut custom_trust = String::new();
        if !l.trusted_ca_certificates_pem.is_empty() {
            let mut bundle = String::new();
            for (index, certificate) in l.trusted_ca_certificates_pem.iter().enumerate() {
                out.files
                    .insert(format!("logging/ca-{index}.pem"), certificate.clone());
                bundle.push_str(certificate.trim());
                bundle.push('\n');
            }
            out.files.insert("logging/trusted-ca.pem".into(), bundle);
            custom_trust = format!(" ca-file(\"{}\")", path(dir, "logging/trusted-ca.pem")?);
        }
        let s=format!("@version: 4.8\nsource aegis {{ file(\"/var/lib/aegis/controller/audit.jsonl\" follow-freq(1) flags(no-parse)); }};\ndestination remote {{ network(\"{}\" port({}) transport(\"tls\") persist-name(\"aegis-audit-export\") tls(peer-verify(required-trusted) ca-dir(\"/etc/ssl/certs\"){custom_trust} sni(yes)) disk-buffer(disk-buf-size(67108864) reliable(yes) dir(\"{}\"))); }};\nlog {{ source(aegis); destination(remote); flags(flow-control); }};\n",l.host,l.port,path(dir,"syslog-buffer")?);
        let conf = path(dir, "syslog-ng.conf")?;
        out.files.insert("syslog-ng.conf".into(), s);
        out.services.push(Service {
            id: "audit-export".into(),
            binary: "/usr/sbin/syslog-ng".into(),
            arguments: vec![
                "-F".into(),
                // Internal daemon errors otherwise go to an unconfigured
                // internal() source and disappear from our bounded log sink.
                "-e".into(),
                "-f".into(),
                conf.clone(),
                "--persist-file".into(),
                path(dir, "syslog.persist")?,
                "--pidfile".into(),
                path(dir, "syslog.pid")?,
                "--control".into(),
                path(dir, "syslog.ctl")?,
            ],
            check: vec!["-s".into(), "-f".into(), conf],
        });
        out.capabilities.push("TLS audit export".into());
    }
    if let Some(ssh) = crate::ssh::compile(p, dir)? {
        ensure!(
            ssh.service.id == SSH_SERVICE,
            "unexpected management SSH service identity"
        );
        for (name, contents) in ssh.files {
            ensure!(
                out.files.insert(name, contents).is_none(),
                "SSH configuration collides with another service file"
            );
        }
        out.services.push(ssh.service);
        out.capabilities
            .push("Managed SSH on protected management listeners".into());
    }
    // Conntrack synchronization must be ready before VRRP can promote this node.
    out.services.sort_by_key(|s| match s.id.as_str() {
        "chrony" => 0,
        "prefix-delegation" => 1,
        "zebra" => 2,
        "bgpd" => 3,
        "ospfd" => 4,
        "ospf6d" => 5,
        "conntrackd" => 6,
        "keepalived" => 7,
        _ => 8,
    });
    Ok(out)
}

pub fn input_rules(c: &AdvancedConfig) -> String {
    let mut s = String::new();
    for r in c.dhcp_relay.iter().filter(|x| x.enabled) {
        s.push_str(&format!(
            "    iifname \"{}\" udp sport {} udp dport {} accept comment \"service:dhcp-relay\"\n",
            r.interface,
            if r.local_address.contains(':') {
                546
            } else {
                68
            },
            if r.local_address.contains(':') {
                547
            } else {
                67
            }
        ));
        for server in &r.servers {
            s.push_str(&format!("    iifname \"{}\" {} saddr {} udp sport {} udp dport {} accept comment \"service:dhcp-relay-reply\"\n",r.server_interface,if server.contains(':'){"ip6"}else{"ip"},server,if server.contains(':'){547}else{67},if server.contains(':'){547}else{67}));
        }
    }
    for r in c
        .ipv6
        .iter()
        .filter(|x| x.enabled && c.dhcpv6_server_enabled() && x.mode != RaMode::Slaac)
    {
        s.push_str(&format!(
            "    iifname \"{}\" udp sport 546 udp dport 547 accept comment \"service:dhcpv6\"\n",
            r.interface
        ));
    }
    for d in c.prefix_delegation.iter().filter(|x| x.enabled) {
        s.push_str(&format!("    iifname \"{}\" udp sport 547 udp dport 546 accept comment \"service:prefix-delegation\"\n    iifname \"{}\" ip6 hoplimit 255 icmpv6 type nd-router-advert accept comment \"service:upstream-ra\"\n",d.uplink,d.uplink));
    }
    for n in &c.time.serve_networks {
        if c.time.enabled {
            s.push_str(&format!(
                "    {} saddr {} udp dport 123 accept comment \"service:ntp\"\n",
                if n.contains(':') { "ip6" } else { "ip" },
                n
            ));
        }
    }
    for w in c.wireguard.iter().filter(|x| x.enabled) {
        s.push_str(&format!(
            "    udp dport {} accept comment \"service:wireguard\"\n",
            w.listen_port
        ));
    }
    for t in c.tunnels.iter().filter(|x| x.enabled) {
        let family = if t.remote.contains(':') { "ip6" } else { "ip" };
        let transport = match t.kind {
            TunnelKind::Gre | TunnelKind::Gretap => "meta l4proto 47".into(),
            TunnelKind::Ipip => "meta l4proto 4".into(),
            TunnelKind::Sit => "meta l4proto 41".into(),
            TunnelKind::Vxlan => format!("udp dport {}", t.destination_port),
        };
        s.push_str(&format!("    iifname \"{}\" {family} saddr {} {family} daddr {} {transport} accept comment \"service:tunnel:{}\"\n",t.parent,t.remote,t.local,t.name));
    }
    if c.routing.enabled {
        for b in &c.routing.bgp {
            s.push_str(&format!(
                "    {} saddr {} tcp dport 179 accept comment \"service:bgp\"\n",
                if b.address.contains(':') { "ip6" } else { "ip" },
                b.address
            ));
        }
        for o in &c.routing.ospf {
            if !o.passive {
                s.push_str(&format!("    iifname \"{}\" meta nfproto {} meta l4proto 89 accept comment \"service:ospf\"\n",o.interface,if o.ipv6{"ipv6"}else{"ipv4"}));
            }
        }
    }
    if c.ha.enabled {
        let h = &c.ha;
        s.push_str(&format!(
            "    iifname \"{}\" {} saddr {} meta l4proto 112 accept comment \"service:vrrp\"\n",
            h.interface,
            if h.peer_address.contains(':') {
                "ip6"
            } else {
                "ip"
            },
            h.peer_address
        ));
        if h.state_sync {
            s.push_str(&format!("    iifname \"{}\" ip saddr {} udp dport 3780 accept comment \"service:state-sync\"\n",h.sync_interface,h.sync_peer));
        }
    }
    s
}

/// Secrets are immutable identities. Rotate a key by storing a new identity and
/// referring to it in a new policy; rollback never silently changes old key bytes.
pub fn store_secret(dir: &Path, id: &str, value: &str) -> Result<Value> {
    if !identifier(id) || !key(value) {
        bail!("secret requires a safe ID and a canonical nonzero 32-byte WireGuard key")
    }
    safe_directory(dir)?;
    let secrets = dir.join("secrets");
    storage::private_dir(&secrets)?;
    let file = secrets.join(format!("{id}.key"));
    if file.exists() || fs::symlink_metadata(&file).is_ok() {
        if storage::read_bounded(&file, 128)? != value.as_bytes() {
            bail!("secret ID is immutable; use a new ID for key rotation")
        }
    } else {
        storage::atomic_bytes(&file, value.as_bytes())?;
    }
    Ok(
        json!({"id":id,"sha256":storage::digest(value.as_bytes()),"stored":true,"value_exposed":false}),
    )
}

fn secret_ids(c: &AdvancedConfig) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for w in c.wireguard.iter().filter(|w| w.enabled) {
        ids.insert(w.private_key_id.clone());
        for p in &w.peers {
            if let Some(id) = &p.preshared_key_id {
                ids.insert(id.clone());
            }
        }
    }
    ids
}
fn secrets(c: &AdvancedConfig, dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for id in secret_ids(c) {
        let file = dir.join("secrets").join(format!("{id}.key"));
        let value = String::from_utf8(
            storage::read_bounded(&file, 128)
                .with_context(|| format!("missing or unreadable secret identity {id}"))?,
        )?;
        if !key(&value) {
            bail!("stored WireGuard secret has invalid encoding")
        }
        #[cfg(unix)]
        {
            let meta = fs::symlink_metadata(&file)?;
            if meta.permissions().mode() & 0o077 != 0 || meta.nlink() != 1 {
                bail!("stored secret must be a private file with one link")
            }
        }
        result.insert(id, value);
    }
    Ok(result)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct GenerationManifest {
    version: u32,
    fingerprint: String,
    files: BTreeMap<String, String>,
    secret_digests: BTreeMap<String, String>,
}
struct Generation {
    fingerprint: String,
    directory: PathBuf,
    plan: Plan,
    ssh_listeners: Vec<IpAddr>,
}

fn safe_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_dir() || m.file_type().is_symlink() => {
            bail!("native state directory must be a regular directory")
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => storage::private_dir(path),
        Err(e) => Err(e.into()),
    }
}

fn generation_file(directory: &Path, name: &str, create_parents: bool) -> Result<PathBuf> {
    let components: Vec<_> = Path::new(name).components().collect();
    if components.is_empty()
        || components.len() > 8
        || components
            .iter()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        bail!("compiled service file must be a bounded relative path")
    }
    let mut path = directory.to_path_buf();
    for component in &components[..components.len() - 1] {
        path.push(component.as_os_str());
        if create_parents {
            safe_directory(&path)?;
        } else {
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                bail!("immutable service generation contains an unsafe parent directory")
            }
        }
    }
    path.push(components.last().unwrap().as_os_str());
    Ok(path)
}

fn protected_generations(root: &Path) -> Result<BTreeSet<String>> {
    let mut protected = BTreeSet::new();
    let runtime = Path::new("/run/aegis/advanced");
    if !runtime.exists() {
        return Ok(protected);
    }
    for (index, entry) in fs::read_dir(runtime)?.enumerate() {
        if index >= 512 {
            bail!("advanced runtime journal count exceeds its bound")
        }
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("net-") {
            continue;
        }
        let metadata = entry.file_type()?;
        if !metadata.is_dir() || metadata.is_symlink() {
            bail!("unsafe advanced runtime journal")
        }
        let owned = entry.path().join("owned.json");
        if owned.exists() {
            let state: OwnedState =
                serde_json::from_slice(&storage::read_bounded(&owned, storage::MAX_STATE)?)?;
            if state.root == root {
                protected.insert(state.fingerprint);
            }
        }
        let pending = entry.path().join("pending.json");
        if pending.exists() {
            let state: Pending =
                serde_json::from_slice(&storage::read_bounded(&pending, storage::MAX_STATE)?)?;
            if state.candidate.root == root {
                protected.insert(state.candidate.fingerprint);
            }
            if let Some(old) = state.previous {
                if old.root == root {
                    protected.insert(old.fingerprint);
                }
            }
        }
    }
    Ok(protected)
}

fn safe_retired_tree(path: &Path, depth: usize, entries: &mut usize) -> Result<()> {
    if depth > 8 {
        bail!("retired service state exceeds directory depth bound")
    }
    for entry in fs::read_dir(path)? {
        *entries += 1;
        if *entries > 4096 {
            bail!("retired service state exceeds file count bound")
        }
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            bail!("retired service state contains a symlink")
        }
        if kind.is_dir() {
            safe_retired_tree(&entry.path(), depth + 1, entries)?;
        }
    }
    Ok(())
}

fn prune_generations_locked(root: &Path, candidate: Option<&str>) -> Result<Value> {
    let parent = root.join("generations");
    if !parent.exists() {
        return Ok(json!({"deleted":[],"preserved":[]}));
    }
    safe_directory(&parent)?;
    let mut protected = protected_generations(root)?;
    if let Some(candidate) = candidate {
        protected.insert(candidate.to_string());
    }
    let mut generations = Vec::new();
    for (index, entry) in fs::read_dir(&parent)?.enumerate() {
        if index > 1024 {
            bail!("advanced generation directory exceeds its bound")
        }
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.len() != 22
            || !name.starts_with("g-")
            || !name[2..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let kind = entry.file_type()?;
        if !kind.is_dir() || kind.is_symlink() {
            bail!("unsafe generation directory during retention")
        }
        generations.push((entry.metadata()?.modified()?, name, entry.path()));
    }
    generations.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut deleted = Vec::new();
    let mut preserved = Vec::new();
    for (index, (_, name, directory)) in generations.into_iter().enumerate() {
        if index < GENERATION_KEEP {
            continue;
        }
        let retire = (|| -> Result<bool> {
            let manifest: GenerationManifest = serde_json::from_slice(&storage::read_bounded(
                &directory.join("manifest.json"),
                1024 * 1024,
            )?)?;
            if manifest.version != 1
                || !crate::geo::valid_digest(&manifest.fingerprint)
                || name != format!("g-{}", &manifest.fingerprint[..20])
            {
                bail!("unrecognized generation identity")
            }
            if protected.contains(&manifest.fingerprint) {
                return Ok(false);
            }
            for (file, digest) in &manifest.files {
                if storage::digest(&storage::read_bounded(
                    &generation_file(&directory, file, false)?,
                    2 * 1024 * 1024,
                )?) != *digest
                {
                    bail!("modified immutable generation")
                }
            }
            // A reliable syslog disk buffer can contain undelivered audit
            // records even when its writer has stopped. Never discard it.
            let buffer = directory.join("syslog-buffer");
            if buffer.exists() {
                safe_directory(&buffer)?;
                if fs::read_dir(&buffer)?.next().is_some() {
                    return Ok(false);
                }
            }
            safe_retired_tree(&directory, 0, &mut 0)?;
            Ok(true)
        })();
        match retire {
            Ok(true) => {
                fs::remove_dir_all(&directory)?;
                deleted.push(name);
            }
            Ok(false) => preserved.push(
                json!({"generation":name,"reason":"active, pending, or durable audit buffer"}),
            ),
            Err(error) => preserved.push(json!({"generation":name,"reason":error.to_string()})),
        }
    }
    Ok(json!({"deleted":deleted,"preserved":preserved,"recent_retained":GENERATION_KEEP}))
}

/// Reclaims only proven retired generations. Current and pending generations,
/// the eight newest generations, and every durable audit buffer are retained.
pub fn prune_generations(root: &Path) -> Result<Value> {
    safe_directory(root)?;
    let parent = root.join("generations");
    safe_directory(&parent)?;
    let lock = storage::private_file(&parent.join("retention.lock"), false)?;
    lock.try_lock_exclusive()
        .context("another advanced generation operation is in progress")?;
    prune_generations_locked(root, None)
}

fn generation(c: &AdvancedConfig, p: &Policy, dir: &Path, live: bool) -> Result<Generation> {
    validate(c, p)?;
    let resolved = secrets(c, dir)?;
    let secret_digests: BTreeMap<_, _> = resolved
        .iter()
        .map(|(id, value)| (id.clone(), storage::digest(value.as_bytes())))
        .collect();
    // SSH binds only the management inputs that change its native configuration
    // or listeners. Unrelated firewall edits still do not restart routing.
    // Preserve pre-SSH generation identities when management SSH is disabled.
    let fingerprint = if p.management.ssh_enabled {
        storage::digest(&serde_json::to_vec(&(
            "management-ssh-v1",
            c,
            &secret_digests,
            crate::ssh::generation_inputs(p)?,
        ))?)
    } else {
        storage::digest(&serde_json::to_vec(&(c, &secret_digests))?)
    };
    safe_directory(dir)?;
    let parent = dir.join("generations");
    safe_directory(&parent)?;
    let generation_lock = storage::private_file(&parent.join("retention.lock"), false)?;
    generation_lock
        .try_lock_exclusive()
        .context("another advanced generation operation is in progress")?;
    let directory = parent.join(format!("g-{}", &fingerprint[..20]));
    let ssh_listeners = crate::ssh::compile(p, &directory)?
        .map(|ssh| ssh.listen_addresses)
        .unwrap_or_default();
    let mut plan = compile(c, p, &directory)?;
    if c.logging.enabled {
        let logging = dir.join("audit-export");
        safe_directory(&logging)?;
        safe_directory(&logging.join("spool"))?;
        // Service configuration generations rotate independently of durable
        // source positions and outgoing records. A fixed destination identity
        // reuses the same queue after restart and destination changes.
        let old_spool = path(&directory, "syslog-buffer")?;
        let spool = path(&logging, "spool")?;
        for contents in plan.files.values_mut() {
            *contents = contents.replace(&old_spool, &spool);
        }
        let old_persist = path(&directory, "syslog.persist")?;
        for service in &mut plan.services {
            if service.id == "audit-export" {
                for argument in &mut service.arguments {
                    if *argument == old_persist {
                        *argument = path(&logging, "positions.persist")?;
                    }
                }
            }
        }
    }
    for contents in plan.files.values_mut() {
        for (id, value) in &resolved {
            *contents = contents.replace(&format!("@secret:{id}@"), value);
        }
        if contents.contains("@secret:") {
            bail!("unresolved secret identity in compiled configuration")
        }
    }
    let manifest = GenerationManifest {
        version: 1,
        fingerprint: fingerprint.clone(),
        files: plan
            .files
            .iter()
            .map(|(name, contents)| (name.clone(), storage::digest(contents.as_bytes())))
            .collect(),
        secret_digests,
    };
    if directory.exists() {
        safe_directory(&directory)?;
        let old: GenerationManifest = serde_json::from_slice(&storage::read_bounded(
            &directory.join("manifest.json"),
            1024 * 1024,
        )?)?;
        if old != manifest {
            bail!("generation identity collision or corrupted manifest")
        }
        for (name, contents) in &plan.files {
            if storage::read_bounded(&generation_file(&directory, name, false)?, 2 * 1024 * 1024)?
                != contents.as_bytes()
            {
                bail!("immutable service generation was modified: {name}")
            }
        }
    } else {
        prune_generations_locked(dir, Some(&fingerprint))?;
        if fs::read_dir(&parent)?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("g-"))
            .count()
            >= GENERATION_LIMIT
        {
            bail!("advanced generation safety bound reached; retained audit buffers or unrecognized files require operator archival before another change")
        }
        storage::private_dir(&directory)?;
        let result = (|| -> Result<()> {
            for (name, contents) in &plan.files {
                storage::atomic_bytes(
                    &generation_file(&directory, name, true)?,
                    contents.as_bytes(),
                )?;
            }
            storage::atomic_json(&directory.join("manifest.json"), &manifest)
        })();
        if let Err(e) = result {
            let _ = fs::remove_dir_all(&directory);
            return Err(e);
        }
    }
    for sub in [
        "logs",
        "syslog-buffer",
        "time/state",
        "time/state/nts",
        "routing/state",
    ] {
        storage::private_dir(&directory.join(sub))?;
    }
    if live {
        // Parents are traversable, not listable. Key files and manifests stay 0600.
        for parent in [dir.to_path_buf(), parent, directory.clone()] {
            permissions(&parent, 0, 0, 0o711)?;
        }
        for (sub, uid) in [("time", TIME_UID), ("routing", ROUTING_UID)] {
            permissions(&directory.join(sub), 0, uid, 0o750)?;
            permissions(&directory.join(sub).join("state"), uid, uid, 0o700)?;
            for name in plan
                .files
                .keys()
                .filter(|n| n.starts_with(&format!("{sub}/")))
            {
                permissions(&directory.join(name), 0, uid, 0o640)?;
            }
        }
        permissions(&directory.join("time/state/nts"), TIME_UID, TIME_UID, 0o700)?;
        if c.prefix_delegation.iter().any(|p| p.enabled) {
            let state = dir.join("dhcpcd-state");
            safe_directory(&state)?;
            permissions(&state, 0, 65527, 0o750)?;
            let system = Path::new("/var/lib/dhcpcd");
            if !fs::symlink_metadata(system).is_ok_and(|m| m.file_type().is_symlink())
                || fs::canonicalize(system)? != fs::canonicalize(&state)?
            {
                bail!("DHCPv6 persistent state must use the image-owned /var/lib/dhcpcd link to this advanced state root")
            }
            safe_directory(Path::new("/run/dhcpcd"))?;
        }
    }
    Ok(Generation {
        fingerprint,
        directory,
        plan,
        ssh_listeners,
    })
}

fn permissions(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            bail!("native service path must not be a symlink")
        }
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        if unsafe { libc::chown(name.as_ptr(), uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

struct NativeOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
fn allowed_binary(binary: &str) -> bool {
    matches!(
        binary,
        "/usr/sbin/ip"
            | "/usr/bin/wg"
            | "/usr/sbin/chronyd"
            | "/usr/bin/chronyc"
            | "/usr/sbin/dhcpcd"
            | "/usr/lib/frr/zebra"
            | "/usr/lib/frr/bgpd"
            | "/usr/lib/frr/ospfd"
            | "/usr/lib/frr/ospf6d"
            | "/usr/sbin/keepalived"
            | "/usr/sbin/conntrackd"
            | "/usr/sbin/syslog-ng"
            | "/usr/sbin/sshd"
    )
}
fn executable(binary: &str) -> Result<()> {
    if !allowed_binary(binary) {
        bail!("unrecognized native engine")
    }
    let meta = fs::metadata(binary)
        .with_context(|| format!("required native engine is not installed: {binary}"))?;
    #[cfg(unix)]
    if meta.permissions().mode() & 0o111 == 0 {
        bail!("native engine is not executable: {binary}")
    }
    if !meta.is_file() {
        bail!("native engine is not a regular executable")
    }
    Ok(())
}
fn native(binary: &str, args: &[String], seconds: u64) -> Result<NativeOutput> {
    executable(binary)?;
    if args.len() > 512 || args.iter().any(|a| a.len() > 16384 || a.contains('\0')) {
        bail!("native argument bounds exceeded")
    }
    let mut child = Command::new(binary)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let out = child.stdout.take().context("missing child stdout")?;
    let err = child.stderr.take().context("missing child stderr")?;
    let a = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut b = vec![];
        out.take(MAX_NATIVE_OUTPUT + 1).read_to_end(&mut b)?;
        Ok(b)
    });
    let b = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut b = vec![];
        err.take(65537).read_to_end(&mut b)?;
        Ok(b)
    });
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if started.elapsed() > Duration::from_secs(seconds) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = a.join();
            let _ = b.join();
            bail!(
                "native {} exceeded its deadline",
                Path::new(binary)
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
            )
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = a
        .join()
        .map_err(|_| anyhow!("native stdout reader failed"))??;
    let stderr = b
        .join()
        .map_err(|_| anyhow!("native stderr reader failed"))??;
    if stdout.len() as u64 > MAX_NATIVE_OUTPUT || stderr.len() > 65536 {
        bail!("native output exceeded its bound")
    }
    Ok(NativeOutput {
        success: status.success(),
        stdout,
        stderr,
    })
}
fn checked(binary: &str, args: &[String]) -> Result<Vec<u8>> {
    let output = native(binary, args, 10)?;
    if !output.success {
        bail!(
            "native {} failed: {}",
            Path::new(binary)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(2048)])
        )
    }
    Ok(output.stdout)
}

fn verify_account(name: &str, expected: u32) -> Result<PathBuf> {
    let name = std::ffi::CString::new(name)?;
    // getpwnam_r avoids the static storage race of getpwnam in the HTTP server.
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0u8; 16384];
    let mut result = std::ptr::null_mut();
    let error = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            entry.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if error != 0 || result.is_null() {
        bail!("required native service account is missing")
    }
    let entry = unsafe { entry.assume_init() };
    if entry.pw_uid != expected || entry.pw_gid != expected {
        bail!("native service account UID/GID does not match the image contract")
    }
    if entry.pw_dir.is_null() {
        bail!("native service account has no home directory")
    }
    Ok(PathBuf::from(
        unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }.to_str()?,
    ))
}

fn verify_secure_executable_tree(path: &Path, boundary: &Path, owner: u32) -> Result<()> {
    ensure!(
        path.is_absolute() && boundary.is_absolute() && path.starts_with(boundary),
        "native hook path is outside its verified root"
    );
    let target = fs::metadata(path).context("native notification executable is unavailable")?;
    ensure!(
        target.is_file() && target.permissions().mode() & 0o111 != 0,
        "native notification target is not an executable file"
    );
    let mut pending = vec![path.to_path_buf()];
    let mut visited = BTreeSet::new();
    while let Some(candidate) = pending.pop() {
        ensure!(
            fs::canonicalize(&candidate)?.starts_with(boundary),
            "native hook symlink leaves its verified root"
        );
        if !visited.insert(candidate.clone()) {
            continue;
        }
        ensure!(
            visited.len() <= 64,
            "native hook symlink chain exceeds its bound"
        );
        let mut reached_root = false;
        for component in candidate.ancestors() {
            let metadata = fs::symlink_metadata(component)?;
            ensure!(
                metadata.uid() == owner,
                "native hook path is not owned by its required account: {}",
                component.display()
            );
            if metadata.file_type().is_symlink() {
                let link = fs::read_link(component)?;
                let target = if link.is_absolute() {
                    link
                } else {
                    component
                        .parent()
                        .context("native hook symlink has no parent")?
                        .join(link)
                };
                ensure!(
                    target.starts_with(boundary),
                    "native hook symlink leaves its verified root"
                );
                pending.push(target);
            } else {
                ensure!(
                    metadata.permissions().mode() & 0o022 == 0,
                    "native hook path is group/world writable: {}",
                    component.display()
                );
            }
            if component == boundary {
                reached_root = true;
                break;
            }
        }
        ensure!(
            reached_root,
            "native hook path does not reach its verified root"
        );
    }
    Ok(())
}

fn disabled_ha_hook_diagnostic(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("unsafe permissions")
        || (text.contains("disabling") && (text.contains("script") || text.contains("notify")))
}

fn check_generation(c: &AdvancedConfig, p: &Policy, g: &Generation) -> Result<()> {
    if c.ha.enabled && c.ha.state_sync {
        // Keepalived correctly disables root scripts when any effective path
        // component is unsafe. Reject that condition before a VIP can move.
        verify_secure_executable_tree(Path::new("/usr/bin/aegis"), Path::new("/"), 0)?;
    }
    for command in &g.plan.commands {
        executable(&command.binary)?;
    }
    if c.time.enabled {
        verify_account("aegis-time", TIME_UID)?;
        executable("/usr/bin/chronyc")?;
        for index in 0..c.time.trusted_ca_certificates_pem.len() {
            crate::utm::verify_public_ca_certificate(
                &g.directory.join(format!("time/ca-{index}.pem")),
            )?;
        }
    }
    if c.routing.enabled {
        verify_account("aegis-routing", ROUTING_UID)?;
    }
    if c.prefix_delegation.iter().any(|p| p.enabled) {
        let chroot = verify_account("dhcpcd", DHCP_UID)?;
        if chroot != Path::new("/var/empty/dhcpcd") {
            bail!("DHCP privilege separation requires the image-owned empty chroot")
        }
        let metadata = fs::symlink_metadata(&chroot)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.permissions().mode() & 0o022 != 0
            || fs::read_dir(&chroot)?.next().is_some()
        {
            bail!("DHCP privilege separation chroot is not empty and root-owned")
        }
        let output = checked(
            "/usr/sbin/dhcpcd",
            &vec![
                "-P".into(),
                "-6".into(),
                "-f".into(),
                path(&g.directory, "dhcpcd.conf")?,
            ],
        )?;
        let pidfile = std::str::from_utf8(&output)?.trim();
        if !pidfile.starts_with("/run/dhcpcd/") || pidfile.contains("..") || pidfile.contains('\n')
        {
            bail!("unexpected DHCPv6 native PID file location")
        }
        let file = Path::new(pidfile);
        if file.exists() {
            let pid = std::str::from_utf8(&storage::read_bounded(file, 64)?)?
                .trim()
                .parse::<u32>()?;
            if Path::new(&format!("/proc/{pid}")).exists() {
                let root = g
                    .directory
                    .parent()
                    .and_then(|p| p.parent())
                    .context("invalid service generation path")?;
                let previous = load_owned(&journal_dir()?, root)?;
                if !previous.as_ref().is_some_and(|s| {
                    s.processes.iter().any(|p| {
                        p.id == "prefix-delegation"
                            && p.pid == pid
                            && owned_process(p).unwrap_or(false)
                    })
                }) {
                    bail!("a foreign DHCP client already owns the DHCPv6 manager PID")
                }
            }
        }
    }
    if c.logging.enabled {
        for index in 0..c.logging.trusted_ca_certificates_pem.len() {
            crate::utm::verify_public_ca_certificate(
                &g.directory.join(format!("logging/ca-{index}.pem")),
            )?;
        }
    }
    for service in &g.plan.services {
        executable(&service.binary)?;
        if service.id == SSH_SERVICE {
            crate::ssh_scope::preflight()?;
            crate::ssh::native_preflight(p, &g.directory)?;
        }
        if !service.check.is_empty() {
            let output = native(&service.binary, &service.check, 10)?;
            let errors = String::from_utf8_lossy(&output.stderr);
            if !output.success
                || errors.contains("No such command")
                || errors.contains("Unknown command")
                || errors.contains("FATAL:")
                || errors.contains("Error parsing")
                || (service.id == "keepalived"
                    && (disabled_ha_hook_diagnostic(&errors)
                        || disabled_ha_hook_diagnostic(&String::from_utf8_lossy(&output.stdout))))
            {
                bail!(
                    "{} native configuration check failed: {}",
                    service.id,
                    errors.chars().take(2048).collect::<String>()
                );
            }
        }
    }
    // A real parser pass in client mode: the generated private socket cannot be
    // an active daemon socket during preflight of a new generation. A missing
    // socket is expected; a parse error is not. Active generation checks use its
    // read-only statistics operation.
    if c.ha.enabled && c.ha.state_sync {
        let output = native(
            "/usr/sbin/conntrackd",
            &vec![
                "-C".into(),
                path(&g.directory, "conntrackd.conf")?,
                "-s".into(),
                "runtime".into(),
            ],
            5,
        )?;
        let errors = String::from_utf8_lossy(&output.stderr);
        if !output.success
            && !(errors.contains("can't connect")
                || errors.contains("cannot connect")
                || errors.contains("connect() failed"))
        {
            bail!(
                "conntrackd configuration validation failed: {}",
                errors.trim()
            )
        }
        if errors.contains("syntax error") || errors.contains("parsing config") {
            bail!("conntrackd rejected generated configuration")
        }
    }
    for socket in [
        "time/state/chrony.sock",
        "routing/state/zserv.api",
        "conntrackd.sock",
        "syslog.ctl",
    ] {
        if path(&g.directory, socket)?.len() >= 104 {
            bail!("advanced service path exceeds the Unix socket limit")
        }
    }
    Ok(())
}

pub fn native_preflight(c: &AdvancedConfig, p: &Policy, dir: &Path) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let g = generation(c, p, dir, true)?;
    check_generation(c, p, &g)
}
pub fn preflight(c: &AdvancedConfig, p: &Policy, dir: &Path, live: bool) -> Result<Value> {
    if live {
        crate::maintenance::require_appliance()?;
    }
    let g = generation(c, p, dir, live)?;
    if live {
        check_generation(c, p, &g)?;
    }
    Ok(
        json!({"valid":true,"fingerprint":g.fingerprint,"native_checks":live,"configuration_files":g.plan.files.keys().collect::<Vec<_>>(),"capabilities":g.plan.capabilities,"services":g.plan.services.iter().map(|s|json!({"id":s.id,"binary":s.binary,"offline_syntax_check":!s.check.is_empty()||s.id=="conntrackd","startup_validation_required":s.id=="prefix-delegation"})).collect::<Vec<_>>(),"native_traffic_qualified":false}),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct LinkIdentity {
    name: String,
    index: u64,
    kind: String,
    alias: String,
    address: String,
}
fn links() -> Result<BTreeMap<String, (LinkIdentity, Option<String>)>> {
    let data = checked("/usr/sbin/ip", &arg(&["-j", "-d", "link", "show"]))?;
    let values: Vec<Value> = serde_json::from_slice(&data)?;
    let mut result = BTreeMap::new();
    for v in values {
        let name = v["ifname"]
            .as_str()
            .context("native interface has no name")?
            .to_string();
        let id = LinkIdentity {
            name: name.clone(),
            index: v["ifindex"]
                .as_u64()
                .context("native interface has no index")?,
            kind: v["linkinfo"]["info_kind"].as_str().unwrap_or("").into(),
            alias: v["ifalias"].as_str().unwrap_or("").into(),
            address: v["address"].as_str().unwrap_or("").into(),
        };
        result.insert(name, (id, v["master"].as_str().map(str::to_owned)));
    }
    Ok(result)
}
fn expected_links(c: &AdvancedConfig) -> BTreeMap<String, String> {
    c.wireguard
        .iter()
        .filter(|x| x.enabled)
        .map(|w| (w.name.clone(), "wireguard".into()))
        .chain(c.tunnels.iter().filter(|x| x.enabled).map(|t| {
            (
                t.name.clone(),
                match t.kind {
                    TunnelKind::Gre => "gre",
                    TunnelKind::Gretap => "gretap",
                    TunnelKind::Ipip => "ipip",
                    TunnelKind::Sit => "sit",
                    TunnelKind::Vxlan => "vxlan",
                }
                .into(),
            )
        }))
        .chain(
            c.vrfs
                .iter()
                .filter(|x| x.enabled)
                .map(|v| (v.name.clone(), "vrf".into())),
        )
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedProcess {
    id: String,
    pid: u32,
    start_time: u64,
    executable: PathBuf,
    uid: u32,
    boot: String,
    netns: u64,
    session: u32,
    #[serde(default)]
    ssh_scope: Option<crate::ssh_scope::Scope>,
}
fn boot_id() -> Result<String> {
    Ok(String::from_utf8(storage::read_bounded(
        Path::new("/proc/sys/kernel/random/boot_id"),
        128,
    )?)?
    .trim()
    .into())
}
fn netns(pid: &str) -> Result<u64> {
    Ok(fs::metadata(format!("/proc/{pid}/ns/net"))?.ino())
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessState {
    Live,
    Zombie,
    Dead,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessClock {
    state: ProcessState,
    start_time: u64,
    session: u32,
}
impl ProcessClock {
    fn terminal(self) -> bool {
        matches!(self.state, ProcessState::Zombie | ProcessState::Dead)
    }
}
#[derive(Debug)]
struct TerminalProcess(ProcessClock);
impl std::fmt::Display for TerminalProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "native process has exited ({:?})", self.0.state)
    }
}
impl std::error::Error for TerminalProcess {}

fn parse_process_clock(data: &[u8]) -> Result<ProcessClock> {
    // Linux comm is opaque task-name data; only the numeric/state tail needs
    // UTF-8/ASCII decoding. An unrelated non-UTF-8 comm must not poison discovery.
    let boundary = data
        .windows(2)
        .rposition(|pair| pair == b") ")
        .context("invalid native process stat")?;
    let tail = std::str::from_utf8(&data[boundary + 2..])?;
    let state = match tail.split_whitespace().next() {
        Some("Z") => ProcessState::Zombie,
        Some("X") => ProcessState::Dead,
        Some("R" | "S" | "D" | "T" | "t" | "I" | "P" | "K" | "W") => ProcessState::Live,
        _ => bail!("invalid native process state"),
    };
    let start_time = tail
        .split_whitespace()
        .nth(19)
        .context("native process lacks start time")?
        .parse()?;
    let session = tail
        .split_whitespace()
        .nth(3)
        .context("native process lacks session identity")?
        .parse()?;
    Ok(ProcessClock {
        state,
        start_time,
        session,
    })
}
fn process_clock(pid: u32) -> Result<ProcessClock> {
    parse_process_clock(&storage::read_bounded(
        Path::new(&format!("/proc/{pid}/stat")),
        4096,
    )?)
}
fn process_effective_uid(status: &[u8]) -> Result<u32> {
    let mut records = status
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"Uid:"));
    let record = records.next().context("native process lacks UID")?;
    ensure!(
        records.next().is_none(),
        "native process has ambiguous UID records"
    );
    let record = std::str::from_utf8(record).context("invalid native UID encoding")?;
    ensure!(record.is_ascii(), "native process UID fields must be ASCII");
    let fields: Vec<_> = record.split_ascii_whitespace().collect();
    ensure!(
        fields.len() == 4,
        "native process UID record must have four fields"
    );
    let mut ids = [0_u32; 4];
    for (index, field) in fields.iter().enumerate() {
        ensure!(
            !field.is_empty()
                && field.len() <= 10
                && field.as_bytes().iter().all(u8::is_ascii_digit),
            "invalid native process UID field"
        );
        ids[index] = field
            .parse()
            .context("native process UID exceeds its bound")?;
    }
    Ok(ids[1])
}
fn proc_identity_sample(id: &str, pid: u32) -> Result<OwnedProcess> {
    let proc = PathBuf::from(format!("/proc/{pid}"));
    let first = process_clock(pid)?;
    if first.terminal() {
        return Err(TerminalProcess(first).into());
    }
    // Name is opaque Linux task-name data and may not be UTF-8. Decode only the
    // unique kernel UID record, requiring every one of its four numeric fields.
    let uid = process_effective_uid(&storage::read_bounded(&proc.join("status"), 65536)?)?;
    let identity = OwnedProcess {
        id: id.into(),
        pid,
        start_time: first.start_time,
        executable: fs::read_link(proc.join("exe"))?,
        uid,
        boot: boot_id()?,
        netns: netns(&pid.to_string())?,
        session: first.session,
        ssh_scope: None,
    };
    let last = process_clock(pid)?;
    ensure!(
        last.start_time == first.start_time && last.session == first.session,
        "native process birth changed during observation"
    );
    if last.terminal() {
        return Err(TerminalProcess(last).into());
    }
    Ok(identity)
}
fn same_process_identity(a: &OwnedProcess, b: &OwnedProcess) -> bool {
    a.pid == b.pid
        && a.start_time == b.start_time
        && a.executable == b.executable
        && a.uid == b.uid
        && a.boot == b.boot
        && a.netns == b.netns
        && a.session == b.session
}
fn proc_identity(id: &str, pid: u32) -> Result<OwnedProcess> {
    // /proc files are separate observations. Require two consecutive coherent
    // samples instead of publishing fields from opposite sides of exec/setuid.
    let mut previous = None;
    let mut last_error = None;
    for attempt in 0..4 {
        match proc_identity_sample(id, pid) {
            Ok(now) => {
                if previous
                    .as_ref()
                    .is_some_and(|old| same_process_identity(old, &now))
                {
                    return Ok(now);
                }
                previous = Some(now);
                last_error = Some(anyhow!("native process identity did not stabilize"));
            }
            Err(error) if error.downcast_ref::<TerminalProcess>().is_some() => {
                return Err(error);
            }
            Err(error) => {
                previous = None;
                last_error = Some(error);
            }
        }
        if attempt < 3 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    Err(last_error.context("native process observation produced no result")?)
}
fn missing_process(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
    })
}
fn observed_process_ended(
    pid: u32,
    start_time: u64,
    session: u32,
    cause: &anyhow::Error,
) -> Result<bool> {
    let check = |clock: ProcessClock| -> Result<bool> {
        ensure!(
            clock.start_time == start_time && clock.session == session,
            "native PID identity changed; refusing ownership"
        );
        Ok(clock.terminal())
    };
    // Retain a positive terminal observation and its birth identity. Re-reading
    // after a zombie is reaped can lose that proof in a transient /proc error.
    if let Some(terminal) = cause.downcast_ref::<TerminalProcess>() {
        return check(terminal.0);
    }
    match process_clock(pid) {
        Ok(clock) => check(clock),
        Err(error) if missing_process(&error) => Ok(true),
        Err(error) => Err(error.context("cannot establish native process terminal state")),
    }
}
fn validate_ssh_scope_binding(
    id: &str,
    scope: Option<&crate::ssh_scope::Scope>,
    boot: &str,
    namespace: u64,
    token: Option<&str>,
) -> Result<()> {
    match scope {
        Some(scope) => ensure!(
            id == SSH_SERVICE
                && crate::geo::valid_digest(&scope.token)
                && scope.boot == boot
                && scope.netns == namespace
                && scope.device != 0
                && scope.inode != 0
                && token.is_none_or(|token| token == scope.token),
            "management SSH scope does not match its owned process or launch intent"
        ),
        None => ensure!(
            id != SSH_SERVICE || token.is_some(),
            "management SSH process lacks its owned cgroup scope"
        ),
    }
    Ok(())
}
fn owned_process(p: &OwnedProcess) -> Result<bool> {
    validate_ssh_scope_binding(&p.id, p.ssh_scope.as_ref(), &p.boot, p.netns, None)?;
    match proc_identity(&p.id, p.pid) {
        Ok(now) => {
            if now.start_time != p.start_time
                || now.executable != p.executable
                || now.uid != p.uid
                || now.boot != p.boot
                || now.netns != p.netns
                || now.session != p.session
            {
                bail!("native {} PID identity changed; refusing ownership", p.id)
            }
            if let Some(scope) = &p.ssh_scope {
                ensure!(
                    crate::ssh_scope::contains(scope, p.pid)?,
                    "management SSH listener left its owned cgroup scope"
                );
            }
            Ok(true)
        }
        Err(error) => {
            if observed_process_ended(p.pid, p.start_time, p.session, &error)? {
                Ok(false)
            } else {
                Err(error)
            }
        }
    }
}
fn stop_one(p: &OwnedProcess) -> Result<()> {
    if !owned_process(p)? {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p.pid, 0) } as i32;
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) && !owned_process(p)? {
                return Ok(());
            }
            return Err(error.into());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if !owned_process(p)? {
            return Ok(());
        }
        for signal in [libc::SIGTERM, libc::SIGKILL] {
            if unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    file.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            } < 0
            {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(());
                }
                return Err(e.into());
            }
            let mut poll = libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 3000) } > 0 {
                return Ok(());
            }
        }
        bail!("{} did not stop within its deadline", p.id)
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!("native process control requires Linux pidfd")
    }
}

fn owned_session_members(p: &OwnedProcess) -> Result<Vec<OwnedProcess>> {
    owned_session_members_with(p, proc_identity)
}
fn owned_session_members_with<F>(p: &OwnedProcess, mut observe: F) -> Result<Vec<OwnedProcess>>
where
    F: FnMut(&str, u32) -> Result<OwnedProcess>,
{
    ensure!(
        p.boot == boot_id()? && p.netns == netns("self")?,
        "native private session belongs to another boot or namespace"
    );
    let mut children = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let observed = match process_clock(pid) {
            Ok(clock) => clock,
            Err(error) if missing_process(&error) => continue,
            Err(error) => {
                return Err(error.context("cannot classify native session membership"));
            }
        };
        if pid == p.pid {
            ensure!(
                observed.start_time == p.start_time && observed.session == p.session,
                "service session leader PID was reused"
            );
        }
        if observed.terminal() || observed.session != p.session {
            continue;
        }
        ensure!(
            observed.start_time >= p.start_time,
            "native session member predates its recorded supervisor"
        );
        let child = match observe(&p.id, pid) {
            Ok(child) => child,
            Err(error) => {
                if observed_process_ended(pid, observed.start_time, observed.session, &error)? {
                    continue;
                }
                return Err(error.context("cannot establish live native session member ownership"));
            }
        };
        ensure!(
            child.start_time == observed.start_time
                && child.session == observed.session
                && child.netns == p.netns
                && child.boot == p.boot,
            "native private-session member changed identity or namespace"
        );
        if pid == p.pid {
            ensure!(
                same_process_identity(p, &child),
                "native supervisor identity changed during cleanup"
            );
        }
        children.push(child);
        if children.len() > 64 {
            bail!("native service exceeded its supervised child bound")
        }
    }
    Ok(children)
}

fn stop_process(p: &OwnedProcess) -> Result<()> {
    validate_ssh_scope_binding(&p.id, p.ssh_scope.as_ref(), &p.boot, p.netns, None)?;
    if let Some(scope) = &p.ssh_scope {
        // Authenticated SSH children can create new sessions and change their
        // executable titles. The inode-bound cgroup remains their kernel-owned
        // lifetime boundary; never infer ownership from a process name.
        return crate::ssh_scope::kill_owned(scope);
    }
    if p.session != p.pid {
        bail!("service is not the leader of its owned session")
    }
    stop_one(p)?;
    // A worker can fork while an earlier inventory is being withdrawn. Require
    // an empty observed private session after bounded rediscovery; never report
    // success merely because the first captured list stopped. Every live member
    // still needs its own complete identity and pidfd before a signal is sent.
    for round in 0..=3 {
        let mut children = owned_session_members(p)?;
        if children.is_empty() {
            children = owned_session_members(p)?;
            if children.is_empty() {
                return Ok(());
            }
        }
        ensure!(
            round < 3,
            "native service session did not become empty within its shutdown bound"
        );
        for child in children.iter().rev() {
            stop_one(child)?;
        }
    }
    bail!("native service session cleanup exhausted its observation bound")
}

fn cleanup_startup(known: &OwnedProcess) -> Result<()> {
    let mut current = match proc_identity(&known.id, known.pid) {
        Ok(current) => {
            // A service may drop UID during startup. Its immutable process
            // identity and private session are the authority to withdraw it;
            // refresh the observed UID only after those properties agree.
            if current.start_time != known.start_time
                || current.executable != known.executable
                || current.boot != known.boot
                || current.netns != known.netns
                || current.session != known.session
            {
                bail!("startup process identity changed; refusing cleanup adoption")
            }
            current
        }
        Err(error) => {
            if !observed_process_ended(known.pid, known.start_time, known.session, &error)? {
                return Err(error);
            }
            known.clone()
        }
    };
    current.ssh_scope = known.ssh_scope.clone();
    stop_process(&current)
}

fn bounded_log<R: Read + Send + 'static>(mut input: R, mut file: File) {
    std::thread::spawn(move || -> std::io::Result<()> {
        let mut buffer = [0u8; 8192];
        let mut size = file.metadata()?.len();
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                return Ok(());
            }
            if size + n as u64 > 4 * 1024 * 1024 {
                file.set_len(0)?;
                size = 0;
            }
            file.write_all(&buffer[..n])?;
            size += n as u64;
        }
    });
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartIntent {
    token: String,
    boot: String,
    netns: u64,
    generation: String,
    service: Service,
    executable: PathBuf,
    launcher: PathBuf,
    expected_uid: u32,
    #[serde(default)]
    ssh_scope: Option<crate::ssh_scope::Scope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessBirth {
    pid: u32,
    start_time: u64,
    session: u32,
}

fn expected_service_uid(id: &str) -> u32 {
    match id {
        "chrony" => TIME_UID,
        "zebra" | "bgpd" | "ospfd" | "ospf6d" => ROUTING_UID,
        "prefix-delegation" => DHCP_UID,
        _ => 0,
    }
}

fn birth_path(journal: &Path, token: &str) -> Result<PathBuf> {
    ensure!(
        crate::geo::valid_digest(token),
        "invalid service birth token"
    );
    Ok(journal.join(format!("birth-{token}.bin")))
}

fn stat_start_time(data: &[u8]) -> Option<u64> {
    let end = data.iter().rposition(|b| *b == b')')?;
    let value = data
        .get(end + 2..)?
        .split(|b| b.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .nth(19)?;
    value.iter().try_fold(0u64, |n, b| {
        b.is_ascii_digit().then_some(())?;
        n.checked_mul(10)?.checked_add(u64::from(*b - b'0'))
    })
}

// This hook runs after fork, before exec. It uses only stack storage, pure byte
// parsing, and async-signal-safe system calls. The child cannot execute a native
// daemon until its exact birth identity is durably recorded in the already
// journaled private intent file. CLOEXEC closes this descriptor at exec.
fn write_birth_before_exec(fd: i32, token: &[u8; 32]) -> std::io::Result<()> {
    let error = || std::io::Error::from_raw_os_error(libc::EIO);
    let stat_fd = unsafe {
        libc::open(
            c"/proc/self/stat".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if stat_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut stat = [0u8; 4096];
    let count = loop {
        let n = unsafe { libc::read(stat_fd, stat.as_mut_ptr().cast(), stat.len()) };
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break n;
    };
    let read_error = if count < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        libc::close(stat_fd);
    }
    if let Some(error) = read_error {
        return Err(error);
    }
    let start_time = stat_start_time(&stat[..count as usize])
        .filter(|n| *n > 0)
        .ok_or_else(error)?;
    let pid = unsafe { libc::getpid() };
    let session = unsafe { libc::getsid(0) };
    if pid <= 0 || session != pid {
        return Err(error());
    }
    let mut record = [0u8; 64];
    record[..8].copy_from_slice(BIRTH_MAGIC);
    record[8..40].copy_from_slice(token);
    record[40..48].copy_from_slice(&(pid as u64).to_le_bytes());
    record[48..56].copy_from_slice(&start_time.to_le_bytes());
    record[56..64].copy_from_slice(&(session as u64).to_le_bytes());
    let mut offset = 0usize;
    while offset < record.len() {
        let n = unsafe {
            libc::pwrite(
                fd,
                record[offset..].as_ptr().cast(),
                record.len() - offset,
                offset as libc::off_t,
            )
        };
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if n <= 0 {
            return Err(if n < 0 {
                std::io::Error::last_os_error()
            } else {
                error()
            });
        }
        offset += n as usize;
    }
    if unsafe { libc::fsync(fd) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn read_birth(journal: &Path, intent: &StartIntent) -> Result<Option<ProcessBirth>> {
    let file = birth_path(journal, &intent.token)?;
    let metadata = fs::symlink_metadata(&file)?;
    ensure!(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.nlink() == 1
            && metadata.permissions().mode() & 0o077 == 0,
        "unsafe native service birth receipt"
    );
    let bytes = storage::read_bounded(&file, 64)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    ensure!(
        bytes.len() == 64
            && &bytes[..8] == BIRTH_MAGIC
            && hex::encode(&bytes[8..40]) == intent.token,
        "incomplete or mismatched native service birth receipt"
    );
    let pid = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let start_time = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
    let session = u64::from_le_bytes(bytes[56..64].try_into().unwrap());
    ensure!(
        pid > 0 && pid <= i32::MAX as u64 && session == pid && start_time > 0,
        "invalid native service birth identity"
    );
    Ok(Some(ProcessBirth {
        pid: pid as u32,
        start_time,
        session: session as u32,
    }))
}

fn validate_start_intent(intent: &StartIntent, state: &OwnedState, g: &Generation) -> Result<()> {
    validate_ssh_scope_binding(
        &intent.service.id,
        intent.ssh_scope.as_ref(),
        &intent.boot,
        intent.netns,
        Some(&intent.token),
    )?;
    ensure!(
        intent.boot == state.boot
            && intent.netns == state.netns
            && intent.generation == state.fingerprint
            && intent.generation == g.fingerprint
            && crate::geo::valid_digest(&intent.token)
            && g.plan.services.iter().any(|s| s == &intent.service)
            && intent.executable == fs::canonicalize(&intent.service.binary)?
            && intent.expected_uid == expected_service_uid(&intent.service.id),
        "service startup intent does not match the immutable generation and native arguments"
    );
    ensure!(
        intent
            .service
            .arguments
            .iter()
            .any(|a| a.starts_with(&format!("{}/", g.directory.display()))),
        "service startup lacks a generation-specific native argument"
    );
    Ok(())
}

fn cleanup_start_intent(journal: &Path, intent: &StartIntent) -> Result<()> {
    ensure!(
        intent.boot == boot_id()? && intent.netns == netns("self")?,
        "native service birth receipt belongs to another boot or namespace"
    );
    if intent.service.id == SSH_SERVICE {
        validate_ssh_scope_binding(
            SSH_SERVICE,
            intent.ssh_scope.as_ref(),
            &intent.boot,
            intent.netns,
            Some(&intent.token),
        )?;
        match &intent.ssh_scope {
            // A persisted inode-bound cgroup is already sufficient authority
            // to withdraw its children, including a child interrupted while
            // writing the separate birth receipt before exec.
            Some(scope) => return crate::ssh_scope::kill_owned(scope),
            None => {
                ensure!(
                    read_birth(journal, intent)?.is_none(),
                    "management SSH birth exists without a durable scope identity"
                );
                return crate::ssh_scope::remove_empty_intent(
                    &intent.token,
                    &intent.boot,
                    intent.netns,
                );
            }
        }
    }
    let Some(birth) = read_birth(journal, intent)? else {
        return Ok(());
    };
    cleanup_born_process(intent, birth)
}

fn cleanup_born_process(intent: &StartIntent, birth: ProcessBirth) -> Result<()> {
    ensure!(
        intent.boot == boot_id()? && intent.netns == netns("self")?,
        "native service birth belongs to another boot or namespace"
    );
    if intent.service.id == SSH_SERVICE {
        validate_ssh_scope_binding(
            SSH_SERVICE,
            intent.ssh_scope.as_ref(),
            &intent.boot,
            intent.netns,
            Some(&intent.token),
        )?;
        return crate::ssh_scope::kill_owned(
            intent
                .ssh_scope
                .as_ref()
                .context("management SSH birth lacks a durable scope")?,
        );
    }
    let known = OwnedProcess {
        id: intent.service.id.clone(),
        pid: birth.pid,
        start_time: birth.start_time,
        executable: intent.executable.clone(),
        uid: intent.expected_uid,
        boot: intent.boot.clone(),
        netns: intent.netns,
        session: birth.session,
        ssh_scope: None,
    };
    match proc_identity(&known.id, known.pid) {
        Ok(current) => {
            ensure!(
                current.start_time == known.start_time
                    && current.session == known.session
                    && current.boot == known.boot
                    && current.netns == known.netns
                    && (current.executable == intent.executable
                        || (current.executable == intent.launcher && current.uid == 0))
                    && (current.uid == 0 || current.uid == intent.expected_uid),
                "native service birth identity changed; refusing startup recovery"
            );
            stop_process(&current)
        }
        Err(_) => cleanup_startup(&known),
    }
}

fn start_service(
    s: &Service,
    g: &Generation,
    journal: &Path,
    pending: &mut Pending,
) -> Result<OwnedProcess> {
    executable(&s.binary)?;
    let executable = fs::canonicalize(&s.binary)?;
    let boot = boot_id()?;
    let namespace = netns("self")?;
    let token = rand::random::<[u8; 32]>();
    let mut intent = StartIntent {
        token: hex::encode(token),
        boot,
        netns: namespace,
        generation: g.fingerprint.clone(),
        service: s.clone(),
        executable: executable.clone(),
        launcher: fs::read_link("/proc/self/exe")?,
        expected_uid: expected_service_uid(&s.id),
        ssh_scope: None,
    };
    validate_start_intent(&intent, &pending.candidate, g)?;
    let birth_file = storage::private_file(&birth_path(journal, &intent.token)?, true)?;
    birth_file.sync_all()?;
    File::open(journal)?.sync_all()?;
    pending.starting = Some(intent.clone());
    storage::atomic_json(&journal.join("pending.json"), pending)?;
    let scope_entry = if s.id == SSH_SERVICE {
        let scope = crate::ssh_scope::create(&intent.token, &intent.boot, intent.netns)?;
        intent.ssh_scope = Some(scope.clone());
        pending.starting = Some(intent.clone());
        if let Err(error) = storage::atomic_json(&journal.join("pending.json"), pending) {
            let cleanup = crate::ssh_scope::kill_owned(&scope);
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup) => Err(anyhow!("SSH scope recording failed: {error}; owned scope cleanup incomplete: {cleanup}")),
            };
        }
        Some(crate::ssh_scope::entry(&scope)?)
    } else {
        None
    };
    let stdout = storage::private_file(
        &g.directory
            .join("logs")
            .join(format!("{}.stdout.log", s.id)),
        false,
    )?;
    let stderr = storage::private_file(
        &g.directory
            .join("logs")
            .join(format!("{}.stderr.log", s.id)),
        false,
    )?;
    let mut command = Command::new(&s.binary);
    command
        .args(&s.arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    #[cfg(unix)]
    unsafe {
        let birth_fd = birth_file.as_raw_fd();
        let scope_fd = scope_entry.as_ref().map(AsRawFd::as_raw_fd);
        command.pre_exec(move || {
            if libc::setsid() < 0 || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            let limit = libc::rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(fd) = scope_fd {
                crate::ssh_scope::enter_fd(fd)?;
            }
            write_birth_before_exec(birth_fd, &token)
        });
    }
    let mut child = command.spawn()?;
    let expected_uid = intent.expected_uid;
    let started = Instant::now();
    let mut captured_birth = None;
    let attempt = (|| -> Result<OwnedProcess> {
        let birth = read_birth(journal, &intent)?
            .context("native child did not journal its birth before exec")?;
        ensure!(
            birth.pid == child.id(),
            "native child birth PID does not match spawn"
        );
        captured_birth = Some(birth);
        // The pre-exec birth record is already durable. Keep the pending
        // generation linkage durable before waiting for sockets or UID changes.
        storage::atomic_json(&journal.join("pending.json"), pending)?;
        bounded_log(
            child.stdout.take().context("service stdout is missing")?,
            stdout,
        );
        bounded_log(
            child.stderr.take().context("service stderr is missing")?,
            stderr,
        );
        loop {
            if let Some(status) = child.try_wait()? {
                bail!(
                    "{} exited during startup ({status}); see its private service log",
                    s.id
                )
            }
            let ready = match s.id.as_str() {
                SSH_SERVICE => crate::ssh::listener_ready(child.id(), &g.ssh_listeners)?,
                "chrony" => g.directory.join("time/state/chrony.sock").exists(),
                "zebra" => g.directory.join("routing/state/zserv.api").exists(),
                "bgpd" | "ospfd" | "ospf6d" => g
                    .directory
                    .join(format!("routing/state/{}.vty", s.id))
                    .exists(),
                "conntrackd" => g.directory.join("conntrackd.sock").exists(),
                _ => started.elapsed() > Duration::from_millis(500),
            };
            if ready && started.elapsed() > Duration::from_millis(100) {
                if let Ok(mut p) = proc_identity(&s.id, child.id()) {
                    if p.executable == executable
                        && p.uid == expected_uid
                        && p.pid == birth.pid
                        && p.start_time == birth.start_time
                        && p.session == birth.session
                        && p.boot == intent.boot
                        && p.netns == intent.netns
                    {
                        if let Some(scope) = &intent.ssh_scope {
                            ensure!(
                                crate::ssh_scope::contains(scope, p.pid)?,
                                "management SSH listener did not enter its owned scope"
                            );
                        }
                        p.ssh_scope = intent.ssh_scope.clone();
                        return Ok(p);
                    }
                }
            }
            if started.elapsed() > Duration::from_secs(10) {
                bail!(
                    "{} did not establish its expected process identity/readiness within10 seconds",
                    s.id
                )
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    })();
    let identity = match attempt {
        Ok(identity) => identity,
        Err(error) => {
            let cleanup = match captured_birth {
                Some(birth) => cleanup_born_process(&intent, birth),
                None => cleanup_start_intent(journal, &intent),
            };
            // Cleanup errors must not turn a bounded startup failure into an
            // indefinite wait on a process whose identity could not be proven.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup) => Err(anyhow!(
                    "{error}; startup session cleanup incomplete: {cleanup}"
                )),
            };
        }
    };
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(identity)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberBinding {
    identity: LinkIdentity,
    master: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedState {
    version: u32,
    boot: String,
    netns: u64,
    root: PathBuf,
    fingerprint: String,
    #[serde(default)]
    ownership_token: Option<String>,
    config: AdvancedConfig,
    policy: Policy,
    links: Vec<LinkIdentity>,
    members: Vec<MemberBinding>,
    processes: Vec<OwnedProcess>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    version: u32,
    previous: Option<OwnedState>,
    candidate: OwnedState,
    phase: String,
    commands_completed: usize,
    #[serde(default)]
    command_intent: Option<CommandIntent>,
    #[serde(default)]
    starting: Option<StartIntent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CommandEffect {
    Create {
        name: String,
        device_kind: String,
        alias: String,
    },
    Bind {
        member: LinkIdentity,
        master: LinkIdentity,
    },
    OwnedUpdate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandIntent {
    index: usize,
    digest: String,
    effect: CommandEffect,
}

fn owned_alias(state: &OwnedState, name: &str) -> Result<String> {
    match &state.ownership_token {
        Some(token) => {
            ensure!(
                crate::geo::valid_digest(token),
                "invalid advanced ownership token"
            );
            Ok(format!("{INTENT_ALIAS}{token}:{name}"))
        }
        None => Ok(format!("{OWNED_ALIAS}{name}")),
    }
}

fn runtime_command(command: &NativeCommand, state: &OwnedState) -> Result<NativeCommand> {
    let mut result = command.clone();
    for name in expected_links(&state.config).keys() {
        let placeholder = format!("{OWNED_ALIAS}{name}");
        for argument in &mut result.arguments {
            if *argument == placeholder {
                *argument = owned_alias(state, name)?;
            }
        }
    }
    Ok(result)
}

fn prepare_command(
    index: usize,
    command: &NativeCommand,
    state: &OwnedState,
) -> Result<CommandIntent> {
    let args = &command.arguments;
    let effect = if command.binary == "/usr/sbin/ip"
        && args.get(0).is_some_and(|a| a == "link")
        && args.get(1).is_some_and(|a| a == "add")
    {
        ensure!(
            state.ownership_token.is_some(),
            "new interface intent requires a unique ownership token"
        );
        let name = args.get(2).context("missing owned create name")?;
        let device_kind = expected_links(&state.config)
            .get(name)
            .cloned()
            .context("unrecognized owned interface create")?;
        let alias = owned_alias(state, name)?;
        ensure!(
            args.get(3).is_some_and(|a| a == "alias")
                && args.get(4) == Some(&alias)
                && args.get(5).is_some_and(|a| a == "type")
                && args.get(6) == Some(&device_kind),
            "interface creation must atomically install its unique ownership alias"
        );
        ensure!(
            !links()?.contains_key(name),
            "interface appeared before its recorded creation"
        );
        CommandEffect::Create {
            name: name.clone(),
            device_kind,
            alias,
        }
    } else if command.binary == "/usr/sbin/ip"
        && args.len() == 6
        && args[0] == "link"
        && args[1] == "set"
        && args[2] == "dev"
        && args[4] == "master"
    {
        let observed = links()?;
        let (member, existing_master) = observed.get(&args[3]).context("VRF member is absent")?;
        let (master, _) = observed.get(&args[5]).context("owned VRF is absent")?;
        ensure!(
            existing_master.is_none()
                && master.kind == "vrf"
                && master.alias == owned_alias(state, &master.name)?
                && state.links.contains(master),
            "VRF binding intent cannot claim a foreign master or member"
        );
        CommandEffect::Bind {
            member: member.clone(),
            master: master.clone(),
        }
    } else {
        CommandEffect::OwnedUpdate
    };
    Ok(CommandIntent {
        index,
        digest: storage::digest(&serde_json::to_vec(command)?),
        effect,
    })
}

fn recover_command_effect(
    state: &mut OwnedState,
    intent: &CommandIntent,
    command: &NativeCommand,
    observed: &BTreeMap<String, (LinkIdentity, Option<String>)>,
) -> Result<()> {
    ensure!(
        intent.digest == storage::digest(&serde_json::to_vec(command)?),
        "advanced command intent differs from its typed generation"
    );
    match &intent.effect {
        CommandEffect::Create {
            name,
            device_kind,
            alias,
        } => {
            ensure!(
                state.ownership_token.is_some()
                    && expected_links(&state.config).get(name) == Some(device_kind)
                    && *alias == owned_alias(state, name)?
                    && command.binary == "/usr/sbin/ip"
                    && command.arguments.starts_with(&arg(&[
                        "link",
                        "add",
                        name,
                        "alias",
                        alias,
                        "type",
                        device_kind
                    ])),
                "invalid advanced creation intent"
            );
            if let Some((actual, _)) = observed.get(name) {
                ensure!(
                    actual.kind == *device_kind && actual.alias == *alias,
                    "interrupted creation name now belongs to an unrelated interface"
                );
                if let Some(previous) = state.links.iter().find(|l| l.name == *name) {
                    ensure!(
                        previous == actual,
                        "interrupted owned interface changed identity"
                    );
                } else {
                    state.links.push(actual.clone());
                }
            }
        }
        CommandEffect::Bind { member, master } => {
            ensure!(
                command.binary == "/usr/sbin/ip"
                    && command.arguments
                        == arg(&["link", "set", "dev", &member.name, "master", &master.name])
                    && state.config.vrfs.iter().any(|v| v.enabled
                        && v.name == master.name
                        && v.interfaces.contains(&member.name))
                    && master.kind == "vrf"
                    && master.alias == owned_alias(state, &master.name)?
                    && state.links.contains(master),
                "invalid advanced member intent"
            );
            if let Some((actual, bound)) = observed.get(&member.name) {
                ensure!(actual == member, "interrupted VRF member changed identity");
                if let Some(bound) = bound {
                    ensure!(
                        bound == &master.name
                            && observed.get(bound).is_some_and(|(id, _)| id == master),
                        "interrupted VRF binding now belongs to another owner"
                    );
                    if !state
                        .members
                        .iter()
                        .any(|m| m.identity == *member && m.master == master.name)
                    {
                        state.members.push(MemberBinding {
                            identity: member.clone(),
                            master: master.name.clone(),
                        });
                    }
                }
            }
        }
        CommandEffect::OwnedUpdate => {}
    }
    Ok(())
}
fn journal_dir() -> Result<PathBuf> {
    Ok(PathBuf::from(format!(
        "/run/aegis/advanced/net-{}",
        netns("self")?
    )))
}
fn pending_entry_present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Read-only health probe. Disabled desired services do not make an interrupted
/// startup disappear; recovery must still withdraw any recorded owned scope.
pub fn startup_recovery_pending() -> Result<bool> {
    let directory = journal_dir()?;
    for parent in [
        Path::new("/run/aegis"),
        Path::new("/run/aegis/advanced"),
        directory.as_path(),
    ] {
        match fs::symlink_metadata(parent) {
            Ok(metadata) => ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "unsafe advanced runtime journal directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
    pending_entry_present(&directory.join("pending.json"))
}

fn lock_journal() -> Result<(PathBuf, File)> {
    let dir = journal_dir()?;
    storage::private_dir(&dir)?;
    let file = storage::private_file(&dir.join("operation.lock"), false)?;
    file.try_lock_exclusive()
        .context("another advanced service operation is in progress")?;
    Ok((dir, file))
}
fn load_owned(dir: &Path, root: &Path) -> Result<Option<OwnedState>> {
    let file = dir.join("owned.json");
    if !file.exists() {
        return Ok(None);
    }
    let value: OwnedState =
        serde_json::from_slice(&storage::read_bounded(&file, storage::MAX_STATE)?)?;
    validate_state_receipt(&value, root, true)?;
    Ok(Some(value))
}

fn validate_state_receipt(value: &OwnedState, root: &Path, complete: bool) -> Result<Generation> {
    if value.version != 1
        || value.boot != boot_id()?
        || value.netns != netns("self")?
        || value.root != root
        || !crate::geo::valid_digest(&value.fingerprint)
        || value
            .ownership_token
            .as_ref()
            .is_some_and(|token| !crate::geo::valid_digest(token))
    {
        bail!("advanced ownership receipt does not match this boot,namespace or state root")
    }
    validate(&value.config, &value.policy)?;
    let expected = expected_links(&value.config);
    let mut seen = BTreeSet::new();
    for id in &value.links {
        if !seen.insert(&id.name)
            || expected.get(&id.name) != Some(&id.kind)
            || id.alias != owned_alias(&value, &id.name)?
        {
            bail!("invalid advanced interface ownership receipt")
        }
    }
    if complete && value.links.len() != expected.len() {
        bail!("committed advanced receipt omits configured interfaces")
    }
    let gen = generation(&value.config, &value.policy, root, true)?;
    if value.fingerprint != gen.fingerprint {
        bail!("applied advanced generation no longer matches its immutable secrets and policy")
    }
    let mut processes = BTreeSet::new();
    for process in &value.processes {
        validate_ssh_scope_binding(
            &process.id,
            process.ssh_scope.as_ref(),
            &process.boot,
            process.netns,
            None,
        )?;
        let service = gen
            .plan
            .services
            .iter()
            .find(|s| s.id == process.id)
            .context("unknown process in advanced receipt")?;
        if process.executable != fs::canonicalize(&service.binary)?
            || process.boot != value.boot
            || process.netns != value.netns
            || process.pid == 0
            || process.pid != process.session
            || process.start_time == 0
            || process.uid != expected_service_uid(&service.id)
            || !processes.insert(&process.id)
        {
            bail!("invalid advanced process receipt")
        }
    }
    if complete && value.processes.len() != gen.plan.services.len() {
        bail!("committed advanced receipt omits configured services")
    }
    let mut members = BTreeSet::new();
    for member in &value.members {
        if !value.config.vrfs.iter().any(|v| {
            v.enabled && v.name == member.master && v.interfaces.contains(&member.identity.name)
        }) || !members.insert(&member.identity.name)
        {
            bail!("invalid advanced VRF membership receipt")
        }
    }
    if complete
        && value.members.len()
            != value
                .config
                .vrfs
                .iter()
                .filter(|v| v.enabled)
                .map(|v| v.interfaces.len())
                .sum::<usize>()
    {
        bail!("committed advanced receipt omits configured VRF bindings")
    }
    Ok(gen)
}
fn candidate_state(
    c: &AdvancedConfig,
    p: &Policy,
    root: &Path,
    g: &Generation,
) -> Result<OwnedState> {
    Ok(OwnedState {
        version: 1,
        boot: boot_id()?,
        netns: netns("self")?,
        root: root.into(),
        fingerprint: g.fingerprint.clone(),
        ownership_token: Some(hex::encode(rand::random::<[u8; 32]>())),
        config: c.clone(),
        policy: p.clone(),
        links: vec![],
        members: vec![],
        processes: vec![],
    })
}

fn validate_ownership(old: &OwnedState) -> Result<bool> {
    let observed = links()?;
    let mut complete = true;
    for id in &old.links {
        match observed.get(&id.name) {
            Some((actual, _)) if actual == id => {}
            Some(_) => bail!("owned interface {} changed identity", id.name),
            None => complete = false,
        }
    }
    for member in &old.members {
        if let Some((actual, master)) = observed.get(&member.identity.name) {
            if actual != &member.identity {
                bail!("VRF member {} changed identity", member.identity.name)
            }
            if master.as_deref() != Some(&member.master) {
                if master.is_some() {
                    bail!(
                        "VRF member {} was moved by another owner",
                        member.identity.name
                    )
                }
                complete = false;
            }
        } else {
            complete = false;
        }
    }
    for p in &old.processes {
        let running = owned_process(p)?;
        complete &= running;
        if running && p.id == SSH_SERVICE {
            let dir = old
                .root
                .join("generations")
                .join(format!("g-{}", &old.fingerprint[..20]));
            let listeners = crate::ssh::compile(&old.policy, &dir)?
                .context("owned SSH service is no longer configured")?
                .listen_addresses;
            complete &= crate::ssh::listener_ready(p.pid, &listeners)?;
        }
    }
    Ok(complete)
}
fn conflicts(c: &AdvancedConfig, old: Option<&OwnedState>) -> Result<()> {
    let observed = links()?;
    for (name, _) in expected_links(c) {
        if let Some((actual, _)) = observed.get(&name) {
            if !old.is_some_and(|s| s.links.iter().any(|id| id == actual)) {
                bail!("managed interface name is already owned by another component: {name}")
            }
        }
    }
    for vrf in c.vrfs.iter().filter(|v| v.enabled) {
        for name in &vrf.interfaces {
            if let Some((id, Some(master))) = observed.get(name) {
                if !old.is_some_and(|s| {
                    s.members
                        .iter()
                        .any(|m| m.identity == *id && m.master == *master)
                }) {
                    bail!("VRF member {name} already has an unowned master")
                }
            }
        }
    }
    Ok(())
}
fn remove_state(state: &OwnedState) -> Result<()> {
    for p in state.processes.iter().rev() {
        stop_process(p)?;
    }
    let observed = links()?;
    for m in state.members.iter().rev() {
        if let Some((actual, master)) = observed.get(&m.identity.name) {
            if actual != &m.identity {
                bail!("refusing to detach a replaced VRF member")
            }
            if master.as_deref() == Some(&m.master) {
                checked(
                    "/usr/sbin/ip",
                    &arg(&["link", "set", "dev", &m.identity.name, "nomaster"]),
                )?;
            } else if master.is_some() {
                bail!("refusing to detach an unowned interface master")
            }
        }
    }
    for id in state.links.iter().rev() {
        if let Some((actual, _)) = links()?.get(&id.name) {
            if actual != id {
                bail!("refusing to remove a replaced advanced interface")
            }
            checked("/usr/sbin/ip", &arg(&["link", "delete", "dev", &id.name]))?;
        }
    }
    Ok(())
}

fn launch_generation(
    g: &Generation,
    state: &mut OwnedState,
    journal: &Path,
    pending: &mut Pending,
) -> Result<()> {
    for (index, command) in g.plan.commands.iter().enumerate() {
        let command = runtime_command(command, state)?;
        pending.candidate = state.clone();
        pending.command_intent = Some(prepare_command(index, &command, state)?);
        storage::atomic_json(&journal.join("pending.json"), pending)?;
        checked(&command.binary, &command.arguments)?;
        let observed = links()?;
        recover_command_effect(
            state,
            pending.command_intent.as_ref().unwrap(),
            &command,
            &observed,
        )?;
        state.links = expected_links(&state.config)
            .iter()
            .filter_map(|(name, kind)| {
                observed
                    .get(name)
                    .filter(|(id, _)| {
                        id.kind == *kind
                            && owned_alias(state, name).is_ok_and(|alias| id.alias == alias)
                    })
                    .map(|(id, _)| id.clone())
            })
            .collect();
        state.members = state
            .config
            .vrfs
            .iter()
            .filter(|v| v.enabled)
            .flat_map(|v| {
                v.interfaces.iter().filter_map(|name| {
                    observed
                        .get(name)
                        .filter(|(_, master)| master.as_deref() == Some(&v.name))
                        .map(|(identity, _)| MemberBinding {
                            identity: identity.clone(),
                            master: v.name.clone(),
                        })
                })
            })
            .collect();
        pending.candidate = state.clone();
        pending.commands_completed = index + 1;
        pending.command_intent = None;
        storage::atomic_json(&journal.join("pending.json"), pending)?;
    }
    if state.links.len() != expected_links(&state.config).len() {
        bail!("native interface readback did not prove all managed links")
    }
    for service in &g.plan.services {
        pending.candidate = state.clone();
        let process = start_service(service, g, journal, pending)?;
        state.processes.push(process);
        pending.candidate = state.clone();
        let started = pending
            .starting
            .take()
            .context("missing completed service startup intent")?;
        storage::atomic_json(&journal.join("pending.json"), pending)?;
        fs::remove_file(birth_path(journal, &started.token)?)?;
        File::open(journal)?.sync_all()?;
        if service.id == "conntrackd" {
            checked(
                "/usr/sbin/conntrackd",
                &vec![
                    "-C".into(),
                    path(&g.directory, "conntrackd.conf")?,
                    "-s".into(),
                    "runtime".into(),
                ],
            )?;
        }
    }
    if !validate_ownership(state)? {
        bail!("native service generation changed during startup")
    }
    Ok(())
}

/// Applies an owned topology/services transaction. Native nftables and tc are
/// separate transaction domains and remain coordinated by the caller.
pub fn apply(c: &AdvancedConfig, p: &Policy, root: &Path) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let g = generation(c, p, root, true)?;
    let (journal, _lock) = lock_journal()?;
    if journal.join("pending.json").exists() {
        bail!("an interrupted advanced transaction requires recover() before another apply")
    }
    let old = load_owned(&journal, root)?;
    if let Some(old) = &old {
        if validate_ownership(old)? && old.fingerprint == g.fingerprint {
            return Ok(());
        }
    }
    check_generation(c, p, &g)?;
    if g.plan.commands.is_empty() && g.plan.services.is_empty() && old.is_none() {
        return Ok(());
    }
    conflicts(c, old.as_ref())?;
    let mut candidate = candidate_state(c, p, root, &g)?;
    let mut pending = Pending {
        version: 1,
        previous: old.clone(),
        candidate: candidate.clone(),
        phase: "prepared".into(),
        commands_completed: 0,
        command_intent: None,
        starting: None,
    };
    storage::atomic_json(&journal.join("pending.json"), &pending)?;
    let result = (|| -> Result<()> {
        if let Some(previous) = &old {
            remove_state(previous)?;
        }
        pending.phase = "applying".into();
        storage::atomic_json(&journal.join("pending.json"), &pending)?;
        launch_generation(&g, &mut candidate, &journal, &mut pending)?;
        storage::atomic_json(&journal.join("owned.json"), &candidate)?;
        fs::remove_file(journal.join("pending.json"))?;
        Ok(())
    })();
    if let Err(error) = result {
        pending.candidate = candidate;
        pending.phase = "rolling_back".into();
        // A failed journal write must not skip withdrawal of processes whose
        // immutable identities are already held in memory. The prior durable
        // intent remains sufficient for another recovery attempt.
        let record_error = storage::atomic_json(&journal.join("pending.json"), &pending)
            .err()
            .map(|error| format!("; rollback recording failed: {error}"))
            .unwrap_or_default();
        match rollback_pending(&journal, &mut pending) {
            Ok(()) => {
                bail!("advanced apply failed; previous generation restored: {error}{record_error}")
            }
            Err(rollback) => {
                bail!("advanced apply failed: {error}; recovery incomplete: {rollback}")
            }
        }
    }
    Ok(())
}

fn rollback_pending(journal: &Path, pending: &mut Pending) -> Result<()> {
    if pending.command_intent.is_some() || pending.starting.is_some() {
        let g = generation(
            &pending.candidate.config,
            &pending.candidate.policy,
            &pending.candidate.root,
            true,
        )?;
        ensure!(
            g.fingerprint == pending.candidate.fingerprint,
            "interrupted generation changed identity"
        );
        if let Some(intent) = &pending.command_intent {
            ensure!(
                intent.index == pending.commands_completed,
                "interrupted command sequence is inconsistent"
            );
            let source = g
                .plan
                .commands
                .get(intent.index)
                .context("interrupted command is outside its typed plan")?;
            let command = runtime_command(source, &pending.candidate)?;
            recover_command_effect(&mut pending.candidate, intent, &command, &links()?)?;
        }
        if let Some(intent) = &pending.starting {
            validate_start_intent(intent, &pending.candidate, &g)?;
            cleanup_start_intent(journal, intent)?;
        }
        // Persist recovered identities before clearing an intent, so another
        // controller crash repeats only identity-bound, idempotent withdrawal.
        // The durable pre-mutation intent already proves these identities.
        // Even if the supplemental snapshot cannot be written, withdraw the
        // proven in-memory resources before reporting a recovery error.
        let _ = storage::atomic_json(&journal.join("pending.json"), pending);
    }
    remove_state(&pending.candidate)?;
    if let Some(intent) = pending.starting.take() {
        // Keep the birth file until the clearing write is durable. An orphan
        // after that boundary contains no active native process.
        pending.command_intent = None;
        if storage::atomic_json(&journal.join("pending.json"), pending).is_ok() {
            fs::remove_file(birth_path(journal, &intent.token)?)?;
        }
    }
    pending.command_intent = None;
    if let Some(previous) = pending.previous.clone() {
        remove_state(&previous)?;
        let g = generation(&previous.config, &previous.policy, &previous.root, true)?;
        check_generation(&previous.config, &previous.policy, &g)?;
        let mut restored = candidate_state(&previous.config, &previous.policy, &previous.root, &g)?;
        pending.candidate = restored.clone();
        pending.phase = "restoring_previous".into();
        pending.commands_completed = 0;
        storage::atomic_json(&journal.join("pending.json"), pending)?;
        let restoring = (|| -> Result<()> {
            launch_generation(&g, &mut restored, journal, pending)?;
            storage::atomic_json(&journal.join("owned.json"), &restored)
        })();
        if let Err(error) = restoring {
            pending.candidate = restored.clone();
            let _ = storage::atomic_json(&journal.join("pending.json"), pending);
            let cleanup = remove_state(&restored);
            return match cleanup {
                Ok(()) => Err(anyhow!("previous generation restart failed and its captured resources were withdrawn: {error}")),
                Err(cleanup) => Err(anyhow!("previous generation restart failed: {error}; captured-resource cleanup incomplete: {cleanup}")),
            };
        }
    } else if journal.join("owned.json").exists() {
        fs::remove_file(journal.join("owned.json"))?;
    }
    fs::remove_file(journal.join("pending.json"))?;
    Ok(())
}

/// Recovery uses the recorded boot, namespace, process start times and link
/// identities; it will not kill a reused PID or delete an unproven interface.
pub fn recover(root: &Path) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let (journal, _lock) = lock_journal()?;
    recover_locked(root, &journal)
}

fn recover_locked(root: &Path, journal: &Path) -> Result<()> {
    let file = journal.join("pending.json");
    if !file.exists() {
        return Ok(());
    }
    let mut pending: Pending =
        serde_json::from_slice(&storage::read_bounded(&file, storage::MAX_STATE)?)?;
    if pending.version != 1
        || pending.candidate.root != root
        || pending.candidate.boot != boot_id()?
        || pending.candidate.netns != netns("self")?
    {
        bail!("interrupted operation does not belong to this runtime")
    }
    let generation = validate_state_receipt(&pending.candidate, root, false)?;
    if let Some(previous) = &pending.previous {
        validate_state_receipt(previous, root, true)?;
    }
    ensure!(
        matches!(
            pending.phase.as_str(),
            "prepared" | "applying" | "rolling_back" | "restoring_previous" | "stopping"
        ) && pending.commands_completed <= generation.plan.commands.len(),
        "invalid interrupted advanced transaction phase or command count"
    );
    rollback_pending(journal, &mut pending)
}

/// Withdraws only this runtime's proven processes, VRF bindings and virtual
/// interfaces before a physical network topology transaction. No empty service
/// generation is created. An interrupted stop is completed by recover().
pub fn stop_owned(root: &Path) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let (journal, _lock) = lock_journal()?;
    recover_locked(root, &journal)?;
    let Some(old) = load_owned(&journal, root)? else {
        return Ok(());
    };
    validate_ownership(&old)?;
    let pending = Pending {
        version: 1,
        previous: None,
        candidate: old.clone(),
        phase: "stopping".into(),
        commands_completed: 0,
        command_intent: None,
        starting: None,
    };
    storage::atomic_json(&journal.join("pending.json"), &pending)?;
    remove_state(&old)?;
    fs::remove_file(journal.join("owned.json"))?;
    fs::remove_file(journal.join("pending.json"))?;
    Ok(())
}

/// Fixed keepalived transitions, with no caller-supplied program or script.
/// Only an active or in-flight AEGIS generation and its identity-checked
/// conntrackd process may receive the transition operations.
pub fn ha_transition(config: &Path, state: &str) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let operations: &[&str] = match state {
        "master" => &["-c", "-f", "-R", "-B"],
        "backup" => &["-t", "-n"],
        "fault" => &["-t"],
        _ => bail!("unknown HA transition"),
    };
    let journal = journal_dir()?;
    let mut candidates = Vec::new();
    let pending = journal.join("pending.json");
    if pending.exists() {
        let value: Pending =
            serde_json::from_slice(&storage::read_bounded(&pending, storage::MAX_STATE)?)?;
        candidates.push(value.candidate);
        if let Some(old) = value.previous {
            candidates.push(old);
        }
    }
    let owned = journal.join("owned.json");
    if owned.exists() {
        candidates.push(serde_json::from_slice::<OwnedState>(
            &storage::read_bounded(&owned, storage::MAX_STATE)?,
        )?);
    }
    for candidate in candidates {
        if !crate::geo::valid_digest(&candidate.fingerprint)
            || candidate.boot != boot_id()?
            || candidate.netns != netns("self")?
            || !candidate.config.ha.enabled
            || !candidate.config.ha.state_sync
        {
            continue;
        }
        let dir = candidate
            .root
            .join("generations")
            .join(format!("g-{}", &candidate.fingerprint[..20]));
        if config != dir.join("conntrackd.conf") {
            continue;
        }
        let manifest: GenerationManifest = serde_json::from_slice(&storage::read_bounded(
            &dir.join("manifest.json"),
            1024 * 1024,
        )?)?;
        if manifest.fingerprint != candidate.fingerprint
            || manifest.files.get("conntrackd.conf")
                != Some(&storage::digest(&storage::read_bounded(
                    config,
                    1024 * 1024,
                )?))
        {
            bail!("HA transition configuration integrity check failed")
        }
        let process = candidate
            .processes
            .iter()
            .find(|p| p.id == "conntrackd")
            .context("owned conntrack synchronization process is not ready")?;
        if !owned_process(process)? {
            bail!("owned conntrack synchronization process has exited")
        }
        for operation in operations {
            checked(
                "/usr/sbin/conntrackd",
                &vec![
                    "-C".into(),
                    path(&dir, "conntrackd.conf")?,
                    (*operation).into(),
                ],
            )?;
        }
        return Ok(());
    }
    bail!("HA transition is not associated with an owned AEGIS generation")
}

pub fn status(c: &AdvancedConfig, p: &Policy, root: &Path, live: bool) -> Result<Value> {
    validate(c, p)?;
    let plan = compile(c, p, &root.join("preview"))?;
    if !live {
        return Ok(
            json!({"configuration":c,"live":false,"configured_capabilities":plan.capabilities,"services":plan.services.iter().map(|s|json!({"id":s.id,"installed":Path::new(&s.binary).is_file(),"state":"not_observed"})).collect::<Vec<_>>(),"native_qualified":false}),
        );
    }
    crate::maintenance::require_appliance()?;
    let journal = journal_dir()?;
    let old = load_owned(&journal, root)?;
    let ssh_listeners = crate::ssh::compile(p, &root.join("preview"))?
        .map(|ssh| ssh.listen_addresses)
        .unwrap_or_default();
    let states:Vec<_>=plan.services.iter().map(|s|{
        let identity=old.as_ref().and_then(|o|o.processes.iter().find(|p|p.id==s.id));
        let state=match identity {None=>"not_applied",Some(p)=>match owned_process(p){
            Ok(true) if s.id == SSH_SERVICE => match crate::ssh::listener_ready(p.pid, &ssh_listeners) {
                Ok(true) => "running", Ok(false) => "not_listening", Err(_) => "ownership_conflict"
            },
            Ok(true)=>"running",Ok(false)=>"exited",Err(_)=>"ownership_conflict"
        }};
        json!({"id":s.id,"installed":Path::new(&s.binary).is_file(),"state":state,"pid":identity.map(|p|p.pid)})
    }).collect();
    let observed = links()?;
    let topology:Vec<_>=expected_links(c).iter().map(|(name,kind)|json!({"name":name,"kind":kind,"present":observed.contains_key(name),"owned":old.as_ref().is_some_and(|o|o.links.iter().any(|id|observed.get(name).is_some_and(|(now,_)|now==id)))})).collect();
    let mut result = json!({"configuration":c,"live":true,"services":states,"interfaces":topology,"configured_capabilities":plan.capabilities,"applied_fingerprint":old.as_ref().map(|o|&o.fingerprint),"interrupted_transaction":journal.join("pending.json").exists(),"native_qualified":false,"ha_scope":"VRRP with conntrack FTFW cache commit on promotion; split-brain fencing and peer traffic continuity require separate qualification"});
    if c.time.enabled {
        if let Some(old) = &old {
            let dir = root
                .join("generations")
                .join(format!("g-{}", &old.fingerprint[..20]));
            let args = vec![
                "-c".into(),
                "-h".into(),
                path(&dir, "time/state/chrony.sock")?,
                "tracking".into(),
            ];
            if let Ok(output) = native("/usr/bin/chronyc", &args, 3) {
                if output.success {
                    result["time_tracking_csv"] =
                        json!(String::from_utf8_lossy(&output.stdout).trim());
                }
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_health_probe_does_not_ignore_malformed_or_dangling_entries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pending.json");
        assert!(!pending_entry_present(&path).unwrap());
        fs::write(&path, "not a transaction").unwrap();
        assert!(pending_entry_present(&path).unwrap());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("absent-target", &path).unwrap();
        assert!(pending_entry_present(&path).unwrap());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(pending_entry_present(&path).unwrap());
    }
    #[test]
    fn ha_notification_path_rejects_unsafe_owners_permissions_and_symlink_targets() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let executable = bin.join("aegis");
        fs::write(&executable, "fixture-only executable metadata\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let owner = unsafe { libc::geteuid() };
        verify_secure_executable_tree(&executable, root, owner).unwrap();
        assert!(verify_secure_executable_tree(&executable, root, owner.wrapping_add(1)).is_err());
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(verify_secure_executable_tree(&executable, root, owner).is_err());
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify_secure_executable_tree(&executable, root, owner).is_err());
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let alias = root.join("notify");
        std::os::unix::fs::symlink("bin/aegis", &alias).unwrap();
        verify_secure_executable_tree(&alias, root, owner).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify_secure_executable_tree(&alias, root, owner).is_err());
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink("/bin/sh", &alias).unwrap();
        assert!(verify_secure_executable_tree(&alias, root, owner).is_err());
        assert!(disabled_ha_hook_diagnostic(
            "Unsafe permissions found for script '/usr/bin/aegis' - disabling."
        ));
        assert!(disabled_ha_hook_diagnostic("Disabling notify script"));
        assert!(!disabled_ha_hook_diagnostic(
            "Starting Keepalived; configuration accepted"
        ));
    }

    #[test]
    fn ssh_scope_receipt_cannot_authorize_another_service_or_launch() {
        let scope = crate::ssh_scope::Scope {
            token: "b".repeat(64),
            boot: "test-boot".into(),
            netns: 42,
            device: 1,
            inode: 2,
        };
        validate_ssh_scope_binding(
            SSH_SERVICE,
            Some(&scope),
            "test-boot",
            42,
            Some(&scope.token),
        )
        .unwrap();
        assert!(
            validate_ssh_scope_binding("conntrackd", Some(&scope), "test-boot", 42, None).is_err()
        );
        assert!(
            validate_ssh_scope_binding(SSH_SERVICE, Some(&scope), "another-boot", 42, None)
                .is_err()
        );
        assert!(
            validate_ssh_scope_binding(SSH_SERVICE, Some(&scope), "test-boot", 43, None).is_err()
        );
        assert!(validate_ssh_scope_binding(
            SSH_SERVICE,
            Some(&scope),
            "test-boot",
            42,
            Some(&"c".repeat(64))
        )
        .is_err());
        assert!(validate_ssh_scope_binding(SSH_SERVICE, None, "test-boot", 42, None).is_err());
        validate_ssh_scope_binding(SSH_SERVICE, None, "test-boot", 42, Some(&scope.token)).unwrap();
        validate_ssh_scope_binding("conntrackd", None, "test-boot", 42, None).unwrap();
    }

    #[test]
    fn defaults_do_not_start_services() {
        let p = Policy::example();
        let plan = compile(
            &AdvancedConfig::default(),
            &p,
            Path::new("/tmp/aegis-advanced"),
        )
        .unwrap();
        assert!(plan.commands.is_empty() && plan.services.is_empty());
    }
    #[test]
    fn time_authentication_and_injection_are_checked() {
        let p = Policy::example();
        let mut c = AdvancedConfig::default();
        c.time.enabled = true;
        c.time.servers.push(TimeServer {
            host: "time.example".into(),
            nts: true,
            use_custom_trust: false,
        });
        assert!(validate(&c, &p).is_ok());
        c.time.servers[0].nts = false;
        assert!(validate(&c, &p).is_err());
        c.time.servers[0].nts = true;
        c.time.servers[0].host = "server\nallow all".into();
        assert!(validate(&c, &p).is_err());
    }
    #[test]
    fn relay_must_not_conflict_with_server() {
        let p = Policy::example();
        let mut c = AdvancedConfig::default();
        c.dhcp_relay.push(DhcpRelay {
            interface: "lan0".into(),
            server_interface: "wan0".into(),
            local_address: "192.168.50.1".into(),
            servers: vec!["10.0.0.2".into()],
            enabled: true,
        });
        assert!(validate(&c, &p).is_err());
        let mut p = p;
        p.dhcp.clear();
        assert!(validate(&c, &p).is_ok());
    }
    #[test]
    fn bgp_has_explicit_default_deny_prefix_policies() {
        let p = Policy::example();
        let mut c = AdvancedConfig::default();
        c.routing.enabled = true;
        c.routing.router_id = "192.0.2.1".into();
        c.routing.local_as = 65001;
        c.routing.bgp.push(BgpPeer {
            address: "192.0.2.2".into(),
            remote_as: 65002,
            import_prefixes: vec![],
            export_prefixes: vec![],
            maximum_prefix: 10,
            multihop: 0,
        });
        let f = compile(&c, &p, Path::new("/tmp/aegis-advanced"))
            .unwrap()
            .files["frr.conf"]
            .clone();
        assert!(f.contains("prefix-list p0_in seq 100000 deny"));
        assert!(f.contains("maximum-prefix 10"));
    }
    #[test]
    fn vrf_cannot_move_management() {
        let p = Policy::example();
        let mut c = AdvancedConfig::default();
        c.vrfs.push(Vrf {
            name: "tenant".into(),
            table: 10001,
            interfaces: vec!["lan0".into()],
            enabled: true,
        });
        assert!(validate(&c, &p).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn startup_cleanup_withdraws_workers_after_leader_exit() {
        use std::io::BufRead;
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "sleep 30 & echo $!; sleep 0.2; exit 1"])
            .stdout(Stdio::piped());
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut leader = command.spawn().unwrap();
        let known = proc_identity("test-startup", leader.id()).unwrap();
        let mut line = String::new();
        std::io::BufReader::new(leader.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let worker_pid = line.trim().parse::<u32>().unwrap();
        let worker = proc_identity("test-startup", worker_pid).unwrap();
        assert_eq!(worker.session, known.session);
        leader.wait().unwrap();
        cleanup_startup(&known).unwrap();
        assert!(!owned_process(&worker).unwrap());
    }

    #[cfg(target_os = "linux")]
    struct TestSessionChild {
        child: std::process::Child,
        identity: OwnedProcess,
    }
    #[cfg(target_os = "linux")]
    impl Drop for TestSessionChild {
        fn drop(&mut self) {
            let _ = stop_process(&self.identity);
            if matches!(self.child.try_wait(), Ok(None)) {
                // This directly owned Child remains unreaped, so its PID has
                // not been released for reuse by another process.
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
    #[cfg(target_os = "linux")]
    fn test_session_child(mut command: Command) -> TestSessionChild {
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let identity = match proc_identity("process-boundary-fixture", child.id()) {
            Ok(identity) => identity,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("cannot identify direct test child: {error:#}");
            }
        };
        TestSessionChild { child, identity }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn process_clock_distinguishes_terminal_from_malformed_observations() {
        let stat = fs::read_to_string("/proc/self/stat").unwrap();
        let (head, tail) = stat.rsplit_once(") ").unwrap();
        let mut fields: Vec<_> = tail.split_whitespace().collect();
        for (state, expected) in [("Z", ProcessState::Zombie), ("X", ProcessState::Dead)] {
            fields[0] = state;
            let changed = format!("{head}) {}", fields.join(" "));
            let clock = parse_process_clock(changed.as_bytes()).unwrap();
            assert_eq!(clock.state, expected);
            assert!(clock.terminal());
        }
        fields[0] = "?";
        let changed = format!("{head}) {}", fields.join(" "));
        assert!(parse_process_clock(changed.as_bytes()).is_err());
        assert!(parse_process_clock(b"123 (incomplete) Z 0").is_err());
        assert!(parse_process_clock(b"invalid\xff").is_err());
        let mut opaque_comm = b"123 (opaque\xff) ".to_vec();
        fields[0] = "S";
        opaque_comm.extend_from_slice(fields.join(" ").as_bytes());
        assert_eq!(
            parse_process_clock(&opaque_comm).unwrap().state,
            ProcessState::Live
        );
        assert!(!missing_process(&anyhow!(
            "unclassified native observation"
        )));
        assert!(!missing_process(
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()
        ));
    }

    #[test]
    fn process_uid_requires_one_complete_ascii_record_without_decoding_name() {
        assert_eq!(
            process_effective_uid(b"Name:\topaque\xff\nUid:\t1\t2\t3\t4\n").unwrap(),
            2
        );
        for malformed in [
            &b"Name:\tfixture\n"[..],
            &b"Uid:\t1 2 3\n"[..],
            &b"Uid:\t1 2 3 4 5\n"[..],
            &b"Uid:\t1 2 3 4\nUid:\t1 2 3 4\n"[..],
            &b"Uid:\t1 +2 3 4\n"[..],
            &b"Uid:\t1 4294967296 3 4\n"[..],
            &b"Uid:\t1 \xff 3 4\n"[..],
        ] {
            assert!(process_effective_uid(malformed).is_err());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn coherent_identity_accepts_real_opaque_comm_without_weakening_birth_checks() {
        use std::io::BufRead;
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-ec",
                r#"printf 'opaque\377\n' > /proc/self/comm; printf 'READY\n'; while read -r line; do :; done"#,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut owned = test_session_child(command);
        let mut ready = String::new();
        std::io::BufReader::new(owned.child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "READY\n");
        for name in ["stat", "status"] {
            let bytes = fs::read(format!("/proc/{}/{name}", owned.identity.pid)).unwrap();
            assert!(bytes.windows(7).any(|bytes| bytes == b"opaque\xff"));
            assert!(std::str::from_utf8(&bytes).is_err());
        }
        let current = proc_identity(&owned.identity.id, owned.identity.pid).unwrap();
        assert!(same_process_identity(&owned.identity, &current));
        assert_eq!(current.uid, unsafe { libc::geteuid() });
        assert!(owned_process(&owned.identity).unwrap());
        let mut changed = owned.identity.clone();
        changed.start_time += 1;
        assert!(owned_process(&changed).is_err());
        stop_process(&owned.identity).unwrap();
        owned.child.wait().unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn terminal_process_identity_survives_zombie_reaping_without_hiding_errors() {
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        let mut owned = test_session_child(command);
        let known = owned.identity.clone();
        for error in [
            anyhow!("malformed identity observation"),
            std::io::Error::from(std::io::ErrorKind::PermissionDenied).into(),
        ] {
            assert!(
                !observed_process_ended(known.pid, known.start_time, known.session, &error,)
                    .unwrap()
            );
        }
        assert!(owned_process(&known).unwrap());
        owned.child.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe {
                    libc::waitid(
                        libc::P_PID,
                        known.pid,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                    )
                },
                0
            );
            if unsafe { info.si_pid() } == known.pid as i32 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "test child did not become terminal"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        let terminal = proc_identity(&known.id, known.pid).unwrap_err();
        let proof = terminal.downcast_ref::<TerminalProcess>().unwrap();
        assert_eq!(proof.0.start_time, known.start_time);
        assert_eq!(proof.0.session, known.session);
        assert!(proof.0.terminal());
        assert!(!owned_process(&known).unwrap());
        let mut wrong = known.clone();
        wrong.start_time += 1;
        assert!(owned_process(&wrong).is_err());
        owned.child.wait().unwrap();
        // The positive terminal proof remains usable after /proc/PID is gone.
        assert!(
            observed_process_ended(known.pid, known.start_time, known.session, &terminal,).unwrap()
        );
        assert!(
            observed_process_ended(known.pid, known.start_time + 1, known.session, &terminal,)
                .is_err()
        );
        assert!(!owned_process(&known).unwrap());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn session_cleanup_rediscovers_forked_workers_and_refuses_uncertain_members() {
        use std::io::BufRead;
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("worker.sh");
        let ready = directory.path().join("ready");
        let forked = directory.path().join("forked");
        fs::write(
            &script,
            "trap 'sleep 30 & printf \"%s\\n\" \"$!\" > \"$2\"; exit 0' TERM\nprintf ready > \"$1\"\nwhile :; do sleep 1; done\n",
        )
        .unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "/bin/sh \"$1\" \"$2\" \"$3\" & printf '%s\\n' \"$!\"; wait",
                "aegis-cleanup-supervisor",
            ])
            .arg(&script)
            .arg(&ready)
            .arg(&forked)
            .stdout(Stdio::piped());
        let mut supervisor = test_session_child(command);
        let mut line = String::new();
        std::io::BufReader::new(supervisor.child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let worker_pid: u32 = line.trim().parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.exists() {
            assert!(
                Instant::now() < deadline,
                "worker did not install its TERM handler"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        let worker = proc_identity("fork-during-withdrawal", worker_pid).unwrap();
        assert_eq!(worker.session, supervisor.identity.session);
        assert!(owned_session_members_with(&supervisor.identity, |id, pid| {
            if pid == worker_pid {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            proc_identity(id, pid)
        })
        .is_err());
        assert!(owned_process(&worker).unwrap());
        let mut foreign_command = Command::new("/bin/sleep");
        foreign_command.arg("30");
        let foreign = test_session_child(foreign_command);
        supervisor.child.kill().unwrap();
        supervisor.child.wait().unwrap();
        stop_process(&supervisor.identity).unwrap();
        assert!(fs::read_to_string(&forked)
            .unwrap()
            .trim()
            .parse::<u32>()
            .is_ok());
        assert!(owned_session_members(&supervisor.identity)
            .unwrap()
            .is_empty());
        assert!(owned_process(&foreign.identity).unwrap());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn startup_cleanup_refreshes_uid_only_after_immutable_identity_proof() {
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let mut known = proc_identity("test-uid", child.id()).unwrap();
        known.uid = u32::MAX;
        let mut wrong = known.clone();
        wrong.start_time += 1;
        assert!(cleanup_startup(&wrong).is_err());
        assert!(child.try_wait().unwrap().is_none());
        cleanup_startup(&known).unwrap();
        child.wait().unwrap();
    }

    fn test_state(config: AdvancedConfig) -> OwnedState {
        OwnedState {
            version: 1,
            boot: boot_id().unwrap(),
            netns: netns("self").unwrap(),
            root: "/tmp/aegis-test-runtime".into(),
            fingerprint: "a".repeat(64),
            ownership_token: Some("b".repeat(64)),
            config,
            policy: Policy::example(),
            links: vec![],
            members: vec![],
            processes: vec![],
        }
    }

    #[test]
    fn interrupted_create_recovers_only_its_atomic_unique_alias() {
        let mut config = AdvancedConfig::default();
        config.vrfs.push(Vrf {
            name: "tenant".into(),
            table: 10001,
            interfaces: vec!["wan0".into()],
            enabled: true,
        });
        let mut state = test_state(config);
        let plan = compile(
            &state.config,
            &state.policy,
            Path::new("/tmp/aegis-test-generation"),
        )
        .unwrap();
        let command = runtime_command(&plan.commands[0], &state).unwrap();
        let alias = owned_alias(&state, "tenant").unwrap();
        assert_eq!(command.arguments[3], "alias");
        assert_eq!(command.arguments[4], alias);
        let intent = CommandIntent {
            index: 0,
            digest: storage::digest(&serde_json::to_vec(&command).unwrap()),
            effect: CommandEffect::Create {
                name: "tenant".into(),
                device_kind: "vrf".into(),
                alias: alias.clone(),
            },
        };
        let identity = LinkIdentity {
            name: "tenant".into(),
            index: 71,
            kind: "vrf".into(),
            alias,
            address: "00:00:00:00:00:00".into(),
        };
        let mut observed = BTreeMap::new();
        observed.insert("tenant".into(), (identity.clone(), None));
        let mut foreign = state.clone();
        observed.get_mut("tenant").unwrap().0.alias = format!("{OWNED_ALIAS}tenant");
        assert!(recover_command_effect(&mut foreign, &intent, &command, &observed).is_err());
        assert!(foreign.links.is_empty());
        observed.get_mut("tenant").unwrap().0 = identity.clone();
        recover_command_effect(&mut state, &intent, &command, &observed).unwrap();
        assert_eq!(state.links, vec![identity]);
        observed.get_mut("tenant").unwrap().0.index += 1;
        assert!(recover_command_effect(&mut state, &intent, &command, &observed).is_err());
    }

    #[test]
    fn interrupted_vrf_binding_requires_both_original_identities() {
        let mut config = AdvancedConfig::default();
        config.vrfs.push(Vrf {
            name: "tenant".into(),
            table: 10001,
            interfaces: vec!["wan0".into()],
            enabled: true,
        });
        let mut state = test_state(config);
        let master = LinkIdentity {
            name: "tenant".into(),
            index: 71,
            kind: "vrf".into(),
            alias: owned_alias(&state, "tenant").unwrap(),
            address: String::new(),
        };
        let member = LinkIdentity {
            name: "wan0".into(),
            index: 12,
            kind: "veth".into(),
            alias: String::new(),
            address: "02:00:00:00:00:12".into(),
        };
        state.links.push(master.clone());
        let command = cmd(arg(&["link", "set", "dev", "wan0", "master", "tenant"]));
        let intent = CommandIntent {
            index: 2,
            digest: storage::digest(&serde_json::to_vec(&command).unwrap()),
            effect: CommandEffect::Bind {
                member: member.clone(),
                master: master.clone(),
            },
        };
        let mut observed = BTreeMap::from([
            ("tenant".into(), (master, None)),
            ("wan0".into(), (member.clone(), Some("foreign-vrf".into()))),
        ]);
        assert!(recover_command_effect(&mut state, &intent, &command, &observed).is_err());
        assert!(state.members.is_empty());
        observed.get_mut("wan0").unwrap().1 = Some("tenant".into());
        recover_command_effect(&mut state, &intent, &command, &observed).unwrap();
        assert_eq!(state.members[0].identity, member);
        observed.get_mut("tenant").unwrap().0.index += 1;
        assert!(recover_command_effect(&mut state, &intent, &command, &observed).is_err());
    }

    fn test_start_intent(binary: &str) -> StartIntent {
        StartIntent {
            token: hex::encode(rand::random::<[u8; 32]>()),
            boot: boot_id().unwrap(),
            netns: netns("self").unwrap(),
            generation: "a".repeat(64),
            service: Service {
                id: "test-birth".into(),
                binary: binary.into(),
                arguments: vec!["30".into()],
                check: vec![],
            },
            executable: fs::canonicalize(binary).unwrap(),
            launcher: fs::read_link("/proc/self/exe").unwrap(),
            expected_uid: unsafe { libc::geteuid() },
            ssh_scope: None,
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn pre_exec_birth_survives_parent_forgetting_child_and_rejects_identity_changes() {
        let directory = tempfile::tempdir().unwrap();
        let intent = test_start_intent("/bin/sleep");
        let path = birth_path(directory.path(), &intent.token).unwrap();
        let file = storage::private_file(&path, true).unwrap();
        let fd = file.as_raw_fd();
        let token: [u8; 32] = hex::decode(&intent.token).unwrap().try_into().unwrap();
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                write_birth_before_exec(fd, &token)
            });
        }
        let mut child = command.spawn().unwrap();
        let birth = read_birth(directory.path(), &intent).unwrap().unwrap();
        assert_eq!(birth.pid, child.id());
        assert_eq!(birth.session, child.id());
        assert_eq!(
            birth.start_time,
            process_clock(child.id()).unwrap().start_time
        );
        let original = fs::read(&path).unwrap();
        let mut replaced = original.clone();
        replaced[48..56].copy_from_slice(&(birth.start_time + 1).to_le_bytes());
        fs::write(&path, &replaced).unwrap();
        assert!(cleanup_start_intent(directory.path(), &intent).is_err());
        assert!(child.try_wait().unwrap().is_none());
        fs::write(&path, original).unwrap();
        // Recovery reads its PID/session from the durable child-written receipt,
        // not a parent-side capture or a scan/adoption of similarly named tasks.
        cleanup_start_intent(directory.path(), &intent).unwrap();
        child.wait().unwrap();
        cleanup_start_intent(directory.path(), &intent).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn failed_birth_journal_write_prevents_native_exec() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("readonly-birth");
        fs::write(&path, []).unwrap();
        let file = File::open(&path).unwrap();
        let fd = file.as_raw_fd();
        let marker = directory.path().join("must-not-exist");
        let mut command = Command::new("/usr/bin/touch");
        command.arg(&marker);
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                write_birth_before_exec(fd, &[4; 32])
            });
        }
        assert!(command.spawn().is_err());
        assert!(!marker.exists());
    }

    #[test]
    fn startup_intent_is_bound_to_exact_generation_arguments() {
        let state = test_state(AdvancedConfig::default());
        let mut intent = test_start_intent("/bin/sleep");
        intent.expected_uid = 0;
        intent.service.arguments = vec!["/tmp/aegis-test-generation/config".into()];
        let generation = Generation {
            fingerprint: state.fingerprint.clone(),
            directory: "/tmp/aegis-test-generation".into(),
            plan: Plan {
                files: BTreeMap::new(),
                commands: vec![],
                services: vec![intent.service.clone()],
                capabilities: vec![],
            },
            ssh_listeners: vec![],
        };
        validate_start_intent(&intent, &state, &generation).unwrap();
        intent.service.arguments[0] = "/tmp/a-different-generation/config".into();
        assert!(validate_start_intent(&intent, &state, &generation).is_err());
        intent.service = generation.plan.services[0].clone();
        intent.netns += 1;
        assert!(validate_start_intent(&intent, &state, &generation).is_err());
    }
}
