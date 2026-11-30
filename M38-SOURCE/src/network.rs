//! Persistent physical/VLAN/bridge settings and guarded, restart-based changes.
//! Hardware identity is a MAC address; logical ports have stable typed IDs.
//! Only validated argument vectors reach iproute2; no user text becomes a shell.
use crate::{
    policy::{self, DhcpPool, DnsRecord, Interface, NatRule, Policy, Rule},
    runtime::{self, Runtime},
    storage,
};
use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const LIMIT: u64 = 256 * 1024;
pub const CONFIRM_SECONDS: u64 = 120;
/// Includes native topology preparation and bounded inspection-engine startup.
pub const STARTUP_SECONDS: u64 = 300;
const LINK_ALIAS_PREFIX: &str = "aegis-managed:";
// RTM_NEWLINK applies the device name, MAC and group atomically, but the pinned
// kernels ignore IFLA_IFALIAS on creation. Keep a recoverable provisional
// identity until a separate SETLINK establishes and verifies the final alias.
const LINK_TEMP_PREFIX: &str = "agx";
// The pinned iproute2 group-name parser accepts a signed 32-bit integer even
// though the kernel attribute is u32. Keep this reserved marker positive.
const LINK_GROUP: u32 = 0x0ae6_1501;

#[path = "offload.rs"]
pub mod offload;
#[path = "bonding.rs"]
pub mod bonding;
#[path = "bridge_vlan.rs"]
pub mod bridge_vlan;
#[path = "network_routing.rs"]
pub mod routing;
pub use bridge_vlan::{BridgeVlanConfig, BridgeVlanPort, BridgeVlanRouter};
pub use routing::StaticRoute;

#[cfg(test)]
#[path = "../tests/network/link_recovery.rs"]
mod link_recovery_tests;

fn ethernet() -> String {
    "ethernet".into()
}
fn is_ethernet(value: &String) -> bool {
    value == "ethernet"
}
fn enabled_by_default() -> bool {
    true
}
fn is_true(value: &bool) -> bool {
    *value
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkInterface {
    pub id: String,
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_override: Option<String>,
    pub name: String,
    pub label: String,
    pub role: String,
    pub enabled: bool,
    pub mtu: u16,
    pub ipv4_mode: String,
    pub addresses: Vec<String>,
    pub fallback_address: Option<String>,
    pub dhcp_server: bool,
    /// Optional Linux IPv4 default-route metric for this managed DHCP client.
    /// Lower metrics are preferred. None retains the existing role/ifindex default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_route_distance: Option<u32>,
    /// Offer-learned DNS servers are excluded from AEGIS resolver policy when false.
    #[serde(default = "enabled_by_default", skip_serializing_if = "is_true")]
    pub dhcp_use_peer_dns: bool,
    #[serde(default = "ethernet", skip_serializing_if = "is_ethernet")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    #[serde(default = "enabled_by_default", skip_serializing_if = "is_true")]
    pub stp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_vlan: Option<BridgeVlanConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<bonding::BondConfig>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkManagement {
    pub interfaces: Vec<String>,
    pub allow_wan: bool,
    pub allowed_networks: Vec<String>,
    pub https_port: u16,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub schema_version: u32,
    pub revision: u64,
    pub interfaces: Vec<NetworkInterface>,
    pub management: NetworkManagement,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<StaticRoute>,
    #[serde(default, skip_serializing_if = "crate::sdwan::is_disabled")]
    pub sdwan: crate::sdwan::SdwanConfig,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryInterface {
    pub id: String,
    pub mac: String,
    pub name: String,
    pub ifindex: u32,
    pub device_path: String,
    pub carrier: bool,
    pub mtu: u16,
    pub addresses: Vec<String>,
    #[serde(default = "ethernet")]
    pub kind: String,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default)]
    pub master: Option<String>,
    #[serde(default)]
    pub operstate: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingNetwork {
    id: String,
    deadline: u64,
    phase: String,
    boot_id: String,
    previous: NetworkConfig,
    previous_policy: Policy,
    previous_managed_protected: Vec<String>,
    previous_applied: Option<NetworkConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    previous_saved_dhcp: Vec<SavedDhcpPool>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedDhcpPool {
    interface_id: String,
    pool: DhcpPool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkState {
    config: NetworkConfig,
    pending: Option<PendingNetwork>,
    applied: Option<NetworkConfig>,
    managed_protected: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    saved_dhcp: Vec<SavedDhcpPool>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub interface: String,
    pub address: String,
    pub router: String,
    pub dns: Vec<String>,
    pub source: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedInterface {
    pub id: String,
    pub name: String,
    pub present: bool,
    pub carrier: bool,
    pub addresses: Vec<String>,
    pub source: String,
    pub disabled_reason: Option<String>,
    pub kind: String,
    pub parent: Option<String>,
    pub vlan_id: Option<u16>,
    pub master: Option<String>,
}

impl NetworkInterface {
    fn physical(&self) -> bool {
        self.kind == "ethernet"
    }
    fn effective_mac(&self) -> String {
        if self.physical() {
            self.mac.clone()
        } else {
            logical_mac(&self.id)
        }
    }
}

fn valid_logical_id(id: &str, kind: &str) -> bool {
    let Some(suffix) = id.strip_prefix(&format!("{kind}-")) else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 32
        && suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A stable locally administered unicast address; never a physical-NIC identity.
pub fn logical_mac(id: &str) -> String {
    let hash = Sha256::digest(format!("AEGIS logical interface v1:{id}"));
    format!(
        "02:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        hash[0], hash[1], hash[2], hash[3], hash[4]
    )
}

fn valid_name(name: &str) -> bool {
    valid_observed_name(name) && !name.starts_with("agtmp") && !name.starts_with(LINK_TEMP_PREFIX)
}
fn temporary_link_name(mac: &str) -> String {
    format!("{LINK_TEMP_PREFIX}{}", mac.replace(':', ""))
}
fn valid_observed_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "lo"
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn valid_mac(mac: &str) -> bool {
    let pieces: Vec<_> = mac.split(':').collect();
    pieces.len() == 6
        && pieces.iter().all(|p| {
            p.len() == 2
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        && mac != "00:00:00:00:00:00"
        && u8::from_str_radix(pieces[0], 16)
            .map(|v| v & 1 == 0)
            .unwrap_or(false)
}
fn host_address(value: &str) -> Result<IpNet> {
    if !value.contains('/') {
        bail!("interface address needs a prefix length");
    }
    let net: IpNet = value.parse().context("invalid interface CIDR")?;
    if net.addr().is_unspecified() || net.addr().is_loopback() || net.addr().is_multicast() {
        bail!("unusable interface address");
    }
    if let IpNet::V4(v4) = net {
        if v4.addr().octets()[0] == 0 || v4.addr().octets()[0] >= 224 {
            bail!("reserved IPv4 is not an interface address");
        }
        if v4.prefix_len() < 31 && (v4.addr() == v4.network() || v4.addr() == v4.broadcast()) {
            bail!("interface address is a network or broadcast address");
        }
        if v4.addr().is_link_local() {
            bail!("link-local IPv4 is not a management address");
        }
    }
    Ok(net)
}

impl NetworkConfig {
    pub fn defaults(inventory: &[InventoryInterface]) -> Self {
        let inventory = inventory
            .iter()
            .filter(|i| i.kind == "ethernet")
            .collect::<Vec<_>>();
        let interfaces = inventory
            .iter()
            .enumerate()
            .map(|(index, i)| {
                let lan = inventory.len() == 1 || index == 1;
                let wan = inventory.len() > 1 && index == 0;
                NetworkInterface {
                    id: i.id.clone(),
                    mac: i.mac.clone(),
                    mac_override: None,
                    name: if lan {
                        "lan0".into()
                    } else if wan {
                        "wan0".into()
                    } else {
                        format!("nic{index}")
                    },
                    label: if lan {
                        "LAN".into()
                    } else if wan {
                        "WAN".into()
                    } else {
                        format!("NIC {index}")
                    },
                    role: if wan {
                        "wan".into()
                    } else if lan {
                        "lan".into()
                    } else {
                        "dmz".into()
                    },
                    enabled: lan || wan,
                    mtu: 1500,
                    ipv4_mode: if lan {
                        "dhcp_fallback".into()
                    } else if wan {
                        "dhcp".into()
                    } else {
                        "disabled".into()
                    },
                    addresses: vec![],
                    fallback_address: lan.then(|| "192.168.0.1/24".into()),
                    dhcp_server: lan,
                    dhcp_route_distance: None,
                    dhcp_use_peer_dns: true,
                    kind: ethernet(),
                    parent: None,
                    vlan_id: None,
                    members: vec![],
                    stp: true,
                    bridge_vlan: None,
                    bond: None,
                }
            })
            .collect::<Vec<_>>();
        let management = NetworkManagement {
            interfaces: interfaces
                .iter()
                .filter(|i| i.role == "lan")
                .map(|i| i.id.clone())
                .collect(),
            allow_wan: false,
            allowed_networks: vec!["0.0.0.0/0".into(), "::/0".into()],
            https_port: 8443,
        };
        Self {
            schema_version: 1,
            revision: 1,
            interfaces,
            management,
            routes: vec![],
            sdwan: Default::default(),
        }
    }
    pub fn canonicalize(&mut self) {
        for interface in &mut self.interfaces {
            if matches!(interface.kind.as_str(), "vlan" | "bridge" | "bond") {
                if interface.mac.is_empty() {
                    interface.mac = logical_mac(&interface.id);
                }
            }
        }
    }

    /// Parent/member dependencies precede their consumers. IDs, not mutable
    /// Linux names, establish the topology across renames and recoveries.
    pub fn dependency_order(&self) -> Result<Vec<String>> {
        let indexes = self
            .interfaces
            .iter()
            .enumerate()
            .map(|(index, i)| (i.id.as_str(), index))
            .collect::<BTreeMap<_, _>>();
        let mut marks = vec![0u8; self.interfaces.len()];
        let mut order = Vec::new();
        fn visit(
            index: usize,
            config: &NetworkConfig,
            indexes: &BTreeMap<&str, usize>,
            marks: &mut [u8],
            order: &mut Vec<String>,
        ) -> Result<()> {
            if marks[index] == 2 {
                return Ok(());
            }
            if marks[index] == 1 {
                bail!("VLAN/bridge topology contains a dependency cycle")
            }
            marks[index] = 1;
            let interface = &config.interfaces[index];
            let dependencies = interface.parent.iter().chain(interface.members.iter());
            for id in dependencies {
                let other = *indexes
                    .get(id.as_str())
                    .context("logical interface references an unknown port")?;
                visit(other, config, indexes, marks, order)?;
            }
            marks[index] = 2;
            order.push(interface.id.clone());
            Ok(())
        }
        for index in 0..self.interfaces.len() {
            visit(index, self, &indexes, &mut marks, &mut order)?;
        }
        Ok(order)
    }
    pub fn validate(&self) -> Result<()> {
        crate::sdwan::validate_network(&self.sdwan, self).map_err(anyhow::Error::msg)?;
        if self.schema_version != 1 || self.revision == 0 || self.interfaces.len() > 32 {
            bail!("invalid network schema, revision or interface count");
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut macs = BTreeSet::new();
        let mut static_nets = Vec::<(String, IpNet)>::new();
        for i in &self.interfaces {
            if !ids.insert(&i.id) {
                bail!("duplicate interface identity");
            }
            match i.kind.as_str() {
                "ethernet" => {
                    if !valid_mac(&i.mac)
                        || i.id != i.mac
                        || i.parent.is_some()
                        || i.vlan_id.is_some()
                        || !i.members.is_empty()
                        || i.bond.is_some()
                        || !i.stp
                    {
                        bail!("invalid physical interface identity or logical-port fields");
                    }
                }
                "vlan" | "bridge" | "bond" => {
                    if !valid_logical_id(&i.id, &i.kind)
                        || (!i.mac.is_empty() && i.mac != logical_mac(&i.id))
                    {
                        bail!(
                            "logical interface needs a stable typed ID and its generated local MAC"
                        );
                    }
                    if i.kind == "vlan" {
                        if i.bond.is_some()
                            || i.parent.is_none()
                            || !matches!(i.vlan_id, Some(1..=4094))
                            || !i.members.is_empty()
                            || !i.stp
                        {
                            bail!("802.1Q VLAN requires a parent and VLAN ID 1-4094");
                        }
                    } else if i.parent.is_some()
                        || i.vlan_id.is_some()
                        || i.members.is_empty()
                        || i.members.len() > 31
                    {
                        bail!("a bridge/bond requires distinct member ports and no parent");
                    }
                    if i.kind == "bond" {
                        if i.stp || i.bridge_vlan.is_some() {
                            bail!("bond cannot enable STP or bridge VLAN admission");
                        }
                        i.bond.as_ref().context("bond options are required")?
                            .validate(i.members.len())?;
                    } else if i.bond.is_some() {
                        bail!("bond options are only valid on a bond interface");
                    }
                }
                _ => bail!("unsupported interface kind"),
            }
            if !macs.insert(i.effective_mac()) {
                bail!("interface MAC identities collide");
            }
            if let Some(mac) = &i.mac_override {
                if !i.physical() || i.role != "wan" || !valid_mac(mac)
                    || mac != &mac.to_ascii_lowercase() {
                    bail!("MAC override requires a valid lowercase unicast address on a physical WAN interface");
                }
            }
            if !valid_name(&i.name) || !names.insert(&i.name) {
                bail!("invalid, reserved or duplicate interface name");
            }
            if i.label.len() > 80 || i.label.chars().any(char::is_control) {
                bail!("invalid interface label");
            }
            if !["wan", "lan", "dmz"].contains(&i.role.as_str()) || !(576..=9216).contains(&i.mtu) {
                bail!("invalid role or MTU");
            }
            if !["dhcp_fallback", "dhcp", "static", "disabled"].contains(&i.ipv4_mode.as_str()) {
                bail!("invalid IPv4 addressing mode");
            }
            if i.addresses.len() > 8 || (i.ipv4_mode != "static" && !i.addresses.is_empty()) {
                bail!("static addresses require static mode; at most eight addresses");
            }
            if i.enabled && i.ipv4_mode == "static" && i.addresses.is_empty() {
                bail!("static mode requires an address");
            }
            if i.ipv4_mode == "dhcp_fallback" {
                let fallback = host_address(
                    i.fallback_address
                        .as_deref()
                        .context("DHCP fallback needs an address")?,
                )?;
                if !fallback.addr().is_ipv4() {
                    bail!("fallback must be IPv4");
                }
            } else if i.fallback_address.is_some() {
                bail!("fallback address requires dhcp_fallback mode");
            }
            if i.dhcp_route_distance.is_some_and(|distance| !(1..=65535).contains(&distance)) {
                bail!("DHCP client route distance must be 1-65535 (lower metric is preferred)");
            }
            if !matches!(i.ipv4_mode.as_str(), "dhcp" | "dhcp_fallback")
                && (i.dhcp_route_distance.is_some() || !i.dhcp_use_peer_dns) {
                bail!("DHCP route distance and peer-DNS controls require DHCP client mode");
            }
            if i.dhcp_server
                && (i.role == "wan" || !["static", "dhcp_fallback"].contains(&i.ipv4_mode.as_str()))
            {
                bail!("DHCP server is allowed only on a static/fallback LAN or DMZ");
            }
            for value in &i.addresses {
                let net = host_address(value)?;
                if net.addr().is_ipv6() && i.mtu < 1280 {
                    bail!("IPv6 interface addresses require an MTU of at least 1280");
                }
                if i.enabled {
                    static_nets.push((i.id.clone(), net));
                }
            }
            if i.enabled && i.ipv4_mode == "dhcp_fallback" {
                static_nets.push((
                    i.id.clone(),
                    host_address(i.fallback_address.as_ref().unwrap())?,
                ));
            }
        }
        // A spoofed address may not collide with another interface's physical
        // identity, logical L2 address, or another configured override.
        let mut assigned = BTreeSet::new();
        for i in &self.interfaces {
            let mac = i.mac_override.as_deref().unwrap_or_else(|| if i.physical() {&i.mac} else {""});
            if !mac.is_empty() && !assigned.insert(mac) {bail!("duplicate configured wire MAC address");}
            if i.mac_override.is_some() && self.interfaces.iter().any(|other| other.id!=i.id && other.effective_mac()==mac) {
                bail!("MAC override conflicts with another stable interface identity");
            }
        }
        self.dependency_order()?;
        let mut owners = BTreeMap::<&str, &NetworkInterface>::new();
        for bridge in self.interfaces.iter().filter(|i| i.kind == "bridge") {
            for id in &bridge.members {
                let member = self
                    .interfaces
                    .iter()
                    .find(|i| &i.id == id)
                    .context("bridge member is unknown")?;
                if member.kind == "bridge"
                    || member.id == bridge.id
                    || owners.insert(id, bridge).is_some()
                {
                    bail!("a port may belong to only one bridge; bridges cannot be bridge members");
                }
                if member.role != bridge.role {
                    bail!("bridge members must share its zone; WAN/LAN mixing is not permitted");
                }
                if member.ipv4_mode != "disabled"
                    || !member.addresses.is_empty()
                    || member.fallback_address.is_some()
                    || member.dhcp_server
                {
                    bail!("bridge members must have addressing and DHCP server disabled; configure these on the bridge");
                }
                if (bridge.enabled && !member.enabled) || bridge.mtu > member.mtu {
                    bail!("enabled bridges need enabled members with a sufficient MTU");
                }
            }
        }
        for bond in self.interfaces.iter().filter(|i| i.kind == "bond") {
            for id in &bond.members {
                let member = self.interfaces.iter().find(|i| &i.id == id)
                    .context("bond member is unknown")?;
                if member.kind != "ethernet" || owners.insert(id, bond).is_some() {
                    bail!("bond members must be unused physical Ethernet ports");
                }
                if member.role != bond.role || member.ipv4_mode != "disabled"
                    || !member.addresses.is_empty() || member.dhcp_server
                    || member.fallback_address.is_some() {
                    bail!("bond slave must match the zone and have no independent addressing");
                }
                if (bond.enabled && !member.enabled) || bond.mtu > member.mtu {
                    bail!("enabled bonds require enabled physical members with sufficient MTU");
                }
            }
        }
        let mut vlans = BTreeSet::new();
        for vlan in self.interfaces.iter().filter(|i| i.kind == "vlan") {
            let parent = self
                .interfaces
                .iter()
                .find(|i| Some(&i.id) == vlan.parent.as_ref())
                .context("VLAN parent is unknown")?;
            if parent.kind == "vlan" || owners.contains_key(parent.id.as_str()) {
                bail!("VLAN parent must be an Ethernet trunk or bridge, not a VLAN or enslaved bridge member");
            }
            if !vlans.insert((&parent.id, vlan.vlan_id)) {
                bail!("duplicate VLAN ID on the same parent");
            }
            if (vlan.enabled && !parent.enabled) || vlan.mtu > parent.mtu {
                bail!("enabled VLAN needs an enabled parent with a sufficient MTU");
            }
        }
        for (index, (id, net)) in static_nets.iter().enumerate() {
            for (other_id, other) in static_nets.iter().skip(index + 1) {
                if id != other_id && (net.contains(&other.addr()) || other.contains(&net.addr())) {
                    bail!("configured interface subnets overlap");
                }
            }
        }
        let m = &self.management;
        if m.https_port == 0
            || m.allowed_networks.is_empty()
            || m.allowed_networks.len() > 32
            || m.interfaces.len() > 32
        {
            bail!("invalid management settings");
        }
        for value in &m.allowed_networks {
            let _: IpNet = value.parse().context("management sources must be CIDRs")?;
        }
        let mut allowed = BTreeSet::new();
        for id in &m.interfaces {
            let i = self
                .interfaces
                .iter()
                .find(|i| &i.id == id)
                .context("management interface is unknown")?;
            if !allowed.insert(id) || !i.enabled || i.ipv4_mode == "disabled" {
                bail!("management requires unique enabled addressed interfaces");
            }
            if i.role == "wan" && !m.allow_wan {
                bail!("WAN web access must be explicitly enabled in management settings");
            }
            if i.ipv4_mode == "static"
                && !i.addresses.iter().any(|a| {
                    a.parse::<IpNet>()
                        .map(|n| n.addr().is_ipv4())
                        .unwrap_or(false)
                })
            {
                bail!("web management requires an IPv4 address in this appliance profile");
            }
        }
        if !self.interfaces.is_empty() && m.interfaces.is_empty() {
            bail!("at least one management interface must remain selected");
        }
        routing::validate(self)?;
        bridge_vlan::validate(self)?;
        Ok(())
    }
}

pub(crate) fn ip_request(args: &[String]) -> Result<Vec<u8>> {
    tool_request("ip", args)
}

pub(crate) fn tool_request(tool: &str, args: &[String]) -> Result<Vec<u8>> {
    let paths = match tool {
        "ip" => ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"],
        "tc" => ["/usr/sbin/tc", "/sbin/tc", "/usr/bin/tc", "/bin/tc"],
        "bridge" => [
            "/usr/sbin/bridge",
            "/sbin/bridge",
            "/usr/bin/bridge",
            "/bin/bridge",
        ],
        "nft" => ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"],
        "wg" => ["/usr/bin/wg", "/usr/sbin/wg", "/bin/wg", "/sbin/wg"],
        _ => bail!("unsupported network tool"),
    };
    let binary = paths
        .into_iter()
        .find(|p| Path::new(p).exists())
        .with_context(|| format!("required network tool {tool} is unavailable"))?;
    let mut child = Command::new(binary)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().context("ip output unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("ip diagnostic output unavailable")?;
    let reader = std::thread::spawn(move || {
        let mut data = Vec::new();
        stdout.take(LIMIT + 1).read_to_end(&mut data).map(|_| data)
    });
    let errors = std::thread::spawn(move || {
        let mut data = Vec::new();
        stderr.take(8193).read_to_end(&mut data).map(|_| data)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            let _ = errors.join();
            bail!("iproute2 operation timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let bytes = reader
        .join()
        .map_err(|_| anyhow::anyhow!("interface output reader failed"))??;
    let diagnostic = errors
        .join()
        .map_err(|_| anyhow::anyhow!("interface diagnostic reader failed"))??;
    if bytes.len() as u64 > LIMIT || diagnostic.len() > 8192 {
        bail!("iproute2 output exceeded its bound");
    }
    if !status.success() {
        let detail = String::from_utf8_lossy(&diagnostic)
            .chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(512)
            .collect::<String>();
        bail!("iproute2 operation failed: {detail}");
    }
    Ok(bytes)
}

#[derive(Debug, Clone)]
struct KernelLink {
    name: String,
    mac: String,
    permanent_mac: Option<String>,
    kind: String,
    ifindex: u32,
    alias: String,
    group: Option<u32>,
    parent: Option<String>,
    vlan_id: Option<u16>,
    master: Option<String>,
    carrier: bool,
    mtu: u16,
    operstate: String,
    addresses: Vec<String>,
}
impl KernelLink {
    fn owned_id(&self) -> Option<&str> {
        let id = self.alias.strip_prefix(LINK_ALIAS_PREFIX)?;
        (matches!(self.kind.as_str(), "vlan" | "bridge" | "bond")
            && valid_logical_id(id, &self.kind)
            && (self.mac == logical_mac(id) || (self.kind == "bond" && self.group == Some(LINK_GROUP))))
        .then_some(id)
    }
    fn owned_temporary(&self) -> bool {
        matches!(self.kind.as_str(), "bridge" | "vlan" | "bond")
            && self.group == Some(LINK_GROUP)
            && valid_mac(&self.mac)
            && self.mac.starts_with("02:")
            && self.name == temporary_link_name(&self.mac)
            && self.alias.is_empty()
    }
}

fn kernel_links() -> Result<Vec<KernelLink>> {
    let bytes = ip_request(&["-j", "-d", "address", "show"].map(String::from))?;
    parse_kernel_links(&bytes)
}

fn parse_kernel_links(bytes: &[u8]) -> Result<Vec<KernelLink>> {
    let records: Vec<Value> = serde_json::from_slice(&bytes)?;
    if records.len() > 256 {
        bail!("interface inventory exceeds 256 kernel links")
    }
    let indexes = records
        .iter()
        .filter_map(|r| Some((r["ifindex"].as_u64()?, r["ifname"].as_str()?.to_owned())))
        .collect::<BTreeMap<_, _>>();
    let link_name = |value: &Value| {
        value
            .as_str()
            .map(String::from)
            .or_else(|| {
                value
                    .as_u64()
                    .and_then(|index| indexes.get(&index).cloned())
            })
            .filter(|n| valid_observed_name(n))
    };
    let mut result = Vec::new();
    for record in &records {
        let Some(name) = record["ifname"].as_str() else {
            continue;
        };
        if !valid_observed_name(name) {
            continue;
        }
        let mut addresses = Vec::new();
        for address in record["addr_info"].as_array().into_iter().flatten() {
            if address["scope"].as_str() != Some("global") {
                continue;
            }
            if let (Some(local), Some(prefix)) =
                (address["local"].as_str(), address["prefixlen"].as_u64())
            {
                let value = format!("{local}/{prefix}");
                if host_address(&value).is_ok() && addresses.len() < 32 {
                    addresses.push(value);
                }
            }
        }
        result.push(KernelLink {
            name: name.into(),
            mac: record["address"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase(),
            permanent_mac: record["permaddr"].as_str().filter(|value|valid_mac(value))
                .map(|value|value.to_ascii_lowercase()),
            kind: record["linkinfo"]["info_kind"]
                .as_str()
                .unwrap_or("ethernet")
                .into(),
            ifindex: record["ifindex"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .context("invalid kernel interface index")?,
            alias: record["ifalias"].as_str().unwrap_or_default().into(),
            // iproute2 emits unnamed groups as either JSON numbers or decimal
            // strings. Unknown named groups cannot establish temporary ownership.
            group: record["group"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .or_else(|| record["group"].as_str().and_then(|v| v.parse::<u32>().ok())),
            parent: link_name(&record["link"]).or_else(|| link_name(&record["link_index"])),
            vlan_id: record["linkinfo"]["info_data"]["id"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok()),
            master: link_name(&record["master"]),
            carrier: record["flags"]
                .as_array()
                .map(|a| a.iter().any(|f| f.as_str() == Some("LOWER_UP")))
                .unwrap_or(false),
            mtu: record["mtu"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .context("invalid kernel interface MTU")?,
            operstate: record["operstate"]
                .as_str()
                .unwrap_or("UNKNOWN")
                .to_ascii_lowercase(),
            addresses,
        });
    }
    Ok(result)
}
pub fn inventory() -> Result<Vec<InventoryInterface>> {
    inventory_from_links(&kernel_links()?)
}
fn inventory_from_links(links: &[KernelLink]) -> Result<Vec<InventoryInterface>> {
    let mut result = Vec::new();
    for link in links {
        let path = Path::new("/sys/class/net").join(&link.name);
        let physical = path.join("device").exists()
            && fs::read_to_string(path.join("type"))
                .unwrap_or_default()
                .trim()
                == "1";
        let logical_id = link.owned_id();
        if !physical && logical_id.is_none() {
            continue;
        }
        // A killed rename operation can leave a reserved temporary name. The
        // saved MAC must still discover that physical NIC for recovery.
        if !valid_mac(&link.mac) {
            continue;
        }
        let device_path = if physical {
            fs::canonicalize(path.join("device"))
                .unwrap_or_else(|_| PathBuf::from("~virtual"))
                .to_string_lossy()
                .into_owned()
        } else {
            "~aegis-logical".into()
        };
        result.push(InventoryInterface {
            id: if physical {
                link.permanent_mac.clone().unwrap_or_else(||link.mac.clone())
            } else {
                logical_id.unwrap().into()
            },
            mac: if physical {link.permanent_mac.clone().unwrap_or_else(||link.mac.clone())} else {link.mac.clone()},
            name: link.name.clone(),
            ifindex: link.ifindex,
            device_path,
            carrier: link.carrier,
            mtu: link.mtu,
            addresses: link.addresses.clone(),
            kind: if physical {
                ethernet()
            } else {
                link.kind.clone()
            },
            parent: link.parent.clone(),
            vlan_id: link.vlan_id,
            master: link.master.clone(),
            operstate: link.operstate.clone(),
        });
    }
    // PCI device paths order physical slots, then numeric kernel indexes break
    // ties. Never sort eth10 before eth2 by mutable user-visible names.
    result.sort_by(|a, b| {
        a.device_path
            .cmp(&b.device_path)
            .then(a.ifindex.cmp(&b.ifindex))
    });
    if result.iter().filter(|i| i.kind == "ethernet").count() > 32 || result.len() > 64 {
        bail!("more than 32 Ethernet interfaces are not supported");
    }
    let mut seen = BTreeSet::new();
    if result.iter().any(|i| !seen.insert(&i.id)) {
        bail!("duplicate hardware or logical identities make interfaces ambiguous");
    }
    Ok(result)
}

fn available_ids(
    config: &NetworkConfig,
    inventory: &[InventoryInterface],
) -> Result<BTreeSet<String>> {
    let mut available = BTreeSet::new();
    for id in config.dependency_order()? {
        let i = config.interfaces.iter().find(|i| i.id == id).unwrap();
        let present = match i.kind.as_str() {
            "ethernet" => inventory.iter().any(|v| v.kind == "ethernet" && v.id == id),
            "vlan" => i
                .parent
                .as_ref()
                .map(|p| available.contains(p))
                .unwrap_or(false),
            "bridge" | "bond" => i.members.iter().any(|m| available.contains(m)),
            _ => false,
        };
        if present {
            available.insert(id);
        }
    }
    Ok(available)
}

/// Validate management's physical dependencies before restore or staging.
/// A bridge may retain service with one missing member; it needs at least one
/// realizable path. Carrier is deliberately not required for offline setup.
pub fn validate_restore_inventory(
    config: &NetworkConfig,
    inventory: &[InventoryInterface],
) -> Result<()> {
    config.validate()?;
    let available = available_ids(config, inventory)?;
    for id in &config.management.interfaces {
        if !available.contains(id) {
            bail!("selected management interface {id} has no present hardware path");
        }
    }
    bridge_vlan::validate_hardware(config, inventory)?;
    Ok(())
}

#[derive(Debug, Clone)]
struct ExpectedLink {
    id: String,
    name: String,
    mac: String,
    kind: String,
    parent: Option<String>,
    vlan_id: Option<u16>,
    mtu: u16,
}

#[derive(Debug, Clone)]
enum LinkStep {
    Command(Vec<String>),
    Verify(Vec<ExpectedLink>),
    ConfigureVlans(bridge_vlan::Plan),
    VerifyPhysicalMac { name: String, permanent_mac: String, assigned_mac: String },
}

/// Deterministic, shell-free command projection of the creation plan. Live
/// application additionally verifies ownership before renaming and activation.
pub fn link_commands(
    config: &NetworkConfig,
    inventory: &[InventoryInterface],
) -> Result<Vec<Vec<String>>> {
    Ok(link_steps(config, inventory)?
        .into_iter()
        .filter_map(|step| match step {
            LinkStep::Command(command) => Some(command),
            LinkStep::Verify(_) | LinkStep::ConfigureVlans(_) | LinkStep::VerifyPhysicalMac {..} => None,
        })
        .collect())
}

/// All logical links remain down and member-free until both temporary and
/// final identities have been read back from the kernel. Logical parents use
/// their temporary names during creation, then follow their stable ifindexes
/// as the complete dependency graph is renamed.
fn link_steps(config: &NetworkConfig, inventory: &[InventoryInterface]) -> Result<Vec<LinkStep>> {
    config.validate()?;
    let available = available_ids(config, inventory)?;
    let mut steps = Vec::new();
    let mut renames = Vec::new();
    let mut attachment = Vec::new();
    let mut activation = Vec::new();
    let mut temporary_identities = Vec::new();
    let mut final_identities = Vec::new();
    for id in config.dependency_order()? {
        let i = config.interfaces.iter().find(|i| i.id == id).unwrap();
        if i.physical() || !available.contains(&id) {
            continue;
        }
        let mac = i.effective_mac();
        let temporary = temporary_link_name(&mac);
        let parent = i
            .parent
            .as_ref()
            .map(|id| config.interfaces.iter().find(|p| &p.id == id).unwrap());
        let temporary_parent = parent.map(|p| {
            if p.physical() {
                p.name.clone()
            } else {
                temporary_link_name(&p.effective_mac())
            }
        });
        let mut add = vec!["link".into(), "add".into()];
        if let Some(name) = &temporary_parent {
            add.extend(["link".into(), name.clone()]);
        }
        // Name/MAC/group identify even an interruption before alias assignment.
        // The pinned kernels ignore alias in RTM_NEWLINK, so use SETLINK below.
        add.extend([
            "name".into(),
            temporary.clone(),
            "address".into(),
            mac.clone(),
            "mtu".into(),
            i.mtu.to_string(),
            "group".into(),
            LINK_GROUP.to_string(),
            "type".into(),
            i.kind.clone(),
        ]);
        if let Some(tag) = i.vlan_id {
            add.extend([
                "protocol".into(),
                "802.1Q".into(),
                "id".into(),
                tag.to_string(),
            ]);
        } else if i.kind == "bond" {
            add.extend(i.bond.as_ref().context("bond options missing")?.link_options());
        } else {
            // iproute2 forwards clock_t values unchanged: x86 USER_HZ=100.
            // 4s listening + 4s learning, 1s hello, 6s max age. The appliance
            // polls actual STP port states before acquiring a lease, including
            // timers advertised by an elected external root bridge.
            add.extend([
                "forward_delay".into(),
                "400".into(),
                "hello_time".into(),
                "100".into(),
                "max_age".into(),
                "600".into(),
                "stp_state".into(),
                u8::from(i.stp).to_string(),
            ]);
            if i.bridge_vlan.is_some() {
                add.extend([
                    "vlan_filtering".into(),
                    "1".into(),
                    "vlan_default_pvid".into(),
                    "0".into(),
                ]);
            }
        }
        steps.push(LinkStep::Command(add));
        steps.push(LinkStep::Command(vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            temporary.clone(),
            "alias".into(),
            format!("{LINK_ALIAS_PREFIX}{}", i.id),
        ]));
        temporary_identities.push(ExpectedLink {
            id: i.id.clone(),
            name: temporary.clone(),
            mac: mac.clone(),
            kind: i.kind.clone(),
            parent: temporary_parent,
            vlan_id: i.vlan_id,
            mtu: i.mtu,
        });
        final_identities.push(ExpectedLink {
            id: i.id.clone(),
            name: i.name.clone(),
            mac,
            kind: i.kind.clone(),
            parent: parent.map(|p| p.name.clone()),
            vlan_id: i.vlan_id,
            mtu: i.mtu,
        });
        renames.push(LinkStep::Command(vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            temporary,
            "name".into(),
            i.name.clone(),
        ]));
        if matches!(i.kind.as_str(), "bridge" | "bond") {
            for member in &i.members {
                if !available.contains(member) {
                    continue;
                }
                let member = config.interfaces.iter().find(|p| &p.id == member).unwrap();
                let name = &member.name;
                // Keep every member down while VLAN membership and ingress
                // admission are installed and verified from the kernel.
                attachment.push(LinkStep::Command(vec![
                    "link".into(),
                    "set".into(),
                    "dev".into(),
                    name.clone(),
                    "down".into(),
                ]));
                attachment.push(LinkStep::Command(vec![
                    "link".into(),
                    "set".into(),
                    "dev".into(),
                    name.clone(),
                    "master".into(),
                    i.name.clone(),
                ]));
                if member.enabled && (member.physical() || member.kind == "bond") {
                    activation.push(LinkStep::Command(vec![
                        "link".into(),
                        "set".into(),
                        "dev".into(),
                        name.clone(),
                        "up".into(),
                    ]));
                }
            }
        }
        if i.kind == "bond" {
            attachment.push(LinkStep::Command(vec![
                "link".into(), "set".into(), "dev".into(),
                i.name.clone(), "address".into(), i.effective_mac(),
            ]));
        }
        activation.push(LinkStep::Command(vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            i.name.clone(),
            if i.enabled {
                "up".into()
            } else {
                "down".into()
            },
        ]));
    }
    if !temporary_identities.is_empty() {
        steps.push(LinkStep::Verify(temporary_identities));
        steps.extend(renames);
        steps.push(LinkStep::Verify(final_identities));
        steps.extend(attachment);
        steps.push(LinkStep::ConfigureVlans(bridge_vlan::plan(
            config, inventory,
        )?));
        steps.extend(activation);
    } else {
        // Removing the final filtered bridge also retires its owned admission
        // guard; no stale interface-name policy remains after rollback.
        steps.push(LinkStep::ConfigureVlans(bridge_vlan::plan(
            config, inventory,
        )?));
    }
    Ok(steps)
}

/// A physical WAN's permanent NIC address remains its identity when the
/// leased-on-wire MAC changes. Fail closed if the kernel cannot report that
/// permanent address; otherwise a spoof could enroll a duplicate NIC.
fn physical_mac_steps(config:&NetworkConfig,links:&[KernelLink])->Result<Vec<LinkStep>> {
    let mut steps=Vec::new();
    for i in &config.interfaces {
        if !i.physical() {continue;}
        let Some(link)=links.iter().find(|l|l.name==i.name) else {continue;};
        let desired=i.mac_override.as_deref().unwrap_or(i.mac.as_str());
        if link.mac==desired {continue;}
        if link.permanent_mac.as_deref()!=Some(i.mac.as_str()) && link.mac != i.mac {
            bail!("kernel has not verified the permanent NIC identity; MAC override is unsafe on this driver");
        }
        if link.master.is_some() || config.interfaces.iter().any(|other|other.members.contains(&i.id)) {
            bail!("MAC override is not permitted on an enslaved bridge/bond member");
        }
        steps.push(LinkStep::Command(vec!["link".into(),"set".into(),"dev".into(),i.name.clone(),"down".into()]));
        steps.push(LinkStep::Command(vec!["link".into(),"set".into(),"dev".into(),i.name.clone(),"address".into(),desired.into()]));
        steps.push(LinkStep::VerifyPhysicalMac {name:i.name.clone(),permanent_mac:i.mac.clone(),assigned_mac:desired.into()});
        if i.enabled {steps.push(LinkStep::Command(vec!["link".into(),"set".into(),"dev".into(),i.name.clone(),"up".into()]));}
    }
    Ok(steps)
}

fn verify_created_links(expected: &[ExpectedLink], links: &[KernelLink]) -> Result<()> {
    for expected in expected {
        let link = links
            .iter()
            .find(|link| link.name == expected.name)
            .with_context(|| format!("created logical interface {} is missing", expected.name))?;
        if link.owned_id() != Some(expected.id.as_str())
            || link.group != Some(LINK_GROUP)
            || link.mac != expected.mac
            || link.kind != expected.kind
            || link.parent != expected.parent
            || link.vlan_id != expected.vlan_id
            || link.mtu != expected.mtu
            || link.master.is_some()
        {
            bail!(
                "created logical interface {} failed kernel identity readback; refusing rename or activation",
                expected.name
            );
        }
    }
    Ok(())
}

#[cfg(test)]
fn run_link_steps(
    steps: Vec<LinkStep>,
    mut execute: impl FnMut(&[String]) -> Result<()>,
    mut observe: impl FnMut() -> Result<Vec<KernelLink>>,
) -> Result<()> {
    run_link_steps_with_vlans(steps, &mut execute, &mut observe, |_| Ok(()))
}

fn run_link_steps_with_vlans(
    steps: Vec<LinkStep>,
    mut execute: impl FnMut(&[String]) -> Result<()>,
    mut observe: impl FnMut() -> Result<Vec<KernelLink>>,
    mut configure_vlans: impl FnMut(&bridge_vlan::Plan) -> Result<()>,
) -> Result<()> {
    for step in steps {
        match step {
            LinkStep::Command(command) => execute(&command)?,
            LinkStep::Verify(expected) => verify_created_links(&expected, &observe()?)?,
            LinkStep::ConfigureVlans(plan) => configure_vlans(&plan)?,
            LinkStep::VerifyPhysicalMac {name,permanent_mac,assigned_mac} => {
                let links=observe()?;
                let observed=links.iter().find(|link|link.name==name)
                    .context("physical interface disappeared during MAC assignment")?;
                if observed.permanent_mac.as_deref()!=Some(permanent_mac.as_str())
                    || observed.mac != assigned_mac {
                    bail!("physical interface MAC readback failed; transaction rollback required");
                }
            },
        }
    }
    Ok(())
}

fn detach_commands(links: &[KernelLink]) -> Result<Vec<Vec<String>>> {
    let mut owned = BTreeMap::<&str, &KernelLink>::new();
    for link in links {
        if link.alias.starts_with(LINK_ALIAS_PREFIX) {
            link.owned_id().context("managed logical link identity does not match its type or MAC; refusing unsafe cleanup")?;
            owned.insert(&link.name, link);
        } else if link.owned_temporary() {
            owned.insert(&link.name, link);
        }
    }
    if owned.len() > 64 {
        bail!("too many managed logical links for bounded recovery")
    }
    for link in links {
        if link
            .parent
            .as_ref()
            .map(|p| owned.contains_key(p.as_str()))
            .unwrap_or(false)
            && !owned.contains_key(link.name.as_str())
        {
            bail!("an unmanaged child depends on a managed link; refusing destructive cleanup");
        }
        if owned.contains_key(link.name.as_str())
            && link
                .master
                .as_ref()
                .map(|m| !owned.contains_key(m.as_str()))
                .unwrap_or(false)
        {
            bail!(
                "a managed port belongs to an unmanaged bridge; detach it before editing topology"
            );
        }
    }
    let mut commands = Vec::new();
    // Release all members before deleting VLANs or bridges. This also repairs
    // a previous attempt interrupted after enslaving a physical LAN port.
    for link in links {
        if link
            .master
            .as_ref()
            .map(|m| owned.contains_key(m.as_str()))
            .unwrap_or(false)
        {
            commands.push(vec![
                "link".into(),
                "set".into(),
                "dev".into(),
                link.name.clone(),
                "nomaster".into(),
            ]);
        }
    }
    let mut remaining = owned;
    while !remaining.is_empty() {
        let name = remaining
            .iter()
            .find(|(name, _)| {
                !remaining
                    .values()
                    .any(|link| link.parent.as_deref() == Some(**name))
            })
            .map(|(name, _)| (*name).to_owned())
            .context("kernel logical dependencies contain a cycle")?;
        commands.push(vec![
            "link".into(),
            "delete".into(),
            "dev".into(),
            name.clone(),
        ]);
        remaining.remove(name.as_str());
    }
    Ok(commands)
}

fn execute_link_commands(commands: Vec<Vec<String>>) -> Result<()> {
    for command in commands {
        ip_request(&command)?;
    }
    Ok(())
}

/// Remove only our atomically marked logical links, including unconfirmed
/// candidate links no longer mentioned by a rolled-back configuration.
pub fn detach_links(dir: &Path) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let _guard = lock(dir)?;
    let state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    state.config.validate()?;
    execute_link_commands(detach_commands(&kernel_links()?)?)
}

pub fn apply_links(dir: &Path) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let _guard = lock(dir)?;
    let state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    state.config.validate()?;
    let links = kernel_links()?;
    let inventory = inventory_from_links(&links)?;
    let available = available_ids(&state.config, &inventory)?;
    for interface in &state.config.interfaces {
        if !available.contains(&interface.id) {
            continue;
        }
        if interface.physical() {
            let live = inventory.iter().find(|i| i.id == interface.id).unwrap();
            if live.name != interface.name || live.master.is_some() {
                bail!(
                    "physical interface {} was not detached and renamed before topology creation",
                    interface.name
                );
            }
        } else if links.iter().any(|link| link.name == interface.name) {
            bail!(
                "logical interface name {} is already in use; cleanup must precede creation",
                interface.name
            );
        }
    }
    let mut steps=physical_mac_steps(&state.config,&links)?;
    steps.extend(link_steps(&state.config, &inventory)?);
    if let Err(error) = run_link_steps_with_vlans(
        steps,
        |command| ip_request(command).map(|_| ()),
        kernel_links,
        |plan| bridge_vlan::apply(dir, plan),
    ) {
        // Roll back a partial MAC change before the normal topology rollback.
        // The stable factory address is saved in the network configuration.
        if let Ok(after) = kernel_links() {
            for interface in state.config.interfaces.iter().filter(|i|i.physical()) {
                let original = links.iter().find(|l| l.name == interface.name &&
                    (l.mac == interface.mac || l.permanent_mac.as_deref() == Some(interface.mac.as_str())));
                let Some(original) = original else {continue};
                // Restore only the same kernel interface index, even if the
                // driver does not report permaddr after address assignment.
                let actual = after.iter().find(|l| l.name == original.name && l.ifindex == original.ifindex);
                let Some(actual) = actual else {continue};
                if actual.mac != interface.mac && (actual.permanent_mac.as_deref() == Some(interface.mac.as_str())
                    || interface.mac_override.as_deref() == Some(actual.mac.as_str())) {
                    let _=ip_request(&["link".into(),"set".into(),"dev".into(),interface.name.clone(),"down".into()]);
                    if ip_request(&["link".into(),"set".into(),"dev".into(),interface.name.clone(),"address".into(),interface.mac.clone()]).is_ok() && interface.enabled {
                        let _=ip_request(&["link".into(),"set".into(),"dev".into(),interface.name.clone(),"up".into()]);
                    }
                }
            }
        }
        // Partial link creation must not strand a physical port in a failed
        // bridge. The service's existing transaction then restores old L3.
        let cleanup = kernel_links()
            .and_then(|links| detach_commands(&links))
            .and_then(execute_link_commands);
        if let Err(cleanup) = cleanup {
            return Err(error.context(format!("logical-link rollback also failed: {cleanup}")));
        }
        return Err(error);
    }
    Ok(())
}

/// Apply only exact journal-owned main-table routes after interface addressing.
/// The service retains its independent bootstrap guard until this succeeds.
pub fn apply_routes(dir: &Path) -> Result<()> {
    crate::maintenance::require_appliance()?;
    let _guard = lock(dir)?;
    let state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    state.config.validate()?;
    routing::apply(dir, &state.config, &inventory()?)
}

fn lab_inventory(dir: &Path, policy: &Policy) -> Result<Vec<InventoryInterface>> {
    // Once enrolled, even lab interfaces keep stable IDs. Regenerating hardware
    // identities from Policy.interfaces would turn each new VLAN into a NIC.
    if state_path(dir).exists() {
        let state: NetworkState = serde_json::from_slice(&storage::read_bounded(
            &state_path(dir),
            storage::MAX_STATE,
        )?)?;
        state.config.validate()?;
        return Ok(state
            .config
            .interfaces
            .iter()
            .enumerate()
            .map(|(index, i)| InventoryInterface {
                id: i.id.clone(),
                mac: i.effective_mac(),
                name: i.name.clone(),
                ifindex: index as u32 + 1,
                device_path: "lab-configuration; no host hardware inspection".into(),
                carrier: false,
                mtu: i.mtu,
                addresses: policy
                    .interfaces
                    .iter()
                    .find(|p| p.name == i.name)
                    .map(|p| p.addresses.clone())
                    .unwrap_or_default(),
                kind: i.kind.clone(),
                parent: i
                    .parent
                    .as_ref()
                    .and_then(|id| state.config.interfaces.iter().find(|p| &p.id == id))
                    .map(|p| p.name.clone()),
                vlan_id: i.vlan_id,
                master: state
                    .config
                    .interfaces
                    .iter()
                    .find(|b| b.members.contains(&i.id))
                    .map(|b| b.name.clone()),
                operstate: "unknown".into(),
            })
            .collect());
    }
    Ok(policy
        .interfaces
        .iter()
        .enumerate()
        .map(|(index, i)| {
            let mac = format!("02:00:00:00:00:{:02x}", index + 1);
            InventoryInterface {
                id: mac.clone(),
                mac,
                name: i.name.clone(),
                ifindex: index as u32 + 1,
                device_path: "lab-policy; no host hardware inspection".into(),
                carrier: false,
                mtu: 1500,
                addresses: i.addresses.clone(),
                kind: ethernet(),
                parent: None,
                vlan_id: None,
                master: None,
                operstate: "unknown".into(),
            }
        })
        .collect())
}
fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap_or_else(|_| "lab".into())
        .trim()
        .to_owned()
}
fn lock(dir: &Path) -> Result<fs::File> {
    let file = storage::private_file(&dir.join("network.lock"), false)?;
    fs2::FileExt::try_lock_exclusive(&file).context("network settings are busy; retry")?;
    Ok(file)
}
fn state_path(dir: &Path) -> PathBuf {
    dir.join("network.json")
}
pub(crate) fn inspect_saved_config(dir: &Path) -> Result<()> {
    let path = state_path(dir);
    if path.try_exists()? {
        read_network_state(&path)?;
    }
    Ok(())
}

fn read_network_state(path: &Path) -> Result<NetworkState> {
    let s: NetworkState =
        serde_json::from_slice(&storage::read_bounded(path, storage::MAX_STATE)?)?;
    s.config.validate()?;
    validate_saved_pools(&s.config, &s.saved_dhcp)?;
    if let Some(pending) = &s.pending {
        pending.previous.validate()?;
        validate_saved_pools(&pending.previous, &pending.previous_saved_dhcp)?;
        pending
            .previous_policy
            .validate()
            .map_err(anyhow::Error::msg)?;
    }
    Ok(s)
}

fn load_state(dir: &Path, inv: &[InventoryInterface]) -> Result<NetworkState> {
    let path = state_path(dir);
    if path.exists() {
        return read_network_state(&path);
    }
    let config = if dir.join("network.env").exists() {
        let legacy = String::from_utf8(storage::read_bounded(&dir.join("network.env"), 1024)?)?;
        let snapshot: runtime::Snapshot = serde_json::from_slice(&storage::read_bounded(
            &dir.join("state.json"),
            storage::MAX_STATE,
        )?)?;
        migrate_legacy(&snapshot.policy, inv, &legacy)?
    } else {
        NetworkConfig::defaults(inv)
    };
    config.validate()?;
    let state = NetworkState {
        config,
        pending: None,
        applied: None,
        managed_protected: vec![],
        saved_dhcp: vec![],
    };
    storage::atomic_json(&path, &state)?;
    Ok(state)
}

/// Read the previous release's two MAC records as data. Never source shell text,
/// reset a saved address, or choose a different management port on an upgrade.
pub fn migrate_legacy(
    policy: &Policy,
    inv: &[InventoryInterface],
    text: &str,
) -> Result<NetworkConfig> {
    policy.validate().map_err(anyhow::Error::msg)?;
    let mut roles = BTreeMap::new();
    for line in text.lines().filter(|s| !s.trim().is_empty()) {
        let (key, value) = line.split_once('=').context("invalid legacy NIC record")?;
        if !["WAN_MAC", "LAN_MAC"].contains(&key)
            || !valid_mac(value)
            || roles.insert(key, value).is_some()
        {
            bail!("invalid or duplicate legacy NIC record");
        }
    }
    if roles.len() != 2 || roles["WAN_MAC"] == roles["LAN_MAC"] {
        bail!("legacy WAN and LAN need distinct hardware identities");
    }
    let mut config = NetworkConfig::defaults(inv);
    for i in &mut config.interfaces {
        i.name = format!("nic{}", inv.iter().position(|v| v.id == i.id).unwrap());
        i.label = "Unassigned interface".into();
        i.role = "dmz".into();
        i.enabled = false;
        i.ipv4_mode = "disabled".into();
        i.addresses.clear();
        i.fallback_address = None;
        i.dhcp_server = false;
        i.dhcp_route_distance = None;
        i.dhcp_use_peer_dns = true;
    }
    for (key, name, role) in [("WAN_MAC", "wan0", "wan"), ("LAN_MAC", "lan0", "lan")] {
        let mac = roles[key];
        let old = policy
            .interfaces
            .iter()
            .find(|i| i.name == name)
            .context("legacy policy is missing its enrolled interface")?;
        let entry = NetworkInterface {
            id: mac.into(),
            mac: mac.into(),
            mac_override: None,
            name: name.into(),
            label: role.to_uppercase(),
            role: role.into(),
            enabled: true,
            mtu: inv
                .iter()
                .find(|i| i.id == mac)
                .map(|i| i.mtu)
                .unwrap_or(1500),
            ipv4_mode: if old.dhcp_client { "dhcp" } else { "static" }.into(),
            addresses: if old.dhcp_client {
                vec![]
            } else {
                old.addresses.clone()
            },
            fallback_address: None,
            dhcp_server: !old.dhcp_client && policy.dhcp.iter().any(|d| d.interface == name),
            dhcp_route_distance: None,
            dhcp_use_peer_dns: true,
            kind: ethernet(),
            parent: None,
            vlan_id: None,
            members: vec![],
            stp: true,
            bridge_vlan: None,
            bond: None,
        };
        if let Some(i) = config.interfaces.iter_mut().find(|i| i.id == mac) {
            *i = entry;
        } else {
            config.interfaces.push(entry);
        }
    }
    let selected = std::iter::once(&policy.management.interface)
        .chain(policy.management.additional_interfaces.iter())
        .collect::<BTreeSet<_>>();
    config.management.interfaces = config
        .interfaces
        .iter()
        .filter(|i| selected.contains(&i.name))
        .map(|i| i.id.clone())
        .collect();
    config.management.allow_wan = config
        .interfaces
        .iter()
        .any(|i| i.role == "wan" && config.management.interfaces.contains(&i.id));
    config.management.allowed_networks = policy.management.networks.clone();
    config.management.https_port = policy.management.https_port;
    config.validate()?;
    Ok(config)
}
fn pending_view(state: &NetworkState) -> Value {
    state
        .pending
        .as_ref()
        .map(|p| json!({"id":p.id,"deadline":p.deadline,"phase":p.phase}))
        .unwrap_or(Value::Null)
}
fn reconcile_inventory(state: &mut NetworkState, inv: &[InventoryInterface]) -> Result<()> {
    if state.config.interfaces.is_empty() && inv.iter().any(|i| i.kind == "ethernet") {
        let old = state.config.clone();
        state.config = NetworkConfig::defaults(inv);
        state.config.revision = old
            .revision
            .checked_add(1)
            .context("network revision exhausted")?;
        state.config.management.https_port = old.management.https_port;
        state.config.management.allowed_networks = old.management.allowed_networks;
        return state.config.validate();
    }
    let mut changed = false;
    for i in inv.iter().filter(|i| i.kind == "ethernet") {
        if !state.config.interfaces.iter().any(|n| n.id == i.id) {
            let mut index = state.config.interfaces.len();
            while state
                .config
                .interfaces
                .iter()
                .any(|n| n.name == format!("nic{index}"))
            {
                index += 1;
            }
            state.config.interfaces.push(NetworkInterface {
                id: i.id.clone(),
                mac: i.mac.clone(),
                mac_override: None,
                name: format!("nic{index}"),
                label: "New interface".into(),
                role: "dmz".into(),
                enabled: false,
                mtu: 1500,
                ipv4_mode: "disabled".into(),
                addresses: vec![],
                fallback_address: None,
                dhcp_server: false,
                dhcp_route_distance: None,
                dhcp_use_peer_dns: true,
                kind: ethernet(),
                parent: None,
                vlan_id: None,
                members: vec![],
                stp: true,
                bridge_vlan: None,
                bond: None,
            });
            changed = true;
        }
    }
    if changed {
        state.config.revision = state
            .config
            .revision
            .checked_add(1)
            .context("network revision exhausted")?;
        state.config.validate()?;
    }
    Ok(())
}
pub fn view(dir: &Path, policy: &Policy, live: bool) -> Result<Value> {
    let inv = if live {
        inventory()?
    } else {
        lab_inventory(dir, policy)?
    };
    let _guard = lock(dir)?;
    let mut state = load_state(dir, &inv)?;
    if state.pending.is_none() {
        let revision = state.config.revision;
        reconcile_inventory(&mut state, &inv)?;
        if state.config.revision != revision {
            storage::atomic_json(&state_path(dir), &state)?;
        }
    }
    let runtime = if live {
        storage::read_bounded(Path::new("/run/aegis/network-status.json"), LIMIT)
            .ok()
            .and_then(|v| serde_json::from_slice::<Value>(&v).ok())
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let retained_dhcp = state
        .saved_dhcp
        .iter()
        .map(|saved| {
            json!({"interface_id":saved.interface_id,
        "pool":saved.pool,"active":policy.dhcp.iter().any(|p| p.interface == saved.pool.interface)})
        })
        .collect::<Vec<_>>();
    let routing = routing::observe(dir, &state.config, &inv, live);
    let dhcp_client_controls: Vec<Value> = state.config.interfaces.iter()
        .filter(|i| matches!(i.ipv4_mode.as_str(), "dhcp" | "dhcp_fallback"))
        .map(|i| {
            let released = live && fs::symlink_metadata(manual_release_marker(&i.name))
                .map(|meta| meta.is_file() && !meta.file_type().is_symlink())
                .unwrap_or(false);
            json!({"interface_id":i.id,"name":i.name,"released":released,
                   "route_distance":i.dhcp_route_distance,"use_peer_dns":i.dhcp_use_peer_dns})
        }).collect();
    let bridge_vlan = bridge_vlan::observe(&state.config, &inv, live);
    Ok(
        json!({"config":state.config,"inventory":inv,"pending":pending_view(&state),"runtime":runtime,
        "live_apply":live,"hardware_inventory":live,"retained_dhcp":retained_dhcp,
        "routing":routing,"bridge_vlan":bridge_vlan,"dhcp_client_controls":dhcp_client_controls}),
    )
}
/// BusyBox udhcpc runtime control, authorized only through the root-owned
/// authenticated controller. Commands name stable interface IDs, not a PID,
/// process command, path, or shell supplied by the browser.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DhcpClientCommand { Renew, Release }

fn manual_release_marker(name: &str) -> PathBuf {
    Path::new("/run/aegis/dhcp-suspended").join(name)
}

#[cfg(target_os = "linux")]
fn signal_owned_udhcpc(name: &str, command: DhcpClientCommand) -> Result<bool> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    let pidfile = Path::new("/run/aegis").join(format!("udhcpc-{name}.pid"));
    let metadata = match fs::symlink_metadata(&pidfile) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink()
        || metadata.uid() != 0 || metadata.nlink() != 1 || metadata.len() > 24
        || metadata.mode() & 0o022 != 0 {
        bail!("untrusted DHCP client PID file");
    }
    let pid_text = String::from_utf8(storage::read_bounded(&pidfile, 24)?)?;
    let pid: i32 = pid_text.trim().parse().context("malformed DHCP client PID")?;
    if pid <= 1 { bail!("invalid DHCP client PID"); }
    // Pin identity before inspecting its command line. A reused numeric PID
    // cannot redirect a subsequent signal to a different process.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if raw < 0 { bail!("DHCP client is no longer running (pidfd unavailable)"); }
    let owned = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let cmdline = storage::read_bounded(
        Path::new(&format!("/proc/{pid}/cmdline")), 8192)?;
    let args = cmdline.split(|b| *b == 0).filter(|s| !s.is_empty()).collect::<Vec<_>>();
    let expected_pidfile = pidfile.to_string_lossy();
    let has_arg = |flag: &[u8], value: &[u8]| args.windows(2).any(|w| w[0] == flag && w[1] == value);
    if !args.first().is_some_and(|a| a.ends_with(b"/udhcpc") || *a == b"udhcpc".as_slice())
        || !has_arg(b"-i", name.as_bytes())
        || !has_arg(b"-p", expected_pidfile.as_bytes()) {
        bail!("DHCP PID no longer refers to the enrolled client");
    }
    let signal = match command { DhcpClientCommand::Renew => libc::SIGUSR1, DhcpClientCommand::Release => libc::SIGUSR2 };
    let result = unsafe { libc::syscall(
        libc::SYS_pidfd_send_signal, owned.as_raw_fd(), signal,
        std::ptr::null::<libc::siginfo_t>(), 0u32) };
    if result != 0 { bail!("the DHCP client could not accept the signal"); }
    Ok(true)
}

/// Manual Release deliberately lasts until Renew or reboot: a normal lease
/// deconfiguration asks the independent monitor for a restart, so the volatile
/// marker prevents that restart from silently reacquiring the released lease.
pub fn dhcp_client_action(dir: &Path, live: bool, interface_id: &str,
    command: DhcpClientCommand) -> Result<Value> {
    if !live { bail!("manual DHCP client actions require a live AEGIS appliance"); }
    if interface_id.is_empty() || interface_id.len() > 64 || interface_id.bytes().any(|b|
        !(b.is_ascii_alphanumeric() || b"_:.-".contains(&b))) {
        bail!("invalid interface identity");
    }
    // Matches the independent service's restart fence; never signal during an
    // in-flight topology change, or a pending connectivity confirmation.
    let service_guard = storage::private_file(Path::new("/run/aegis/network-service.guard"), false)?;
    fs2::FileExt::try_lock_exclusive(&service_guard)
        .context("network service is currently being configured")?;
    if Path::new("/run/aegis/network-configuring").exists() {
        bail!("finish network reconfiguration before controlling a DHCP client");
    }
    let inventory = inventory()?;
    let _guard = lock(dir)?;
    let state = load_state(dir, &inventory)?;
    if state.pending.is_some() { bail!("confirm or revert the network change first"); }
    let iface = state.config.interfaces.iter().find(|i| i.id == interface_id)
        .context("DHCP client interface not found")?;
    if !iface.enabled || !matches!(iface.ipv4_mode.as_str(), "dhcp" | "dhcp_fallback") {
        bail!("the selected interface does not have an enabled DHCP client");
    }
    if matches!(command, DhcpClientCommand::Release)
        && state.config.management.interfaces.contains(&iface.id) {
        bail!("refusing manual DHCP release on a configured management interface; use a guarded network change");
    }
    if !available_ids(&state.config, &inventory)?.contains(&iface.id) {
        bail!("selected DHCP interface is not present on the appliance");
    }
    let marker_dir = Path::new("/run/aegis/dhcp-suspended");
    let marker_meta = fs::symlink_metadata(marker_dir)
        .context("DHCP manual-control state is not initialized")?;
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        if !marker_meta.is_dir() || marker_meta.file_type().is_symlink()
            || marker_meta.uid() != 0 || marker_meta.mode() & 0o077 != 0 {
            bail!("DHCP control directory has unsafe ownership or permissions");
        }
    }
    let marker = manual_release_marker(&iface.name);
    let suspended = fs::symlink_metadata(&marker).map(|m|
        m.is_file() && !m.file_type().is_symlink()).unwrap_or(false);
    if matches!(command, DhcpClientCommand::Release) {
        if suspended { return Ok(json!({"accepted":true,"action":"release","interface":iface.name,"state":"already_released"})); }
        storage::atomic_bytes(&marker, b"released-until-renew-or-reboot\n")?;
        #[cfg(target_os = "linux")]
        let signal_result = signal_owned_udhcpc(&iface.name, command);
        #[cfg(not(target_os = "linux"))]
        let signal_result: Result<bool> = Ok(false);
        if let Err(error) = signal_result {
            fs::remove_file(&marker).ok();
            return Err(error);
        }
        storage::atomic_bytes(Path::new("/run/aegis/network-reconcile.request"),
            b"DHCP client manually released\n")?;
        return Ok(json!({"accepted":true,"action":"release","interface":iface.name,"state":"release_requested","lease_verified":false,"notice":"This DHCP client remains released until manual Renew or reboot. Network reconciliation can briefly interrupt connected clients."}));
    }
    if suspended {
        fs::remove_file(&marker)?;
        storage::atomic_bytes(Path::new("/run/aegis/network-reconcile.request"),
            b"DHCP client manual renewal requested\n")?;
        return Ok(json!({"accepted":true,"action":"renew","interface":iface.name,"state":"reacquisition_queued","lease_verified":false,"notice":"The DHCP client will restart; a new lease has not yet been verified."}));
    }
    #[cfg(target_os = "linux")]
    let signaled = signal_owned_udhcpc(&iface.name, command)?;
    #[cfg(not(target_os = "linux"))]
    let signaled = false;
    if !signaled { bail!("DHCP client is not currently running; inspect interface status"); }
    Ok(json!({"accepted":true,"action":"renew","interface":iface.name,"state":"renew_signaled","lease_verified":false,"notice":"Renewal was requested; observe the lease before treating it as acquired."}))
}

pub fn stage(
    dir: &Path,
    policy: &Policy,
    mut config: NetworkConfig,
    expected: u64,
    live: bool,
) -> Result<Value> {
    config.canonicalize();
    config.validate()?;
    let inv = if live {
        inventory()?
    } else {
        lab_inventory(dir, policy)?
    };
    let _guard = lock(dir)?;
    let mut state = load_state(dir, &inv)?;
    if state.pending.is_some() {
        bail!("a network change already awaits confirmation or rollback");
    }
    if state.config.revision != expected {
        bail!("network revision conflict; reload before saving");
    }
    let old_ids: BTreeSet<_> = state
        .config
        .interfaces
        .iter()
        .filter(|i| i.physical())
        .map(|i| &i.id)
        .collect();
    let new_ids: BTreeSet<_> = config
        .interfaces
        .iter()
        .filter(|i| i.physical())
        .map(|i| &i.id)
        .collect();
    if old_ids != new_ids {
        bail!("physical interface identities cannot be added or removed through an edit; disable a port instead");
    }
    validate_restore_inventory(&config, &inv)?;
    let mut referenced = policy.clone();
    overlay_saved_pools(&mut referenced, &state.config, &state.saved_dhcp);
    validate_deleted_references(&referenced, &state.config, &config)?;
    if live {
        let links = kernel_links()?;
        // Names currently owned by another enrolled port can be swapped. An
        // unmanaged Linux device must never be deleted or renamed to make room.
        for i in &config.interfaces {
            if let Some(link) = links.iter().find(|l| l.name == i.name) {
                let enrolled = state.config.interfaces.iter().any(|old| {
                    (old.physical()
                        && old.mac == link.mac
                        && inv.iter().any(|v| v.id == old.id && v.name == link.name))
                        || link.owned_id() == Some(old.id.as_str())
                });
                if !enrolled {
                    bail!(
                        "interface name {} belongs to an unmanaged kernel device",
                        i.name
                    )
                }
            }
        }
    }
    config.revision = expected
        .checked_add(1)
        .context("network revision exhausted")?;
    let id = runtime::new_id("network");
    let deadline = runtime::now()
        + if live {
            STARTUP_SECONDS
        } else {
            CONFIRM_SECONDS
        };
    refresh_saved_pools(&mut state.saved_dhcp, &state.config, &policy.dhcp)?;
    let pending = PendingNetwork {
        id: id.clone(),
        deadline,
        phase: if live {
            "staged".into()
        } else {
            "applied".into()
        },
        boot_id: boot_id(),
        previous: state.config.clone(),
        previous_policy: policy.clone(),
        previous_managed_protected: state.managed_protected.clone(),
        previous_applied: state.applied.clone(),
        previous_saved_dhcp: state.saved_dhcp.clone(),
    };
    state.saved_dhcp = transfer_saved_pools(&state.saved_dhcp, &state.config, &config)?;
    state.config = config;
    if !live {
        state.applied = Some(state.config.clone());
    }
    state.pending = Some(pending);
    storage::atomic_json(&state_path(dir), &state)?;
    Ok(
        json!({"commit_id":id,"revision":state.config.revision,"confirm_within_seconds":CONFIRM_SECONDS,"deadline":deadline,"startup_budget_seconds":if live {STARTUP_SECONDS} else {0},"confirmation_starts_when_ready":live,"live_apply":live,"restart_scheduled":live}),
    )
}

/// Called once the actuator has initialized all configured enforcement engines.
/// Never renew an already offered confirmation window on a service restart.
pub fn mark_ready(dir: &Path) -> Result<Option<Value>> {
    if !state_path(dir).exists() {
        return Ok(None);
    }
    let _guard = lock(dir)?;
    let mut state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    let Some(p) = state.pending.as_mut() else {
        return Ok(None);
    };
    if p.deadline <= runtime::now() || p.boot_id != boot_id() || p.phase == "rollback" {
        bail!("network startup or confirmation window expired; rollback is required");
    }
    if p.phase == "applied" {
        return Ok(None);
    }
    if p.phase != "services_starting" || state.applied.as_ref() != Some(&state.config) {
        bail!("network topology is not ready for service confirmation");
    }
    p.phase = "applied".into();
    p.deadline = runtime::now().saturating_add(CONFIRM_SECONDS);
    let receipt = json!({"id":p.id,"deadline":p.deadline,"confirm_within_seconds":CONFIRM_SECONDS,"phase":p.phase});
    storage::atomic_json(&state_path(dir), &state)?;
    Ok(Some(receipt))
}

pub fn confirm(dir: &Path, id: &str) -> Result<Value> {
    let _guard = lock(dir)?;
    let mut state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    let p = state
        .pending
        .as_ref()
        .context("no pending network change")?;
    if p.id != id || p.deadline <= runtime::now() || p.boot_id != boot_id() || p.phase != "applied"
    {
        bail!("network confirmation is stale or the new network has not finished applying");
    }
    state.pending = None;
    storage::atomic_json(&state_path(dir), &state)?;
    Ok(json!({"confirmed":true,"revision":state.config.revision}))
}
pub fn request_rollback(dir: &Path) -> Result<Value> {
    let _guard = lock(dir)?;
    let mut state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    state
        .pending
        .as_mut()
        .context("no pending network change")?
        .phase = "rollback".into();
    storage::atomic_json(&state_path(dir), &state)?;
    Ok(json!({"rollback_requested":true}))
}
pub fn pending_action(dir: &Path) -> Result<&'static str> {
    if !state_path(dir).exists() {
        return Ok("none");
    }
    let _guard = lock(dir)?;
    let state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    match state.pending {
        Some(p)
            if p.deadline <= runtime::now() || p.boot_id != boot_id() || p.phase == "rollback" =>
        {
            Ok("rollback")
        }
        Some(p) if p.phase == "staged" => Ok("apply"),
        _ => Ok("none"),
    }
}
pub fn has_pending(dir: &Path) -> Result<bool> {
    if !state_path(dir).exists() {
        return Ok(false);
    }
    let _guard = lock(dir)?;
    let state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    Ok(state.pending.is_some())
}
pub fn rollback_lab(dir: &Path) -> Result<()> {
    let _guard = lock(dir)?;
    let mut state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    if let Some(pending) = state.pending.take() {
        let revision = state
            .config
            .revision
            .checked_add(1)
            .context("network revision exhausted")?;
        state.config = pending.previous;
        state.config.revision = revision;
        state.applied = pending.previous_applied;
        state.managed_protected = pending.previous_managed_protected;
        state.saved_dhcp = pending.previous_saved_dhcp;
        storage::atomic_json(&state_path(dir), &state)?;
    }
    Ok(())
}

/// Read the saved policy for an in-process lab rollback. Live recovery opens
/// its own Runtime only after the privileged daemon has stopped.
pub fn pending_previous_policy(dir: &Path) -> Result<Option<Policy>> {
    let _guard = lock(dir)?;
    let state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    Ok(state.pending.map(|p| p.previous_policy))
}
fn rollback_locked(dir: &Path, state: &mut NetworkState) -> Result<()> {
    let Some(pending) = state.pending.take() else {
        return Ok(());
    };
    // Caller holds the network lock and the controller must be stopped. The
    // ordinary writer lock still enforces that condition for every CLI path.
    let rt = Runtime::open(dir, false, "/usr/sbin/nft".into())?;
    rt.install_network_policy(pending.previous_policy, "network_rollback")?;
    let revision = state
        .config
        .revision
        .checked_add(1)
        .context("network revision exhausted")?;
    state.config = pending.previous;
    state.config.revision = revision;
    state.applied = pending.previous_applied;
    state.managed_protected = pending.previous_managed_protected;
    state.saved_dhcp = pending.previous_saved_dhcp;
    storage::atomic_json(&state_path(dir), state)?;
    Ok(())
}
pub fn rollback(dir: &Path) -> Result<()> {
    let _guard = lock(dir)?;
    let mut state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    rollback_locked(dir, &mut state)
}
pub fn prepare(dir: &Path) -> Result<String> {
    let inv = inventory()?;
    let _guard = lock(dir)?;
    let mut state = load_state(dir, &inv)?;
    if state
        .pending
        .as_ref()
        .map(|p| p.deadline <= runtime::now() || p.boot_id != boot_id() || p.phase == "rollback")
        .unwrap_or(false)
    {
        rollback_locked(dir, &mut state)?;
    }
    if state.pending.is_none() {
        reconcile_inventory(&mut state, &inv)?;
    }
    state.config.validate()?;
    let policy: crate::runtime::Snapshot = serde_json::from_slice(&storage::read_bounded(
        &dir.join("state.json"),
        storage::MAX_STATE,
    )?)?;
    policy.policy.validate().map_err(anyhow::Error::msg)?;
    if let Some(p) = state.pending.as_mut() {
        if p.phase != "applied" {
            p.phase = "applying".into();
        }
    }
    storage::atomic_json(&state_path(dir), &state)?;
    let available = available_ids(&state.config, &inv)?;
    let mut out = String::new();
    for i in &state.config.interfaces {
        if !available.contains(&i.id) {
            continue;
        }
        out.push_str(&format!(
            "{} {} {} {} {} {} {}\n",
            if i.physical() { "device" } else { "logical" },
            i.name,
            i.effective_mac(),
            u8::from(i.enabled),
            i.mtu,
            i.role,
            i.ipv4_mode
        ));
        for address in &i.addresses {
            out.push_str(&format!("address {} {}\n", i.name, address));
        }
        if let Some(address) = &i.fallback_address {
            out.push_str(&format!("fallback {} {}\n", i.name, address));
        }
        if i.enabled && matches!(i.ipv4_mode.as_str(), "dhcp" | "dhcp_fallback") {
            if let Some(distance) = i.dhcp_route_distance {
                out.push_str(&format!("dhcp_metric {} {}\n", i.name, distance));
            }
        }
    }
    if !inv.iter().any(|i| i.kind == "ethernet") {
        out.push_str(&format!(
            "management lo {}\n",
            state.config.management.https_port
        ));
    } else {
        for id in &state.config.management.interfaces {
            let i = state
                .config
                .interfaces
                .iter()
                .find(|i| &i.id == id)
                .unwrap();
            if available.contains(&i.id) {
                out.push_str(&format!(
                    "management {} {}\n",
                    i.name, state.config.management.https_port
                ));
            }
        }
    }
    out.push_str(&format!("hostname {}\n", policy.policy.hostname));
    Ok(out)
}

pub fn observations(
    config: &NetworkConfig,
    inv: &[InventoryInterface],
    leases: &BTreeMap<String, Lease>,
) -> Result<(Vec<ObservedInterface>, Vec<String>)> {
    let mut warnings = Vec::new();
    let mut observed = Vec::new();
    let mut owned = Vec::<IpNet>::new();
    let preferred = config.management.interfaces.first();
    let mut order = config.interfaces.iter().collect::<Vec<_>>();
    order.sort_by_key(|i| (Some(&i.id) != preferred, i.role == "wan"));
    for i in order {
        let hardware = inv.iter().find(|v| v.id == i.id);
        let mut o = ObservedInterface {
            id: i.id.clone(),
            name: i.name.clone(),
            present: hardware.is_some(),
            carrier: hardware.map(|v| v.carrier).unwrap_or(false),
            addresses: vec![],
            source: "disabled".into(),
            disabled_reason: None,
            kind: i.kind.clone(),
            parent: hardware.and_then(|h| h.parent.clone()).or_else(|| {
                i.parent
                    .as_ref()
                    .and_then(|id| config.interfaces.iter().find(|p| &p.id == id))
                    .map(|p| p.name.clone())
            }),
            vlan_id: i.vlan_id,
            master: hardware.and_then(|h| h.master.clone()).or_else(|| {
                config
                    .interfaces
                    .iter()
                    .find(|b| b.members.contains(&i.id))
                    .map(|b| b.name.clone())
            }),
        };
        if i.enabled {
            if let Some(h) = hardware {
                if h.name != i.name {
                    bail!(
                        "interface {} was not renamed to its configured name",
                        h.name
                    );
                }
                if i.ipv4_mode != "disabled" {
                    o.addresses = h
                        .addresses
                        .iter()
                        .filter(|v| host_address(v).is_ok())
                        .cloned()
                        .collect();
                }
                o.source = if i.ipv4_mode == "disabled" {
                    "disabled"
                } else if i.ipv4_mode == "static" {
                    "static"
                } else {
                    "unassigned"
                }
                .into();
                if let Some(lease) = leases.get(&i.name) {
                    if lease.interface == i.name
                        && o.addresses.contains(&lease.address)
                        && ["dhcp", "fallback", "static"].contains(&lease.source.as_str())
                    {
                        if (lease.source == "fallback"
                            && i.fallback_address.as_ref() == Some(&lease.address))
                            || (lease.source == "dhcp"
                                && ["dhcp", "dhcp_fallback"].contains(&i.ipv4_mode.as_str()))
                            || (lease.source == "static" && i.ipv4_mode == "static")
                        {
                            o.source = lease.source.clone();
                        }
                    }
                }
                let nets = o
                    .addresses
                    .iter()
                    .map(|v| host_address(v))
                    .collect::<Result<Vec<_>>>()?;
                if nets.iter().any(|n| {
                    owned
                        .iter()
                        .any(|other| n.contains(&other.addr()) || other.contains(&n.addr()))
                }) {
                    let message=format!("{} has an overlapping learned subnet; this port is held down to preserve management",i.name);
                    warnings.push(message.clone());
                    o.disabled_reason = Some(message);
                    o.addresses.clear();
                    o.source = "conflict".into();
                } else {
                    owned.extend(nets);
                }
            } else {
                o.disabled_reason = Some(
                    if i.physical() {
                        "configured hardware is missing"
                    } else {
                        "logical interface or its hardware dependencies are missing"
                    }
                    .into(),
                );
            }
        }
        observed.push(o);
    }
    observed.sort_by_key(|o| {
        config
            .interfaces
            .iter()
            .position(|i| i.id == o.id)
            .unwrap_or(usize::MAX)
    });
    Ok((observed, warnings))
}
fn reference_map(previous: &NetworkConfig, next: &NetworkConfig) -> BTreeMap<String, String> {
    let mut map = previous
        .interfaces
        .iter()
        .filter_map(|old| {
            next.interfaces
                .iter()
                .find(|n| n.id == old.id)
                .map(|n| (old.name.clone(), n.name.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let same_l3 = |old: &NetworkInterface, new: &NetworkInterface| {
        old.enabled
            && new.enabled
            && ["static", "dhcp_fallback"].contains(&old.ipv4_mode.as_str())
            && old.ipv4_mode == new.ipv4_mode
            && old.role == new.role
            && old.addresses == new.addresses
            && old.fallback_address == new.fallback_address
    };
    for old in &previous.interfaces {
        if let Some(new) = next.interfaces.iter().find(|n| n.id == old.id) {
            if new.ipv4_mode == "disabled" {
                if let Some(bridge) = next
                    .interfaces
                    .iter()
                    .find(|b| matches!(b.kind.as_str(), "bridge" | "bond") && b.members.contains(&old.id) && same_l3(old, b))
                {
                    map.insert(old.name.clone(), bridge.name.clone());
                }
            }
        } else if matches!(old.kind.as_str(), "bridge" | "bond") {
            let candidates = next
                .interfaces
                .iter()
                .filter(|n| {
                    old.members.contains(&n.id)
                        && !next.interfaces.iter().any(|b| b.members.contains(&n.id))
                        && same_l3(old, n)
                })
                .collect::<Vec<_>>();
            if candidates.len() == 1 {
                map.insert(old.name.clone(), candidates[0].name.clone());
            }
        }
    }
    map
}

fn manual_reference(p: &Policy, name: &str) -> bool {
    p.rules.iter().any(|r| {
        !r.id.starts_with("auto-route-") && (r.in_interface == name || r.out_interface == name)
    }) || p.nat.iter().any(|r| {
        !r.id.starts_with("auto-nat-") && (r.in_interface == name || r.out_interface == name)
    }) || p.raw.iter().any(|r| r.interface == name)
        || p.mangle.iter().any(|r| r.interface == name)
        || p.service_ports.iter().any(|r| r.in_interface == name)
        || (p.dns.listen_mode == "manual" && p.dns.listen_interfaces.iter().any(|n| n == name))
        || p.dhcp.iter().any(|d| d.interface == name)
        || p.dhcp_reservations.iter().any(|d| d.interface == name)
        || p.ips.interfaces.iter().any(|n| n == name)
        || crate::extensions::references_interface(p, name)
}

fn validate_deleted_references(
    policy: &Policy,
    previous: &NetworkConfig,
    next: &NetworkConfig,
) -> Result<()> {
    let map = reference_map(previous, next);
    for old in &previous.interfaces {
        let new = next.interfaces.iter().find(|n| n.id == old.id);
        let deleted = new.is_none();
        let becoming_member = old.ipv4_mode != "disabled"
            && new
                .map(|n| {
                    n.ipv4_mode == "disabled"
                        && next.interfaces.iter().any(|b| b.members.contains(&n.id))
                })
                .unwrap_or(false);
        let transferred = map
            .get(&old.name)
            .map(|name| new.map(|n| name != &n.name).unwrap_or(true))
            .unwrap_or(false);
        if (deleted || becoming_member) && !transferred && manual_reference(policy, &old.name) {
            bail!("{} still has policy or service references; transfer its exact addressing to the bridge or remove those references before deleting/reassigning it", old.name);
        }
    }
    Ok(())
}

fn rename_references(p: &mut Policy, previous: &NetworkConfig, next: &NetworkConfig) {
    let map = reference_map(previous, next);
    // Generated IDs encode interface MACs. An exact L3 transfer must carry
    // operator enable/log/match controls and evaluation position to the new
    // identity, just as a name-only rename does.
    let mut generated = BTreeMap::new();
    for old_lan in previous.interfaces.iter().filter(|i| i.role == "lan") {
        for old_wan in previous.interfaces.iter().filter(|i| i.role == "wan") {
            let Some(lan) = map.get(&old_lan.name).and_then(|name| {
                next.interfaces
                    .iter()
                    .find(|i| &i.name == name && i.role == "lan")
            }) else {
                continue;
            };
            let Some(wan) = map.get(&old_wan.name).and_then(|name| {
                next.interfaces
                    .iter()
                    .find(|i| &i.name == name && i.role == "wan")
            }) else {
                continue;
            };
            for prefix in ["auto-route", "auto-nat"] {
                generated.insert(
                    format!(
                        "{prefix}-{}-{}",
                        old_lan.effective_mac().replace(':', ""),
                        old_wan.effective_mac().replace(':', "")
                    ),
                    format!(
                        "{prefix}-{}-{}",
                        lan.effective_mac().replace(':', ""),
                        wan.effective_mac().replace(':', "")
                    ),
                );
            }
        }
    }
    let rename = |name: &mut String| {
        if let Some(new) = map.get(name) {
            *name = new.clone();
        }
    };
    for r in &mut p.rules {
        if let Some(id) = generated.get(&r.id) {
            r.id = id.clone();
        }
        rename(&mut r.in_interface);
        rename(&mut r.out_interface);
    }
    for n in &mut p.nat {
        if let Some(id) = generated.get(&n.id) {
            n.id = id.clone();
        }
        rename(&mut n.in_interface);
        rename(&mut n.out_interface);
    }
    for r in &mut p.raw {
        rename(&mut r.interface);
    }
    for r in &mut p.mangle {
        rename(&mut r.interface);
    }
    for r in &mut p.service_ports {
        rename(&mut r.in_interface);
    }
    for i in &mut p.dns.listen_interfaces {
        rename(i);
    }
    for d in &mut p.dhcp {
        rename(&mut d.interface);
    }
    for d in &mut p.dhcp_reservations {
        rename(&mut d.interface);
    }
    for i in &mut p.ips.interfaces {
        rename(i);
    }
    let devices = previous
        .interfaces
        .iter()
        .filter_map(|old| {
            next.interfaces
                .iter()
                .find(|new| new.id == old.id)
                .map(|new| (old.name.clone(), new.name.clone()))
        })
        .collect();
    crate::extensions::rename_interfaces(p, &map, &devices);
}
fn automatic_pool(name: &str, address: &str) -> Result<Option<DhcpPool>> {
    let IpNet::V4(net) = host_address(address)? else {
        return Ok(None);
    };
    if net.prefix_len() > 29 {
        return Ok(None);
    }
    let low = u32::from(net.network()) + 1;
    let high = u32::from(net.broadcast()) - 1;
    let gateway = u32::from(net.addr());
    let (mut start, mut end) = if high - low >= 198 {
        (low + 99, low + 198)
    } else {
        (low, high)
    };
    if (start..=end).contains(&gateway) {
        if gateway - start >= end - gateway {
            end = gateway - 1;
        } else {
            start = gateway + 1;
        }
    }
    if start > end {
        return Ok(None);
    }
    Ok(Some(DhcpPool {
        interface: name.into(),
        start: Ipv4Addr::from(start).to_string(),
        end: Ipv4Addr::from(end).to_string(),
        lease_seconds: 43200,
        gateway: net.addr().to_string(),
        dns_servers: vec![net.addr().to_string()],
        domain_name: None,
        ntp_servers: vec![],
        classless_routes: vec![],
    }))
}

fn configured_pool_address<'a>(
    interface: &'a NetworkInterface,
    pool: &DhcpPool,
) -> Option<&'a str> {
    // Disabling a configured server must not discard its custom pool. This
    // function validates retained configuration, not current service activity.
    if interface.role == "wan" {
        return None;
    }
    interface
        .addresses
        .iter()
        .chain(interface.fallback_address.iter())
        .find_map(|address| {
            let net = host_address(address).ok()?;
            (net.addr().is_ipv4()
                && net.addr().to_string() == pool.gateway
                && pool
                    .start
                    .parse::<IpAddr>()
                    .map(|ip| net.contains(&ip))
                    .unwrap_or(false)
                && pool
                    .end
                    .parse::<IpAddr>()
                    .map(|ip| net.contains(&ip))
                    .unwrap_or(false))
            .then_some(address.as_str())
        })
}

fn validate_saved_pools(config: &NetworkConfig, pools: &[SavedDhcpPool]) -> Result<()> {
    if pools.len() > 32 {
        bail!("too many retained DHCP scopes")
    }
    let mut seen = BTreeSet::new();
    for saved in pools {
        let interface = config
            .interfaces
            .iter()
            .find(|i| i.id == saved.interface_id)
            .context("retained DHCP scope references an unknown interface")?;
        let address = configured_pool_address(interface, &saved.pool)
            .context("retained DHCP scope no longer fits its configured static/fallback network")?;
        if saved.pool.interface != interface.name || !seen.insert(&saved.interface_id) {
            bail!("retained DHCP scope has a stale name or duplicate identity");
        }
        // Use the same complete DHCP validation as active service policy, one
        // scope at a time: disabled ports may intentionally share address space.
        let mut policy = Policy::example();
        policy.interfaces = vec![Interface {
            name: interface.name.clone(),
            zone: interface.role.clone(),
            addresses: vec![address.into()],
            dhcp_client: false,
        }];
        policy.management.interface = interface.name.clone();
        policy.rules.clear();
        policy.nat.clear();
        policy.ai.allowed_zones = vec![interface.role.clone()];
        policy.dns.enabled = false;
        policy.dns.listen_interfaces.clear();
        policy.dns.upstream_servers.clear();
        policy.dns.local_records.clear();
        policy.dhcp = vec![saved.pool.clone()];
        policy.ips.interfaces = vec![interface.name.clone()];
        policy.validate().map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

/// Backup validation uses the same typed cache schema and pool validator as
/// restart/recovery, including stable identity, scope, bounds and extra fields.
pub fn validate_saved_dhcp_json(config: &NetworkConfig, value: &Value) -> Result<()> {
    config.validate()?;
    let pools: Vec<SavedDhcpPool> = serde_json::from_value(value.clone())?;
    validate_saved_pools(config, &pools)
}

fn refresh_saved_pools(
    saved: &mut Vec<SavedDhcpPool>,
    config: &NetworkConfig,
    active: &[DhcpPool],
) -> Result<()> {
    saved.retain(|s| {
        config
            .interfaces
            .iter()
            .find(|i| i.id == s.interface_id)
            .and_then(|i| configured_pool_address(i, &s.pool))
            .is_some()
    });
    for pool in active {
        let Some(interface) = config.interfaces.iter().find(|i| i.name == pool.interface) else {
            continue;
        };
        let Some(address) = configured_pool_address(interface, pool) else {
            continue;
        };
        saved.retain(|s| s.interface_id != interface.id);
        // Ordinary defaults need no extra state and keep legacy physical JSON
        // unchanged. Custom options/ranges must survive a temporary DHCP lease.
        if automatic_pool(&interface.name, address)?.as_ref() != Some(pool) {
            saved.push(SavedDhcpPool {
                interface_id: interface.id.clone(),
                pool: pool.clone(),
            });
        }
    }
    validate_saved_pools(config, saved)
}

fn transfer_saved_pools(
    saved: &[SavedDhcpPool],
    previous: &NetworkConfig,
    next: &NetworkConfig,
) -> Result<Vec<SavedDhcpPool>> {
    let map = reference_map(previous, next);
    let mut transferred = Vec::new();
    for saved in saved {
        let Some(old) = previous
            .interfaces
            .iter()
            .find(|i| i.id == saved.interface_id)
        else {
            continue;
        };
        let Some(interface) = map
            .get(&old.name)
            .and_then(|name| next.interfaces.iter().find(|i| &i.name == name))
        else {
            continue;
        };
        let mut pool = saved.pool.clone();
        pool.interface = interface.name.clone();
        if configured_pool_address(interface, &pool).is_some() {
            transferred.push(SavedDhcpPool {
                interface_id: interface.id.clone(),
                pool,
            });
        }
    }
    validate_saved_pools(next, &transferred)?;
    Ok(transferred)
}

fn overlay_saved_pools(policy: &mut Policy, config: &NetworkConfig, saved: &[SavedDhcpPool]) {
    for saved in saved {
        if let Some(interface) = config
            .interfaces
            .iter()
            .find(|i| i.id == saved.interface_id)
        {
            if !policy.dhcp.iter().any(|p| p.interface == interface.name) {
                let mut pool = saved.pool.clone();
                pool.interface = interface.name.clone();
                policy.dhcp.push(pool);
            }
        }
    }
}

/// Stage explicit service edits without confusing an upstream DHCP lease with
/// an operator deleting a scope. Called after network::stage and before commit.
pub fn record_service_pools(dir: &Path, candidate: &Policy) -> Result<()> {
    candidate.validate().map_err(anyhow::Error::msg)?;
    let _guard = lock(dir)?;
    let mut state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    state.config.validate()?;
    let pending = state
        .pending
        .as_ref()
        .context("service pool recording needs a pending network transaction")?;
    let removed = pending
        .previous_policy
        .dhcp
        .iter()
        .filter(|old| {
            !candidate
                .dhcp
                .iter()
                .any(|new| new.interface == old.interface)
        })
        .map(|p| p.interface.clone())
        .collect::<BTreeSet<_>>();
    state
        .saved_dhcp
        .retain(|s| !removed.contains(&s.pool.interface));
    refresh_saved_pools(&mut state.saved_dhcp, &state.config, &candidate.dhcp)?;
    storage::atomic_json(&state_path(dir), &state)
}

/// Produce an effective lab policy without touching host interfaces or state.
/// Static/fallback addressing is deterministic; an unchanged DHCP port may
/// reuse its prior lab observation, but a lease is never invented for a new port.
pub fn preview_lab_policy(dir: &Path, policy: &Policy, config: &NetworkConfig) -> Result<Policy> {
    config.validate()?;
    let _guard = lock(dir)?;
    let inv = lab_inventory(dir, policy)?;
    let state = if state_path(dir).exists() {
        Some(serde_json::from_slice::<NetworkState>(
            &storage::read_bounded(&state_path(dir), storage::MAX_STATE)?,
        )?)
    } else {
        None
    };
    let previous = state
        .as_ref()
        .map(|s| s.config.clone())
        .unwrap_or_else(|| NetworkConfig::defaults(&inv));
    validate_restore_inventory(config, &inv)?;
    let mut saved = state
        .as_ref()
        .map(|s| s.saved_dhcp.clone())
        .unwrap_or_default();
    refresh_saved_pools(&mut saved, &previous, &policy.dhcp)?;
    let mut referenced = policy.clone();
    overlay_saved_pools(&mut referenced, &previous, &saved);
    validate_deleted_references(&referenced, &previous, config)?;
    let saved = transfer_saved_pools(&saved, &previous, config)?;
    let available = available_ids(config, &inv)?;
    let mut observed_inventory = Vec::new();
    let mut leases = BTreeMap::new();
    for (index, interface) in config.interfaces.iter().enumerate() {
        if !available.contains(&interface.id) {
            continue;
        }
        let old = previous.interfaces.iter().find(|i| i.id == interface.id);
        let same_link = old.filter(|o| {
            o.kind == interface.kind
                && o.parent == interface.parent
                && o.vlan_id == interface.vlan_id
                && o.members == interface.members
                && o.ipv4_mode == interface.ipv4_mode
        });
        let old_policy =
            same_link.and_then(|o| policy.interfaces.iter().find(|p| p.name == o.name));
        let mut addresses = vec![];
        let mut source = "disabled";
        if interface.enabled {
            match interface.ipv4_mode.as_str() {
                "static" => {
                    addresses = interface.addresses.clone();
                    source = "static";
                }
                "dhcp" | "dhcp_fallback" => {
                    if let Some(p) = old_policy.filter(|p| p.dhcp_client && !p.addresses.is_empty())
                    {
                        addresses = p.addresses.clone();
                        source = "dhcp";
                    } else if let Some(address) = &interface.fallback_address {
                        addresses.push(address.clone());
                        source = "fallback";
                    } else {
                        source = "unassigned";
                    }
                }
                _ => {}
            }
        }
        if let Some(address) = addresses.first() {
            leases.insert(
                interface.name.clone(),
                Lease {
                    interface: interface.name.clone(),
                    address: address.clone(),
                    router: String::new(),
                    dns: vec![],
                    source: source.into(),
                },
            );
        }
        observed_inventory.push(InventoryInterface {
            id: interface.id.clone(),
            mac: interface.effective_mac(),
            name: interface.name.clone(),
            ifindex: index as u32 + 1,
            device_path: "lab-preview; no host hardware inspection".into(),
            carrier: false,
            mtu: interface.mtu,
            addresses,
            kind: interface.kind.clone(),
            parent: interface
                .parent
                .as_ref()
                .and_then(|id| config.interfaces.iter().find(|p| &p.id == id))
                .map(|p| p.name.clone()),
            vlan_id: interface.vlan_id,
            master: config
                .interfaces
                .iter()
                .find(|b| b.members.contains(&interface.id))
                .map(|b| b.name.clone()),
            operstate: "unknown".into(),
        });
    }
    let (observed, _) = observations(config, &observed_inventory, &leases)?;
    let mut base = policy.clone();
    if state.as_ref().and_then(|s| s.applied.as_ref()).is_none() {
        let factory = Policy::example();
        base.rules.retain(|r| !factory.rules.contains(r));
        base.nat.retain(|r| !factory.nat.contains(r));
    }
    let protected = state
        .as_ref()
        .map(|s| s.managed_protected.as_slice())
        .unwrap_or(&[]);
    let (effective, _, _) = effective_policy_with_saved(
        &base,
        config,
        Some(&previous),
        &observed,
        &leases,
        protected,
        &saved,
    )?;
    Ok(effective)
}

/// Runtime calls this only for its non-enforcing lab transaction, before
/// committing the previewed policy. The pending snapshot retains the old list
/// so any commit or audit failure can restore it through the usual rollback.
pub fn record_lab_applied(dir: &Path, policy: &Policy) -> Result<()> {
    policy.validate().map_err(anyhow::Error::msg)?;
    let _guard = lock(dir)?;
    let mut state: NetworkState = serde_json::from_slice(&storage::read_bounded(
        &state_path(dir),
        storage::MAX_STATE,
    )?)?;
    state.config.validate()?;
    let pending = state
        .pending
        .as_ref()
        .context("lab policy recording requires a pending network transaction")?;
    if pending.phase != "applied"
        || pending.boot_id != boot_id()
        || state.applied.as_ref() != Some(&state.config)
    {
        bail!("lab network candidate has not finished applying");
    }
    let policy_names = policy
        .interfaces
        .iter()
        .map(|i| &i.name)
        .collect::<BTreeSet<_>>();
    let config_names = state
        .config
        .interfaces
        .iter()
        .map(|i| &i.name)
        .collect::<BTreeSet<_>>();
    if !config_names.is_empty() && policy_names != config_names {
        bail!("lab policy does not describe the staged network interfaces");
    }
    state.managed_protected = policy
        .interfaces
        .iter()
        .flat_map(|i| &i.addresses)
        .map(|a| {
            host_address(a)
                .map(|n| format!("{}/{}", n.addr(), if n.addr().is_ipv4() { 32 } else { 128 }))
        })
        .collect::<Result<BTreeSet<_>>>()?
        .into_iter()
        .collect();
    refresh_saved_pools(&mut state.saved_dhcp, &state.config, &policy.dhcp)?;
    storage::atomic_json(&state_path(dir), &state)
}

pub fn effective_policy(
    base: &Policy,
    config: &NetworkConfig,
    previous: Option<&NetworkConfig>,
    observed: &[ObservedInterface],
    leases: &BTreeMap<String, Lease>,
    old_protected: &[String],
) -> Result<(Policy, Vec<String>, bool)> {
    effective_policy_with_saved(base, config, previous, observed, leases, old_protected, &[])
}

fn effective_policy_with_saved(
    base: &Policy,
    config: &NetworkConfig,
    previous: Option<&NetworkConfig>,
    observed: &[ObservedInterface],
    leases: &BTreeMap<String, Lease>,
    old_protected: &[String],
    saved: &[SavedDhcpPool],
) -> Result<(Policy, Vec<String>, bool)> {
    config.validate()?;
    validate_saved_pools(config, saved)?;
    let mut p = base.clone();
    p.sdwan = config.sdwan.clone();
    if let Some(previous) = previous {
        rename_references(&mut p, previous, config);
    }
    overlay_saved_pools(&mut p, config, saved);
    let rule_positions = p
        .rules
        .iter()
        .enumerate()
        .map(|(n, r)| (r.id.clone(), n))
        .collect::<BTreeMap<_, _>>();
    let nat_positions = p
        .nat
        .iter()
        .enumerate()
        .map(|(n, r)| (r.id.clone(), n))
        .collect::<BTreeMap<_, _>>();
    // On first automatic boot replace only the original factory templates.
    if previous.is_none() {
        let factory = Policy::example();
        p.rules.retain(|r| !factory.rules.contains(r));
        p.nat.retain(|n| !factory.nat.contains(n));
    }
    let old_rules = p
        .rules
        .iter()
        .filter(|r| r.id.starts_with("auto-route-"))
        .map(|r| (r.id.clone(), r.clone()))
        .collect::<BTreeMap<_, _>>();
    let old_nat = p
        .nat
        .iter()
        .filter(|r| r.id.starts_with("auto-nat-"))
        .map(|r| (r.id.clone(), r.clone()))
        .collect::<BTreeMap<_, _>>();
    p.rules.retain(|r| !r.id.starts_with("auto-route-"));
    p.nat.retain(|r| !r.id.starts_with("auto-nat-"));
    let obs = |id: &str| observed.iter().find(|o| o.id == id);
    p.interfaces = config
        .interfaces
        .iter()
        .map(|i| {
            let o = obs(&i.id);
            Interface {
                name: i.name.clone(),
                zone: i.role.clone(),
                addresses: o.map(|o| o.addresses.clone()).unwrap_or_default(),
                dhcp_client: i.enabled
                    && o.map(|o| {
                        o.present
                            && o.disabled_reason.is_none()
                            && (i.ipv4_mode == "dhcp" || o.source == "dhcp")
                    })
                    .unwrap_or(false),
            }
        })
        .collect();
    if p.interfaces.is_empty() {
        p.interfaces = vec![Interface {
            name: "lan0".into(),
            zone: "lan".into(),
            addresses: vec!["192.168.0.1/24".into()],
            dhcp_client: false,
        }];
        p.rules.clear();
        p.nat.clear();
        p.raw.clear();
        p.mangle.clear();
        p.service_ports.clear();
    }
    let usable = |i: &&NetworkInterface| {
        i.enabled
            && obs(&i.id)
                .map(|o| o.present && o.disabled_reason.is_none() && !o.addresses.is_empty())
                .unwrap_or(false)
    };
    let lans = config
        .interfaces
        .iter()
        .filter(|i| i.role == "lan")
        .filter(usable)
        .collect::<Vec<_>>();
    let services = config
        .interfaces
        .iter()
        .filter(|i| i.role != "wan")
        .filter(usable)
        .collect::<Vec<_>>();
    let wans = config
        .interfaces
        .iter()
        .filter(|i| i.role == "wan")
        .filter(usable)
        .collect::<Vec<_>>();
    let forwarding =
        !lans.is_empty() && !wans.is_empty() && !observed.iter().any(|o| o.source == "conflict");
    for lan in &lans {
        for wan in &wans {
            let source = obs(&lan.id)
                .unwrap()
                .addresses
                .iter()
                .filter_map(|a| a.parse::<IpNet>().ok())
                .find(|n| n.addr().is_ipv4());
            let Some(source) = source else { continue };
            let id = format!(
                "auto-route-{}-{}",
                lan.effective_mac().replace(':', ""),
                wan.effective_mac().replace(':', "")
            );
            let mut rule = old_rules.get(&id).cloned().unwrap_or(Rule {
                id: id.clone(),
                name: format!("{} to {}", lan.label, wan.label),
                chain: "forward".into(),
                action: "accept".into(),
                family: "ip".into(),
                source: String::new(),
                destination: String::new(),
                in_interface: lan.name.clone(),
                out_interface: wan.name.clone(),
                protocol: "any".into(),
                source_ports: vec![],
                destination_ports: vec![],
                connection_states: vec![],
                source_port_ranges: vec![],
                destination_port_ranges: vec![],
                log: false,
                enabled: true,
            });
            rule.source = source.trunc().to_string();
            rule.in_interface = lan.name.clone();
            rule.out_interface = wan.name.clone();
            p.rules.push(rule);
            let id = format!(
                "auto-nat-{}-{}",
                lan.effective_mac().replace(':', ""),
                wan.effective_mac().replace(':', "")
            );
            let mut nat = old_nat.get(&id).cloned().unwrap_or(NatRule {
                id: id.clone(),
                kind: "masquerade".into(),
                source: String::new(),
                destination: String::new(),
                in_interface: String::new(),
                out_interface: wan.name.clone(),
                protocol: "any".into(),
                destination_port: None,
                to_address: String::new(),
                to_port: None,
                enabled: true,
            });
            nat.source = source.trunc().to_string();
            nat.out_interface = wan.name.clone();
            p.nat.push(nat);
        }
    }
    let management = config
        .management
        .interfaces
        .iter()
        .filter_map(|id| config.interfaces.iter().find(|i| &i.id == id))
        .filter(usable)
        .map(|i| i.name.clone())
        .collect::<Vec<_>>();
    if !config.interfaces.is_empty() && management.is_empty() {
        bail!("no configured management interface acquired an address");
    }
    p.management.interface = management.first().cloned().unwrap_or_else(|| "lan0".into());
    // Reconcile generated entries in their prior evaluation positions. A reboot
    // or interface rename must not move operator rules across an allow rule.
    p.rules
        .sort_by_key(|r| rule_positions.get(&r.id).copied().unwrap_or(usize::MAX));
    p.nat
        .sort_by_key(|r| nat_positions.get(&r.id).copied().unwrap_or(usize::MAX));
    p.management.additional_interfaces = management.iter().skip(1).cloned().collect();
    p.management.networks = config.management.allowed_networks.clone();
    p.management.https_port = config.management.https_port;
    if p.dns.listen_mode == "automatic" {
        p.dns.listen_interfaces = services.iter().map(|i| i.name.clone()).collect();
    }
    // Preserve the configured system-resolver intent before automatic LAN
    // listener selection changes the server's effective enabled state.
    p.dns.client_enabled = Some(base.dns.system_resolver_enabled());
    p.dns.enabled = base.dns.enabled && !p.dns.listen_interfaces.is_empty();
    let addresses = p
        .interfaces
        .iter()
        .flat_map(|i| i.addresses.iter())
        .filter_map(|s| s.parse::<IpNet>().ok())
        .map(|n| n.addr())
        .collect::<BTreeSet<_>>();
    let mut dns = Vec::<String>::new();
    for i in wans.iter().chain(lans.iter()) {
        if let Some(lease) = leases.get(&i.name) {
            if i.dhcp_use_peer_dns && obs(&i.id).map(|o| o.source.as_str()) == Some("dhcp") {
                for server in &lease.dns {
                    if let Ok(ip) = server.parse::<IpAddr>() {
                        if !ip.is_loopback()
                            && !ip.is_unspecified()
                            && !ip.is_multicast()
                            && !addresses.contains(&ip)
                            && !dns.contains(server)
                        {
                            dns.push(server.clone());
                        }
                    }
                }
            }
        }
    }
    if p.dns.upstream_mode == "dhcp" {
        if !dns.is_empty() {
            p.dns.upstream_servers = dns.into_iter().take(8).collect();
        }
        p.dns.upstream_servers.retain(|s| {
            s.parse::<IpAddr>()
                .map(|a| !addresses.contains(&a))
                .unwrap_or(false)
        });
        if (p.dns.enabled || p.dns.system_resolver_enabled()) && p.dns.upstream_servers.is_empty() {
            p.dns.upstream_servers = ["1.1.1.1", "9.9.9.9"]
                .into_iter()
                .filter(|s| !addresses.contains(&s.parse::<IpAddr>().unwrap()))
                .map(String::from)
                .collect();
        }
    }
    let old_pools = p.dhcp.clone();
    p.dhcp.clear();
    for i in &services {
        if i.dhcp_server {
            let o = obs(&i.id).unwrap();
            if ["static", "fallback"].contains(&o.source.as_str()) {
                if let Some(address) = o.addresses.iter().find(|a| {
                    a.parse::<IpNet>()
                        .map(|n| n.addr().is_ipv4())
                        .unwrap_or(false)
                }) {
                    let automatic = automatic_pool(&i.name, address)?;
                    let compatible = old_pools.iter().find(|d| {
                        d.interface == i.name
                            && host_address(address)
                                .map(|n| {
                                    d.gateway == n.addr().to_string()
                                        && d.start
                                            .parse::<IpAddr>()
                                            .map(|a| n.contains(&a))
                                            .unwrap_or(false)
                                        && d.end
                                            .parse::<IpAddr>()
                                            .map(|a| n.contains(&a))
                                            .unwrap_or(false)
                                })
                                .unwrap_or(false)
                    });
                    if let Some(pool) = compatible.cloned().or(automatic) {
                        p.dhcp.push(pool);
                    }
                }
            }
        }
    }
    let local_name = format!("{}.{}", p.hostname, p.dns.local_domain);
    p.dns.local_records.retain(|r| {
        r.name != local_name
            && !(r.name == "aegis.home.arpa"
                && (addresses.iter().any(|a| a.to_string() == r.address)
                    || old_protected.iter().any(|n| {
                        n.parse::<IpNet>()
                            .map(|n| n.addr().to_string() == r.address)
                            .unwrap_or(false)
                    })))
    });
    if let Some(i) = p
        .interfaces
        .iter()
        .find(|i| i.name == p.management.interface)
    {
        if let Some(address) = i.addresses.first().and_then(|a| a.parse::<IpNet>().ok()) {
            p.dns.local_records.push(DnsRecord {
                name: local_name,
                address: address.addr().to_string(),
            });
        }
    }
    p.ai.protected_networks
        .retain(|n| !old_protected.contains(n));
    let managed = addresses
        .iter()
        .map(|a| format!("{a}/{}", if a.is_ipv4() { 32 } else { 128 }))
        .collect::<Vec<_>>();
    for n in &managed {
        if !p.ai.protected_networks.contains(n) {
            p.ai.protected_networks.push(n.clone());
        }
    }
    let zones = p
        .effective_interfaces()
        .iter()
        .filter(|i| !i.addresses.is_empty())
        .map(|i| i.zone.clone())
        .collect::<BTreeSet<_>>();
    p.ai.allowed_zones.retain(|z| zones.contains(z));
    if p.ai.allowed_zones.is_empty() {
        p.ai.allowed_zones.push(
            p.interfaces
                .iter()
                .find(|i| i.name == p.management.interface)
                .unwrap()
                .zone
                .clone(),
        );
        p.ai.mode = "observe".into();
    }
    let names = p
        .effective_interfaces()
        .iter()
        .map(|i| i.name.clone())
        .collect::<BTreeSet<_>>();
    p.ips.interfaces.retain(|n| names.contains(n));
    if !p.ips.enabled && p.ips.interfaces.is_empty() {
        p.ips.interfaces.push(p.management.interface.clone());
    }
    p.validate().map_err(anyhow::Error::msg)?;
    policy::compile_nft(&p, &[], runtime::now()).map_err(anyhow::Error::msg)?;
    policy::compile_dnsmasq(&p).map_err(anyhow::Error::msg)?;
    policy::compile_dhcpv6(&p).map_err(anyhow::Error::msg)?;
    policy::compile_system_dns(&p).map_err(anyhow::Error::msg)?;
    Ok((p, managed, forwarding))
}
pub fn effective(dir: &Path) -> Result<String> {
    let inv = inventory()?;
    let _guard = lock(dir)?;
    let mut state = load_state(dir, &inv)?;
    let mut leases = BTreeMap::new();
    for i in &state.config.interfaces {
        if let Ok(bytes) = storage::read_bounded(
            &Path::new("/run/aegis/leases").join(format!("{}.json", i.name)),
            16 * 1024,
        ) {
            if let Ok(lease) = serde_json::from_slice::<Lease>(&bytes) {
                if lease.dns.len() <= 8 {
                    leases.insert(i.name.clone(), lease);
                }
            }
        }
    }
    let (observed, warnings) = observations(&state.config, &inv, &leases)?;
    let rt = Runtime::open(dir, false, "/usr/sbin/nft".into())?;
    let base = rt.snapshot()?.policy;
    let (p, managed, forwarding) = effective_policy_with_saved(
        &base,
        &state.config,
        state.applied.as_ref(),
        &observed,
        &leases,
        &state.managed_protected,
        &state.saved_dhcp,
    )?;
    rt.install_network_policy(p.clone(), "network_effective")?;
    state.applied = Some(state.config.clone());
    state.managed_protected = managed;
    refresh_saved_pools(&mut state.saved_dhcp, &state.config, &p.dhcp)?;
    if let Some(p) = state.pending.as_mut() {
        if p.phase != "applied" {
            p.phase = "services_starting".into();
        }
    }
    storage::atomic_json(&state_path(dir), &state)?;
    let mut out = String::new();
    let mut management_address = "127.0.0.1".to_owned();
    let mut management_interface = "lo".to_owned();
    for name in
        std::iter::once(&p.management.interface).chain(p.management.additional_interfaces.iter())
    {
        if let Some(o) = observed.iter().find(|o| &o.name == name) {
            if let Some(address) = o
                .addresses
                .iter()
                .filter_map(|a| a.parse::<IpNet>().ok())
                .find(|n| n.addr().is_ipv4())
            {
                if management_interface == "lo" {
                    management_interface = name.clone();
                    management_address = address.addr().to_string();
                }
                out.push_str(&format!(
                    "management {} {}\nmanagement_address {} {}\n",
                    name,
                    p.management.https_port,
                    name,
                    address.addr()
                ));
            }
        }
    }
    if inv.is_empty() {
        out.push_str(&format!(
            "management lo {}\nmanagement_address lo 127.0.0.1\n",
            p.management.https_port
        ));
    }
    for o in &observed {
        if o.source == "conflict" {
            out.push_str(&format!("disable {}\n", o.name));
        }
    }
    let ipv6 = crate::extensions::ipv6_forwarding_required(
        &p,
        forwarding,
        observed.iter().any(|o| o.source == "conflict"),
    );
    out.push_str(&format!(
        "hostname {}\ndnsmasq {}\ndhcpv6 {}\nsystem_dns {}\nforwarding {}\nipv6_forwarding {}\nips {} {}\n",
        p.hostname,
        u8::from(crate::extensions::dnsmasq_required(&p)),
        u8::from(crate::extensions::dhcpv6_required(&p)),
        u8::from(p.dns.dedicated_system_resolver_enabled()),
        u8::from(forwarding),
        u8::from(ipv6),
        u8::from(p.ips.enabled),
        p.ips.queue_num
    ));
    let mode = if inv.is_empty() {
        "offline"
    } else if !warnings.is_empty() {
        "conflict"
    } else if forwarding {
        "router"
    } else {
        "lan_only"
    };
    let source = observed
        .iter()
        .find(|o| o.name == management_interface)
        .map(|o| o.source.as_str())
        .unwrap_or("loopback");
    let message = if warnings.is_empty() {
        format!("Automatic networking is active. Management address source: {source}. Interface settings are available in the web console.")
    } else {
        warnings.join("; ")
    };
    storage::atomic_json(
        Path::new("/run/aegis/startup.json"),
        &json!({"mode":mode,"management_interface":management_interface,"management_address":management_address,"management_port":p.management.https_port,"message":message,"interfaces":inv.iter().map(|i|json!({"name":i.name,"mac":i.mac})).collect::<Vec<_>>()}),
    )?;
    storage::atomic_json(
        Path::new("/run/aegis/network-status.json"),
        &json!({"mode":mode,"interfaces":observed,"warnings":warnings,"forwarding_enabled":forwarding,"ipv6_forwarding_enabled":ipv6,"management_address":management_address,"management_interface":management_interface,"management_port":p.management.https_port,"address_source":source}),
    )?;
    Ok(out)
}
