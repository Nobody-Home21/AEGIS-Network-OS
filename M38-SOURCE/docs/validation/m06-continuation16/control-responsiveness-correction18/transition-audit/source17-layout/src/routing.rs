//! AEGIS-owned main-table routes and read-only kernel observations.
//!
//! Protocol 242 is reserved locally by AEGIS, not claimed as a globally
//! assigned routing protocol. An exact, write-ahead selector journal is also
//! required before a route is eligible for removal. The journal is live kernel
//! ownership under /run/aegis/routing/net-<namespace>/, outside exchanged backup
//! state banks. It survives service/restore rollback within one boot, expires
//! on reboot, and is never exported as portable configuration. Unknown routes,
//! including unknown protocol-242 routes, are never adopted, replaced, or flushed.
use super::{host_address, ip_request, valid_observed_name, InventoryInterface, NetworkConfig};
use crate::storage;
use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const PROTOCOL: u8 = 242;
const MAX_ROUTES: usize = 64;
const MAX_OBSERVED: usize = 1024;
const JOURNAL: &str = "routes-owned.json";
const JOURNAL_ROOT: &str = "/run/aegis/routing";

fn unicast() -> String {
    "unicast".into()
}
fn is_unicast(v: &String) -> bool {
    v == "unicast"
}
fn is_false(v: &bool) -> bool {
    !v
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StaticRoute {
    pub id: String,
    pub enabled: bool,
    pub destination: String,
    pub interface_id: Option<String>,
    pub gateway: Option<String>,
    pub metric: u32,
    #[serde(default = "unicast", skip_serializing_if = "is_unicast")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub onlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct OwnedRoute {
    family: u8,
    destination: String,
    interface_id: Option<String>,
    interface: Option<String>,
    gateway: Option<String>,
    metric: u32,
    kind: String,
    onlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    boot_id: String,
    routes: Vec<OwnedRoute>,
}

#[derive(Debug, Clone, Serialize)]
struct ObservedRoute {
    family: u8,
    destination: String,
    interface: Option<String>,
    gateway: Option<String>,
    metric: u32,
    kind: String,
    protocol: Value,
    scope: Option<String>,
    preferred_source: Option<String>,
    flags: Vec<String>,
    multipath: bool,
}

fn family(net: &IpNet) -> u8 {
    if net.addr().is_ipv4() {
        4
    } else {
        6
    }
}
fn valid_kind(kind: &str) -> bool {
    ["unicast", "blackhole", "unreachable", "prohibit"].contains(&kind)
}
fn valid_gateway(value: &str) -> Result<IpAddr> {
    let ip: IpAddr = value
        .parse()
        .context("route gateway must be a numeric IP address")?;
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_loopback()
        || matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.octets()[0] == 0)
    {
        bail!("invalid route gateway");
    }
    Ok(ip)
}
fn is_subnet_broadcast(gateway: IpAddr, address: &str) -> bool {
    matches!(
        (gateway, address.parse::<IpNet>()),
        (IpAddr::V4(gateway), Ok(IpNet::V4(network)))
            if network.prefix_len() < 31 && gateway == network.broadcast()
    )
}
fn destination(value: &str) -> Result<IpNet> {
    let net: IpNet = value
        .parse()
        .context("route destination must be an IPv4 or IPv6 CIDR")?;
    if net.trunc().to_string() != value {
        bail!("route destination must be a canonical network CIDR");
    }
    Ok(net)
}

pub fn validate(config: &NetworkConfig) -> Result<()> {
    if config.routes.len() > MAX_ROUTES {
        bail!("at most 64 static routes are supported");
    }
    let mut ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for route in &config.routes {
        if route.id.is_empty()
            || route.id.len() > 64
            || !route
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !ids.insert(&route.id)
        {
            bail!("invalid or duplicate static route ID");
        }
        let net = destination(&route.destination)?;
        if !valid_kind(&route.kind) || route.metric > 1_000_000 {
            bail!("unsupported route kind or metric outside 0-1000000");
        }
        if family(&net) == 6 && route.metric == 0 {
            bail!("IPv6 metrics must be 1-1000000; Linux normalizes metric zero to 1024");
        }
        if !keys.insert((family(&net), &route.destination, route.metric)) {
            bail!("duplicate static destination/metric; multipath routing is not configured by these controls");
        }
        if route.kind != "unicast" {
            if route.interface_id.is_some() || route.gateway.is_some() || route.onlink {
                bail!("discard/reject routes do not accept an interface, gateway or onlink flag");
            }
            continue;
        }
        let id = route
            .interface_id
            .as_ref()
            .context("unicast routes require a stable interface selection")?;
        let interface = config
            .interfaces
            .iter()
            .find(|i| &i.id == id)
            .context("route interface is unknown")?;
        if route.enabled
            && (!interface.enabled
                || interface.ipv4_mode == "disabled"
                || config.interfaces.iter().any(|i| i.members.contains(id)))
        {
            bail!("enabled routes require an enabled layer-3 interface, not a bridge member");
        }
        if let Some(value) = &route.gateway {
            let gateway = valid_gateway(value)?;
            if gateway.is_ipv4() != net.addr().is_ipv4() {
                bail!("route gateway and destination families differ");
            }
            if config
                .interfaces
                .iter()
                .flat_map(|i| i.addresses.iter().chain(i.fallback_address.iter()))
                .any(|a| {
                    host_address(a)
                        .map(|n| n.addr() == gateway)
                        .unwrap_or(false)
                })
            {
                bail!("route gateway is an appliance address");
            }
            if config
                .interfaces
                .iter()
                .flat_map(|i| i.addresses.iter().chain(i.fallback_address.iter()))
                .any(|address| is_subnet_broadcast(gateway, address))
            {
                bail!("route gateway is a configured interface subnet broadcast; onlink does not make it a usable next hop");
            }
            if route.enabled
                && interface.ipv4_mode == "static"
                && !route.onlink
                && !matches!(gateway, IpAddr::V6(v) if v.is_unicast_link_local())
                && !interface.addresses.iter().any(|a| {
                    host_address(a)
                        .map(|n| n.contains(&gateway))
                        .unwrap_or(false)
                })
            {
                bail!("route gateway is not on the selected static interface; deliberate off-subnet gateways require onlink");
            }
        } else if route.onlink {
            bail!("onlink is meaningful only for a route with a gateway");
        }
        if family(&net) == 6 && interface.mtu < 1280 {
            bail!("IPv6 routes require an interface MTU of at least 1280");
        }
    }
    Ok(())
}

fn projected(route: &StaticRoute, config: &NetworkConfig) -> Result<OwnedRoute> {
    let net = destination(&route.destination)?;
    Ok(OwnedRoute {
        family: family(&net),
        destination: route.destination.clone(),
        interface_id: route.interface_id.clone(),
        interface: route
            .interface_id
            .as_ref()
            .map(|id| {
                config
                    .interfaces
                    .iter()
                    .find(|i| &i.id == id)
                    .map(|i| i.name.clone())
                    .context("route interface is missing")
            })
            .transpose()?,
        gateway: route
            .gateway
            .as_ref()
            .map(|g| valid_gateway(g).map(|g| g.to_string()))
            .transpose()?,
        metric: route.metric,
        kind: route.kind.clone(),
        onlink: route.onlink,
    })
}

fn validate_owned(route: &OwnedRoute) -> Result<()> {
    let net = destination(&route.destination)?;
    if family(&net) != route.family
        || !valid_kind(&route.kind)
        || route.metric > 1_000_000
        || (route.family == 6 && route.metric == 0)
    {
        bail!("invalid owned-route journal entry");
    }
    if let Some(name) = &route.interface {
        if !super::valid_name(name) {
            bail!("invalid owned route interface name");
        }
    }
    if route.kind == "unicast" {
        if route.interface.is_none()
            || !route.interface_id.as_ref().is_some_and(|id| {
                super::valid_mac(id)
                    || super::valid_logical_id(id, "vlan")
                    || super::valid_logical_id(id, "bridge")
            })
        {
            bail!("owned unicast route has no valid stable interface identity");
        }
        if let Some(gateway) = &route.gateway {
            if valid_gateway(gateway)?.is_ipv4() != net.addr().is_ipv4() {
                bail!("owned gateway family mismatch");
            }
        } else if route.onlink {
            bail!("owned onlink route has no gateway");
        }
    } else if route.interface_id.is_some()
        || route.interface.is_some()
        || route.gateway.is_some()
        || route.onlink
    {
        bail!("invalid owned reject-route selectors");
    }
    Ok(())
}

fn valid_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn current_boot_id() -> Result<String> {
    let bytes = storage::read_bounded(Path::new("/proc/sys/kernel/random/boot_id"), 64)?;
    let id = std::str::from_utf8(&bytes)?.trim();
    if !valid_boot_id(id) {
        bail!("kernel boot identity unavailable for route ownership");
    }
    Ok(id.to_owned())
}

fn journal_directory() -> Result<PathBuf> {
    let namespace = fs::read_link("/proc/self/ns/net")?;
    let inode: u64 = namespace
        .to_str()
        .and_then(|v| v.strip_prefix("net:["))
        .and_then(|v| v.strip_suffix(']'))
        .context("kernel network namespace identity unavailable")?
        .parse()?;
    if inode == 0 {
        bail!("invalid kernel network namespace identity");
    }
    Ok(Path::new(JOURNAL_ROOT).join(format!("net-{inode}")))
}

fn load_journal(dir: &Path, boot: &str) -> Result<Journal> {
    let path = dir.join(JOURNAL);
    if !path.exists() {
        return Ok(Journal {
            schema_version: 1,
            boot_id: boot.to_owned(),
            routes: vec![],
        });
    }
    let journal: Journal = serde_json::from_slice(&storage::read_bounded(&path, 128 * 1024)?)?;
    if journal.schema_version != 1
        || !valid_boot_id(&journal.boot_id)
        || journal.routes.len() > MAX_ROUTES * 2
    {
        bail!("invalid owned-route journal");
    }
    let mut seen = BTreeSet::new();
    for route in &journal.routes {
        validate_owned(route)?;
        if !seen.insert(route) {
            bail!("duplicate owned-route journal entry");
        }
    }
    Ok(journal)
}

/// Kernel routes follow interface renames without changing their protocol.
/// Rebind only from the same boot's stable physical/logical identity inventory;
/// a reused old name must never redirect a deletion toward a different port.
fn current_ownership(
    journal: &Journal,
    boot: &str,
    inventory: &[InventoryInterface],
) -> Vec<OwnedRoute> {
    if journal.boot_id != boot {
        return vec![];
    }
    journal
        .routes
        .iter()
        .filter_map(|route| {
            let mut route = route.clone();
            if let Some(id) = &route.interface_id {
                let live = inventory.iter().find(|i| &i.id == id)?;
                route.interface = Some(live.name.clone());
            }
            Some(route)
        })
        .collect()
}

fn protocol_owned(value: &Value) -> bool {
    value.as_u64() == Some(PROTOCOL.into()) || value.as_str() == Some("242")
}
fn same_key(a: &OwnedRoute, b: &ObservedRoute) -> bool {
    a.family == b.family && a.destination == b.destination && a.metric == b.metric
}
fn exact(a: &OwnedRoute, b: &ObservedRoute) -> bool {
    same_key(a, b)
        && (a.interface == b.interface
            || (a.kind != "unicast"
                && a.interface.is_none()
                && b.interface.as_deref() == Some("lo")))
        && a.gateway == b.gateway
        && a.kind == b.kind
        && a.onlink == b.flags.iter().any(|f| f == "onlink")
        && !b.multipath
        && protocol_owned(&b.protocol)
}

fn parse_routes(bytes: &[u8], family: u8) -> Result<Vec<ObservedRoute>> {
    let records: Vec<Value> = serde_json::from_slice(bytes)?;
    if records.len() > MAX_OBSERVED {
        bail!("kernel route inventory exceeds 1024 rows");
    }
    let mut out = Vec::new();
    for r in records {
        let text = r["dst"].as_str().unwrap_or("default");
        let destination = if text == "default" {
            if family == 4 {
                "0.0.0.0/0".into()
            } else {
                "::/0".into()
            }
        } else if text.contains('/') {
            text.parse::<IpNet>()
                .context("invalid observed route prefix")?
                .trunc()
                .to_string()
        } else {
            format!("{text}/{}", if family == 4 { 32 } else { 128 })
        };
        let parsed: IpNet = destination
            .parse()
            .context("invalid observed route destination")?;
        if parsed.addr().is_ipv4() != (family == 4) {
            bail!("observed route family mismatch");
        }
        let interface = r["dev"].as_str().map(String::from);
        if interface
            .as_ref()
            .is_some_and(|v| v != "lo" && !valid_observed_name(v))
        {
            bail!("invalid observed route device");
        }
        let gateway = r["gateway"]
            .as_str()
            .map(|s| s.parse::<IpAddr>().map(|v| v.to_string()))
            .transpose()?;
        let metric = match r.get("metric") {
            None => 0,
            Some(v) => v
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .context("invalid observed route metric")?,
        };
        let kind = r["type"].as_str().unwrap_or("unicast").to_owned();
        if kind.len() > 32 {
            bail!("invalid observed route type");
        }
        let flags = r["flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .take(16)
            .map(|s| s.chars().take(64).collect())
            .collect();
        out.push(ObservedRoute {
            family,
            destination,
            interface,
            gateway,
            metric,
            kind,
            protocol: r
                .get("protocol")
                .cloned()
                .filter(|v| v.as_u64().is_some() || v.as_str().is_some_and(|s| s.len() <= 32))
                .unwrap_or(Value::Null),
            scope: r["scope"].as_str().map(|s| s.chars().take(32).collect()),
            preferred_source: r["prefsrc"]
                .as_str()
                .filter(|s| s.parse::<IpAddr>().is_ok())
                .map(String::from),
            flags,
            multipath: r.get("nexthops").is_some() || r.get("multipath").is_some(),
        });
    }
    Ok(out)
}
fn read_routes() -> Result<Vec<ObservedRoute>> {
    let mut out = Vec::new();
    for family in [4, 6] {
        out.extend(parse_routes(
            &ip_request(&[
                "-j".into(),
                format!("-{family}"),
                "route".into(),
                "show".into(),
                "table".into(),
                "main".into(),
            ])?,
            family,
        )?);
    }
    if out.len() > MAX_OBSERVED {
        bail!("combined kernel route inventory exceeds 1024 rows");
    }
    Ok(out)
}
fn route_args(route: &OwnedRoute, operation: &str) -> Vec<String> {
    let mut args = vec![
        format!("-{}", route.family),
        "route".into(),
        operation.into(),
        route.kind.clone(),
        route.destination.clone(),
    ];
    if let Some(gateway) = &route.gateway {
        args.extend(["via".into(), gateway.clone()]);
    }
    if let Some(interface) = &route.interface {
        args.extend(["dev".into(), interface.clone()]);
    }
    args.extend([
        "metric".into(),
        route.metric.to_string(),
        "proto".into(),
        PROTOCOL.to_string(),
        "table".into(),
        "main".into(),
    ]);
    if route.onlink {
        args.push("onlink".into());
    }
    args
}

fn eligibility(
    route: &StaticRoute,
    config: &NetworkConfig,
    inventory: &[InventoryInterface],
) -> Result<Option<&'static str>> {
    if !route.enabled {
        return Ok(Some("disabled"));
    }
    if route.kind != "unicast" {
        return Ok(None);
    }
    let id = route
        .interface_id
        .as_ref()
        .context("route interface is missing")?;
    let configured = config
        .interfaces
        .iter()
        .find(|i| &i.id == id)
        .context("route interface missing")?;
    let Some(live) = inventory
        .iter()
        .find(|i| &i.id == id && i.name == configured.name)
    else {
        return Ok(Some("interface_unavailable"));
    };
    let net = destination(&route.destination)?;
    if !live.addresses.iter().any(|a| {
        a.parse::<IpNet>()
            .map(|a| a.addr().is_ipv4() == net.addr().is_ipv4())
            .unwrap_or(false)
    }) && !route.gateway.as_ref().is_some_and(
        |g| matches!(g.parse::<IpAddr>(),Ok(IpAddr::V6(v)) if v.is_unicast_link_local()),
    ) {
        return Ok(Some("interface_unaddressed"));
    }
    if let Some(gateway) = &route.gateway {
        let gateway = valid_gateway(gateway)?;
        if inventory.iter().flat_map(|i| &i.addresses).any(|a| {
            a.parse::<IpNet>()
                .map(|n| n.addr() == gateway)
                .unwrap_or(false)
        }) {
            bail!("route gateway resolves to an appliance address");
        }
        if inventory
            .iter()
            .flat_map(|i| &i.addresses)
            .any(|address| is_subnet_broadcast(gateway, address))
        {
            return Ok(Some("gateway_is_subnet_broadcast"));
        }
        if !route.onlink
            && !matches!(gateway, IpAddr::V6(v) if v.is_unicast_link_local())
            && !live.addresses.iter().any(|a| {
                a.parse::<IpNet>()
                    .map(|n| n.contains(&gateway))
                    .unwrap_or(false)
            })
        {
            return Ok(Some("gateway_not_on_link"));
        }
    }
    Ok(None)
}

#[derive(Debug)]
struct Plan {
    remove: Vec<OwnedRoute>,
    add: Vec<OwnedRoute>,
}
fn plan(desired: &[OwnedRoute], journal: &[OwnedRoute], current: &[ObservedRoute]) -> Result<Plan> {
    for wanted in desired {
        for existing in current.iter().filter(|r| same_key(wanted, r)) {
            if !journal.iter().any(|owned| exact(owned, existing)) {
                bail!("static route destination/metric collides with an unowned kernel route; choose a different metric");
            }
        }
    }
    Ok(Plan {
        remove: journal
            .iter()
            .filter(|r| !desired.contains(r) && current.iter().any(|o| exact(r, o)))
            .cloned()
            .collect(),
        add: desired
            .iter()
            .filter(|r| !current.iter().any(|o| exact(r, o)))
            .cloned()
            .collect(),
    })
}

fn run_plan(
    work: &Plan,
    confirmed: &[OwnedRoute],
    mut execute: impl FnMut(&[String]) -> Result<()>,
    mut save_failure: impl FnMut(&[OwnedRoute]) -> Result<()>,
) -> Result<()> {
    let mut confirmed = confirmed.to_vec();
    for (operation, routes) in [("del", &work.remove), ("add", &work.add)] {
        for route in routes {
            if let Err(error) = execute(&route_args(route, operation)) {
                // A returned failure is not proof that an attempted route is
                // ours. Keep only earlier observed/successful ownership, so a
                // concurrent EEXIST or unattempted add cannot be adopted later.
                if let Err(save) = save_failure(&confirmed) {
                    return Err(
                        error.context(format!("route ownership recovery also failed: {save}"))
                    );
                }
                return Err(error);
            }
            if operation == "del" {
                confirmed.retain(|r| r != route);
            } else if !confirmed.contains(route) {
                confirmed.push(route.clone());
            }
        }
    }
    Ok(())
}

pub fn apply(
    _state_dir: &Path,
    config: &NetworkConfig,
    inventory: &[InventoryInterface],
) -> Result<()> {
    crate::maintenance::require_appliance()?;
    config.validate()?;
    let dir = journal_directory()?;
    storage::private_dir(Path::new(JOURNAL_ROOT))?;
    storage::private_dir(&dir)?;
    let lock = storage::private_file(&dir.join("routes.lock"), false)?;
    fs2::FileExt::try_lock_exclusive(&lock)
        .context("route reconciliation is already in progress")?;
    let started = Instant::now();
    let deadline = || -> Result<()> {
        if started.elapsed() > Duration::from_secs(20) {
            bail!("static route reconciliation deadline exceeded");
        }
        Ok(())
    };
    let boot = current_boot_id()?;
    let journal = load_journal(&dir, &boot)?;
    let owned = current_ownership(&journal, &boot, inventory);
    let mut desired = Vec::new();
    for route in &config.routes {
        if eligibility(route, config, inventory)?.is_none() {
            desired.push(projected(route, config)?);
        }
    }
    let current = read_routes()?;
    let work = plan(&desired, &owned, &current)?;
    // Persist intent before creating any kernel route. If the process dies
    // after an add, the exact selector remains available for guarded recovery.
    // Drop intents that no longer exist in the kernel before extending the
    // write-ahead journal. Repeated interrupted attempts cannot accumulate
    // stale selectors beyond the two bounded generations.
    let mut retained = owned
        .iter()
        .filter(|r| current.iter().any(|o| exact(r, o)))
        .cloned()
        .collect::<Vec<_>>();
    for route in &desired {
        if !retained.contains(route) {
            retained.push(route.clone());
        }
    }
    storage::atomic_json(
        &dir.join(JOURNAL),
        &Journal {
            schema_version: 1,
            boot_id: boot.clone(),
            routes: retained,
        },
    )?;
    run_plan(
        &work,
        &owned
            .iter()
            .filter(|r| current.iter().any(|o| exact(r, o)))
            .cloned()
            .collect::<Vec<_>>(),
        |args| {
            deadline()?;
            ip_request(args).map(|_| ())
        },
        |confirmed| {
            storage::atomic_json(
                &dir.join(JOURNAL),
                &Journal {
                    schema_version: 1,
                    boot_id: boot.clone(),
                    routes: confirmed.to_vec(),
                },
            )
        },
    )?;
    deadline()?;
    let final_routes = read_routes()?;
    if desired
        .iter()
        .any(|r| !final_routes.iter().any(|o| exact(r, o)))
        || work
            .remove
            .iter()
            .any(|r| final_routes.iter().any(|o| exact(r, o)))
    {
        bail!("static route reconciliation failed kernel readback");
    }
    storage::atomic_json(
        &dir.join(JOURNAL),
        &Journal {
            schema_version: 1,
            boot_id: boot,
            routes: desired,
        },
    )?;
    Ok(())
}

fn neighbors() -> Result<Value> {
    let bytes = ip_request(&["-j", "neigh", "show"].map(String::from))?;
    let rows: Vec<Value> = serde_json::from_slice(&bytes)?;
    if rows.len() > MAX_OBSERVED {
        bail!("neighbor table exceeds 1024 rows");
    }
    let mut entries = Vec::new();
    for row in rows {
        let address: IpAddr = row["dst"]
            .as_str()
            .context("neighbor address missing")?
            .parse()?;
        let interface = row["dev"]
            .as_str()
            .filter(|s| valid_observed_name(s))
            .context("invalid neighbor device")?;
        let mac = row["lladdr"]
            .as_str()
            .filter(|s| s.len() == 17 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b':'));
        let state = if let Some(states) = row["state"].as_array() {
            states
                .iter()
                .filter_map(Value::as_str)
                .take(8)
                .map(|s| s.chars().take(32).collect::<String>())
                .collect::<Vec<_>>()
        } else {
            row["state"]
                .as_str()
                .map(|s| vec![s.chars().take(32).collect()])
                .unwrap_or_default()
        };
        entries.push(json!({"address":address,"family":if address.is_ipv4(){4}else{6},"interface":interface,"mac":mac,"state":state}));
    }
    Ok(json!({"available":true,"entries":entries}))
}

pub fn observe(
    _state_dir: &Path,
    config: &NetworkConfig,
    inventory: &[InventoryInterface],
    live: bool,
) -> Value {
    if !live {
        return json!({"available":false,"reason":"lab_mode","table":"main","configured":config.routes.iter().map(|r|json!({"id":r.id,"status":if r.enabled{"not_observed"}else{"disabled"},"installed":Value::Null})).collect::<Vec<_>>(),"routes":[],"neighbors":{"available":false,"reason":"lab_mode","entries":[]}});
    }
    let neighbors=neighbors().unwrap_or_else(|_|json!({"available":false,"reason":"kernel_neighbor_observation_unavailable","entries":[]}));
    let Ok(current) = read_routes() else {
        return json!({"available":false,"reason":"kernel_route_observation_unavailable","table":"main","routes":[],"configured":[],"neighbors":neighbors});
    };
    let journal = current_boot_id()
        .and_then(|boot| {
            journal_directory()
                .and_then(|dir| load_journal(&dir, &boot))
                .map(|j| current_ownership(&j, &boot, inventory))
        })
        .ok();
    let observed = current
        .iter()
        .map(|r| {
            let mut value = serde_json::to_value(r).unwrap();
            value["owned"] = json!(journal
                .as_ref()
                .is_some_and(|j| j.iter().any(|o| exact(o, r))));
            value
        })
        .collect::<Vec<_>>();
    let configured = config
        .routes
        .iter()
        .map(|route| {
            let projected = projected(route, config).ok();
            let kernel_match = projected
                .as_ref()
                .is_some_and(|p| current.iter().any(|r| exact(p, r)));
            let installed = kernel_match
                && projected
                    .as_ref()
                    .is_some_and(|p| journal.as_ref().is_some_and(|j| j.contains(p)));
            let status = if !route.enabled {
                "disabled"
            } else if installed {
                "installed"
            } else if kernel_match {
                "ownership_conflict"
            } else {
                eligibility(route, config, inventory)
                    .ok()
                    .flatten()
                    .unwrap_or("not_installed")
            };
            json!({"id":route.id,"status":status,"installed":installed,"kernel_match":kernel_match})
        })
        .collect::<Vec<_>>();
    json!({"available":true,"table":"main","protocol_reservation":PROTOCOL,"journal_available":journal.is_some(),"routes":observed,"configured":configured,"neighbors":neighbors,"scope":"Observed installation is not a forwarding-path or gateway-health guarantee"})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(proto: Value, gateway: &str, metric: u32) -> ObservedRoute {
        ObservedRoute {
            family: 4,
            destination: "198.51.100.0/24".into(),
            interface: Some("wan0".into()),
            gateway: Some(gateway.into()),
            metric,
            kind: "unicast".into(),
            protocol: proto,
            scope: None,
            preferred_source: None,
            flags: vec![],
            multipath: false,
        }
    }
    fn owned() -> OwnedRoute {
        OwnedRoute {
            family: 4,
            destination: "198.51.100.0/24".into(),
            interface_id: Some("52:54:00:12:34:01".into()),
            interface: Some("wan0".into()),
            gateway: Some("192.0.2.1".into()),
            metric: 100,
            kind: "unicast".into(),
            onlink: false,
        }
    }
    #[test]
    fn only_exact_journal_routes_are_removed() {
        let ours = owned();
        let mut changed = ours.clone();
        changed.gateway = Some("192.0.2.9".into());
        let current = vec![
            row(json!(242), "192.0.2.1", 100),
            row(json!("dhcp"), "192.0.2.2", 200),
            row(json!(242), "192.0.2.3", 300),
        ];
        let p = plan(&[], &[ours.clone()], &current).unwrap();
        assert_eq!(p.remove, vec![ours]);
        assert!(plan(&[], &[changed], &current).unwrap().remove.is_empty());
    }
    #[test]
    fn unknown_same_protocol_and_foreign_collisions_are_never_adopted() {
        for protocol in [json!(242), json!("242"), json!("dhcp"), json!("static")] {
            assert!(plan(&[owned()], &[], &[row(protocol, "192.0.2.1", 100)]).is_err());
        }
        let p = plan(&[owned()], &[], &[row(json!("dhcp"), "192.0.2.1", 200)]).unwrap();
        assert_eq!(p.add.len(), 1);
        assert!(p.remove.is_empty());
    }
    #[test]
    fn changed_owned_gateway_removes_then_adds_without_replace_or_flush() {
        let old = owned();
        let mut new = old.clone();
        new.gateway = Some("192.0.2.2".into());
        let p = plan(
            &[new.clone()],
            &[old.clone()],
            &[row(json!(242), "192.0.2.1", 100)],
        )
        .unwrap();
        assert_eq!(p.remove, vec![old.clone()]);
        assert_eq!(p.add, vec![new.clone()]);
        assert_eq!(route_args(&new, "add")[2], "add");
        assert_eq!(route_args(&old, "del")[2], "del");
    }
    #[test]
    fn route_observations_preserve_origin_and_bound_malformed_data() {
        let rows=parse_routes(br#"[{"dst":"default","gateway":"192.0.2.1","dev":"wan0","protocol":"dhcp","metric":100,"flags":[]}]"#,4).unwrap();
        assert_eq!(rows[0].destination, "0.0.0.0/0");
        assert_eq!(rows[0].protocol, "dhcp");
        assert!(parse_routes(br#"[{"dst":"::/0"}]"#, 4).is_err());
        assert!(parse_routes(br#"[{"dst":"198.51.100.0/24","metric":-1}]"#, 4).is_err());
        assert!(parse_routes(br#"[{"dst":"198.51.100.0/24","dev":"wan0\nflush"}]"#, 4).is_err());
    }

    fn inventory(name: &str, id: &str) -> InventoryInterface {
        serde_json::from_value(json!({
            "id":id,"mac":id,"name":name,"ifindex":2,"device_path":"/devices/pci/1",
            "carrier":true,"mtu":1500,"addresses":["192.0.2.3/24"]
        }))
        .unwrap()
    }

    fn dhcp_route() -> (NetworkConfig, Vec<InventoryInterface>) {
        let inventory = vec![inventory("lan0", "52:54:00:12:34:01")];
        let mut config = NetworkConfig::defaults(&inventory);
        config.interfaces[0].ipv4_mode = "dhcp".into();
        config.interfaces[0].fallback_address = None;
        config.interfaces[0].dhcp_server = false;
        config.routes.push(StaticRoute {
            id: "office".into(),
            enabled: true,
            destination: "198.51.100.0/24".into(),
            interface_id: Some(config.interfaces[0].id.clone()),
            gateway: Some("192.0.2.255".into()),
            metric: 100,
            kind: "unicast".into(),
            onlink: false,
        });
        (config, inventory)
    }

    #[test]
    fn observed_dhcp_broadcast_defers_and_withdraws_only_the_owned_route() {
        let (mut config, mut inventory) = dhcp_route();
        for onlink in [false, true] {
            config.routes[0].onlink = onlink;
            config.validate().unwrap();
            inventory[0].addresses = vec!["192.0.2.3/24".into()];
            assert_eq!(
                eligibility(&config.routes[0], &config, &inventory).unwrap(),
                Some("gateway_is_subnet_broadcast")
            );

            // A DHCP prefix can change after a route was installed. Deferral
            // withdraws that exact owned route without touching a same-protocol
            // entry that belongs to another writer.
            let owned = projected(&config.routes[0], &config).unwrap();
            let mut previous = row(json!(242), "192.0.2.255", 100);
            previous.interface = Some("lan0".into());
            if onlink {
                previous.flags.push("onlink".into());
            }
            let mut foreign = previous.clone();
            foreign.metric = 200;
            let work = plan(&[], &[owned.clone()], &[previous, foreign]).unwrap();
            assert_eq!(work.remove, vec![owned]);
            assert!(work.add.is_empty());

            // The same final octet is an ordinary host in this wider subnet.
            inventory[0].addresses = vec!["192.0.2.3/23".into()];
            assert_eq!(
                eligibility(&config.routes[0], &config, &inventory).unwrap(),
                None
            );
        }
        // Linux's main/local-table gateway check also sees broadcasts on
        // another interface; an explicit onlink flag cannot bypass that.
        let mut other = self::inventory("other0", "52:54:00:12:34:02");
        other.addresses = vec!["172.16.0.1/24".into()];
        inventory.push(other);
        config.routes[0].gateway = Some("172.16.0.255".into());
        config.routes[0].onlink = true;
        config.validate().unwrap();
        assert_eq!(
            eligibility(&config.routes[0], &config, &inventory).unwrap(),
            Some("gateway_is_subnet_broadcast")
        );
    }

    #[test]
    fn observed_point_to_point_and_host_prefixes_do_not_create_broadcasts() {
        let (mut config, mut inventory) = dhcp_route();
        for (address, gateway, onlink) in [
            ("192.0.2.254/31", "192.0.2.255", false),
            ("192.0.2.255/31", "192.0.2.254", false),
            ("192.0.2.1/32", "192.0.2.255", true),
            ("192.0.2.255/32", "192.0.2.254", true),
        ] {
            inventory[0].addresses = vec![address.into()];
            config.routes[0].gateway = Some(gateway.into());
            config.routes[0].onlink = onlink;
            assert_eq!(
                eligibility(&config.routes[0], &config, &inventory).unwrap(),
                None,
                "rejected usable host {gateway} on {address}"
            );
        }
        config.routes[0].onlink = false;
        assert_eq!(
            eligibility(&config.routes[0], &config, &inventory).unwrap(),
            Some("gateway_not_on_link")
        );
        config.routes[0].onlink = true;
        config.routes[0].gateway = Some("192.0.2.255".into());
        assert!(eligibility(&config.routes[0], &config, &inventory).is_err());
    }

    #[test]
    fn journal_ownership_expires_across_boot_and_follows_stable_identity_on_rename() {
        let boot = "11111111-1111-1111-1111-111111111111";
        let journal = Journal {
            schema_version: 1,
            boot_id: boot.into(),
            routes: vec![owned()],
        };
        let inv = vec![inventory("uplink", "52:54:00:12:34:01")];
        let scoped = current_ownership(&journal, boot, &inv);
        assert_eq!(scoped[0].interface.as_deref(), Some("uplink"));
        let mut renamed = row(json!(242), "192.0.2.1", 100);
        renamed.interface = Some("uplink".into());
        let unchanged = plan(&scoped, &scoped, &[renamed.clone()]).unwrap();
        assert!(unchanged.add.is_empty() && unchanged.remove.is_empty());
        let stale = current_ownership(&journal, "22222222-2222-2222-2222-222222222222", &inv);
        assert!(stale.is_empty());
        assert!(plan(&scoped, &stale, &[renamed]).is_err());
        assert!(
            current_ownership(&journal, boot, &[inventory("wan0", "52:54:00:12:34:99")]).is_empty(),
            "a reused old name cannot establish interface ownership"
        );
    }

    #[test]
    fn ipv6_reject_routes_match_kernel_loopback_device_without_managing_loopback() {
        let route = OwnedRoute {
            family: 6,
            destination: "2001:db8:99::/64".into(),
            interface_id: None,
            interface: None,
            gateway: None,
            metric: 73,
            kind: "blackhole".into(),
            onlink: false,
        };
        validate_owned(&route).unwrap();
        let rows = parse_routes(br#"[{"type":"blackhole","dst":"2001:db8:99::/64","dev":"lo","protocol":"242","metric":73,"flags":[]}]"#,6).unwrap();
        assert!(exact(&route, &rows[0]));
        assert!(!route_args(&route, "del").contains(&"dev".into()));
        let mut normalized = route;
        normalized.metric = 0;
        assert!(validate_owned(&normalized).is_err());
    }

    #[test]
    fn malformed_or_duplicate_journal_is_rejected_before_any_route_command() {
        let dir = tempfile::tempdir().unwrap();
        let boot = "11111111-1111-1111-1111-111111111111";
        let mut journal = Journal {
            schema_version: 1,
            boot_id: boot.into(),
            routes: vec![owned()],
        };
        storage::atomic_json(&dir.path().join(JOURNAL), &journal).unwrap();
        assert_eq!(load_journal(dir.path(), boot).unwrap().routes.len(), 1);
        journal.routes.push(owned());
        storage::atomic_json(&dir.path().join(JOURNAL), &journal).unwrap();
        assert!(load_journal(dir.path(), boot).is_err());
        journal.routes.pop();
        journal.boot_id = "missing-boot-proof".into();
        storage::atomic_json(&dir.path().join(JOURNAL), &journal).unwrap();
        assert!(load_journal(dir.path(), boot).is_err());
    }

    #[test]
    fn explicit_add_failure_retains_only_confirmed_ownership_not_unattempted_intent() {
        let old = owned();
        let mut first = old.clone();
        first.destination = "203.0.113.0/24".into();
        let mut failed = old.clone();
        failed.destination = "198.18.0.0/24".into();
        let mut unattempted = old.clone();
        unattempted.destination = "198.19.0.0/24".into();
        let plan = Plan {
            remove: vec![old.clone()],
            add: vec![first.clone(), failed.clone(), unattempted],
        };
        let mut saved = vec![];
        let result = run_plan(
            &plan,
            &[old],
            |args| {
                if args.contains(&failed.destination) {
                    bail!("fixture: concurrent route collision")
                }
                Ok(())
            },
            |confirmed| {
                saved = confirmed.to_vec();
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(saved, vec![first]);
    }
}
