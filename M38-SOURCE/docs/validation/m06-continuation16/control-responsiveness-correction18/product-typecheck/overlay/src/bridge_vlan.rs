//! Explicit Linux bridge VLAN membership and access-port tag admission.
//! Newly owned bridges start with filtering enabled, default PVID zero and
//! remain down until membership and the bridge-family admission guard verify.
use super::{available_ids, ip_request, tool_request, InventoryInterface, NetworkConfig};
use crate::storage;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

const TABLE: &str = "aegis_vlan";
const OWNER: &str = "AEGIS bridge VLAN admission v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BridgeVlanPort {
    pub interface_id: String,
    pub mode: String,
    pub pvid: Option<u16>,
    pub tagged: Vec<u16>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BridgeVlanRouter {
    pub pvid: Option<u16>,
    pub tagged: Vec<u16>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BridgeVlanConfig {
    pub ports: Vec<BridgeVlanPort>,
    pub router: BridgeVlanRouter,
}

fn vlans(pvid: Option<u16>, tagged: &[u16]) -> Result<BTreeSet<u16>> {
    if tagged.len() > 64 {
        bail!("at most 64 tagged VLANs per bridge port");
    }
    let mut set = BTreeSet::new();
    for vlan in tagged {
        if !(1..=4094).contains(vlan) || !set.insert(*vlan) {
            bail!("invalid or duplicate tagged VLAN ID");
        }
    }
    if let Some(vlan) = pvid {
        if !(1..=4094).contains(&vlan) || !set.insert(vlan) {
            bail!("PVID must be 1-4094 and must not also be an egress-tagged VLAN");
        }
    }
    Ok(set)
}
pub fn validate(config: &NetworkConfig) -> Result<()> {
    let mut total = 0;
    for bridge in &config.interfaces {
        let Some(vlan) = &bridge.bridge_vlan else {
            continue;
        };
        if bridge.kind != "bridge" {
            bail!("VLAN filtering settings belong only to a bridge");
        }
        let router = vlans(vlan.router.pvid, &vlan.router.tagged)?;
        total += router.len();
        let mut members = BTreeSet::new();
        for port in &vlan.ports {
            if !bridge.members.contains(&port.interface_id) || !members.insert(&port.interface_id) {
                bail!("bridge VLAN port is unknown or duplicated");
            }
            let allowed = vlans(port.pvid, &port.tagged)?;
            total += allowed.len();
            match port.mode.as_str() {
                "access" if port.pvid.is_some() && port.tagged.is_empty()=>{},
                "trunk" if port.pvid.is_none() && !port.tagged.is_empty()=>{},
                "hybrid" if port.pvid.is_some() && !port.tagged.is_empty()=>{},
                _=>bail!("access needs one PVID; trunk needs tagged VLANs only; hybrid needs a PVID and tagged VLANs"),
            }
        }
        if members.len() != bridge.members.len() {
            bail!("every bridge member needs an explicit VLAN admission policy");
        }
        if bridge.ipv4_mode != "disabled" && vlan.router.pvid.is_none() {
            bail!("addressing a filtered bridge directly requires an explicit router-port PVID");
        }
        for child in config
            .interfaces
            .iter()
            .filter(|i| i.enabled && i.kind == "vlan" && i.parent.as_ref() == Some(&bridge.id))
        {
            if !vlan.router.tagged.contains(&child.vlan_id.unwrap()) {
                bail!("enabled VLAN child needs tagged membership on the bridge router port");
            }
        }
        for id in &config.management.interfaces {
            let interface = config
                .interfaces
                .iter()
                .find(|i| &i.id == id)
                .context("management interface missing")?;
            let vid = if interface.id == bridge.id {
                vlan.router.pvid
            } else if interface.kind == "vlan" && interface.parent.as_ref() == Some(&bridge.id) {
                interface.vlan_id
            } else {
                None
            };
            if let Some(vid) = vid {
                if !router.contains(&vid)
                    || !vlan
                        .ports
                        .iter()
                        .any(|p| p.pvid == Some(vid) || p.tagged.contains(&vid))
                {
                    bail!("management VLAN has no permitted bridge member path");
                }
            }
        }
    }
    if total > 256 {
        bail!("bridge VLAN policy exceeds 256 port/VLAN memberships");
    }
    Ok(())
}

pub fn validate_hardware(config: &NetworkConfig, inventory: &[InventoryInterface]) -> Result<()> {
    let available = available_ids(config, inventory)?;
    for id in &config.management.interfaces {
        let interface = config
            .interfaces
            .iter()
            .find(|i| &i.id == id)
            .context("management interface missing")?;
        let (bridge, vid) = if interface.kind == "bridge" {
            if let Some(v) = &interface.bridge_vlan {
                (interface, v.router.pvid)
            } else {
                continue;
            }
        } else if interface.kind == "vlan" {
            let parent = config
                .interfaces
                .iter()
                .find(|i| Some(&i.id) == interface.parent.as_ref())
                .context("VLAN parent missing")?;
            if parent.bridge_vlan.is_some() {
                (parent, interface.vlan_id)
            } else {
                continue;
            }
        } else {
            continue;
        };
        let vlan = bridge.bridge_vlan.as_ref().unwrap();
        let vid = vid.context("management bridge has no router PVID")?;
        if !vlan.ports.iter().any(|p| {
            available.contains(&p.interface_id) && (p.pvid == Some(vid) || p.tagged.contains(&vid))
        }) {
            bail!("management VLAN has no present permitted bridge member");
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(super) struct PlannedPort {
    id: String,
    name: String,
    mode: String,
    pvid: Option<u16>,
    tagged: Vec<u16>,
    router: bool,
}
#[derive(Debug, Clone)]
pub(super) struct PlannedBridge {
    id: String,
    name: String,
    ports: Vec<PlannedPort>,
}
#[derive(Debug, Clone)]
pub(super) struct Plan {
    bridges: Vec<PlannedBridge>,
}
pub(super) fn plan(config: &NetworkConfig, inventory: &[InventoryInterface]) -> Result<Plan> {
    validate(config)?;
    let available = available_ids(config, inventory)?;
    let mut bridges = Vec::new();
    for bridge in config
        .interfaces
        .iter()
        .filter(|i| i.bridge_vlan.is_some() && available.contains(&i.id))
    {
        let vlan = bridge.bridge_vlan.as_ref().unwrap();
        let mut ports = vec![PlannedPort {
            id: bridge.id.clone(),
            name: bridge.name.clone(),
            mode: "router".into(),
            pvid: vlan.router.pvid,
            tagged: vlan.router.tagged.clone(),
            router: true,
        }];
        for port in &vlan.ports {
            if !available.contains(&port.interface_id) {
                continue;
            }
            let interface = config
                .interfaces
                .iter()
                .find(|i| i.id == port.interface_id)
                .context("bridge VLAN member missing")?;
            ports.push(PlannedPort {
                id: port.interface_id.clone(),
                name: interface.name.clone(),
                mode: port.mode.clone(),
                pvid: port.pvid,
                tagged: port.tagged.clone(),
                router: false,
            });
        }
        bridges.push(PlannedBridge {
            id: bridge.id.clone(),
            name: bridge.name.clone(),
            ports,
        });
    }
    Ok(Plan { bridges })
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Membership {
    vid: u16,
    pvid: bool,
    untagged: bool,
}
fn expected(port: &PlannedPort) -> BTreeSet<Membership> {
    let mut set = port
        .tagged
        .iter()
        .map(|v| Membership {
            vid: *v,
            pvid: false,
            untagged: false,
        })
        .collect::<BTreeSet<_>>();
    if let Some(v) = port.pvid {
        set.insert(Membership {
            vid: v,
            pvid: true,
            untagged: true,
        });
    }
    set
}
fn commands(port: &PlannedPort) -> Vec<Vec<String>> {
    expected(port)
        .into_iter()
        .map(|m| {
            let mut args = vec![
                "vlan".into(),
                "add".into(),
                "dev".into(),
                port.name.clone(),
                "vid".into(),
                m.vid.to_string(),
            ];
            if m.pvid {
                args.push("pvid".into());
            }
            if m.untagged {
                args.push("untagged".into());
            }
            args.push(if port.router { "self" } else { "master" }.into());
            args
        })
        .collect()
}
fn parse_memberships(bytes: &[u8]) -> Result<BTreeMap<String, BTreeSet<Membership>>> {
    let rows: Vec<Value> = serde_json::from_slice(bytes)?;
    if rows.len() > 256 {
        bail!("bridge VLAN inventory exceeds interface limit");
    }
    let mut out = BTreeMap::new();
    let mut count = 0;
    for row in rows {
        let name = row["ifname"]
            .as_str()
            .filter(|n| super::valid_observed_name(n))
            .context("invalid observed VLAN port")?;
        let mut memberships = BTreeSet::new();
        for vlan in row["vlans"]
            .as_array()
            .context("bridge VLAN list missing")?
        {
            let first = vlan["vlan"]
                .as_u64()
                .filter(|v| (1..=4094).contains(v))
                .context("invalid observed VLAN ID")?;
            let last = vlan
                .get("vlanEnd")
                .or_else(|| vlan.get("vlan_end"))
                .and_then(Value::as_u64)
                .unwrap_or(first);
            if last < first || last > 4094 {
                bail!("invalid observed VLAN range");
            }
            let flags = vlan["flags"].as_array();
            let pvid = flags.is_some_and(|f| f.iter().any(|v| v.as_str() == Some("PVID")));
            let untagged =
                flags.is_some_and(|f| f.iter().any(|v| v.as_str() == Some("Egress Untagged")));
            for vid in first..=last {
                count += 1;
                if count > 4096 {
                    bail!("bridge VLAN observation exceeds membership bound");
                }
                if !memberships.insert(Membership {
                    vid: vid as u16,
                    pvid,
                    untagged,
                }) {
                    bail!("duplicate observed VLAN membership");
                }
            }
        }
        if out.insert(name.to_owned(), memberships).is_some() {
            bail!("duplicate observed VLAN port");
        }
    }
    Ok(out)
}
fn read_memberships() -> Result<BTreeMap<String, BTreeSet<Membership>>> {
    parse_memberships(&tool_request(
        "bridge",
        &["-j", "-d", "vlan", "show"].map(String::from),
    )?)
}
fn bridge_settings(name: &str) -> Result<Value> {
    let bytes = ip_request(&["-j", "-d", "link", "show", "dev", name].map(String::from))?;
    let rows: Vec<Value> = serde_json::from_slice(&bytes)?;
    if rows.len() != 1
        || rows[0]["ifname"].as_str() != Some(name)
        || rows[0]["linkinfo"]["info_kind"].as_str() != Some("bridge")
    {
        bail!("bridge settings unavailable");
    }
    let data = &rows[0]["linkinfo"]["info_data"];
    let filtering = data["vlan_filtering"]
        .as_u64()
        .context("kernel does not report bridge VLAN filtering")?;
    let pvid = data["vlan_default_pvid"]
        .as_u64()
        .context("kernel does not report bridge default PVID")?;
    Ok(json!({"vlan_filtering":filtering==1,"default_pvid":pvid}))
}
fn access_names(plan: &Plan) -> BTreeSet<String> {
    plan.bridges
        .iter()
        .flat_map(|b| &b.ports)
        .filter(|p| p.mode == "access")
        .map(|p| p.name.clone())
        .collect()
}
fn guard_source(plan: &Plan, existing: bool) -> String {
    let names = access_names(plan);
    let mut text = String::new();
    if existing {
        text.push_str(&format!("delete table bridge {TABLE}\n"));
    }
    if names.is_empty() {
        return text;
    }
    text.push_str(&format!("table bridge {TABLE} {{\n comment \"{OWNER}\";\n chain ingress {{ type filter hook prerouting priority -310; policy accept;\n"));
    for name in names {
        text.push_str(&format!("  iifname \"{name}\" ether type {{ 0x8100, 0x88a8 }} counter drop comment \"aegis-access:{name}\"\n"));
    }
    text.push_str(" }\n}\n");
    text
}
fn guard_exists() -> Result<bool> {
    let bytes = tool_request("nft", &["-j", "list", "tables"].map(String::from))?;
    let v: Value = serde_json::from_slice(&bytes)?;
    let rows = v["nftables"]
        .as_array()
        .context("nftables table inventory unavailable")?;
    if rows.len() > 256 {
        bail!("nftables table inventory exceeds bound");
    }
    let exists = rows
        .iter()
        .any(|r| r["table"]["family"] == "bridge" && r["table"]["name"] == TABLE);
    if exists {
        let table: Value = serde_json::from_slice(&tool_request(
            "nft",
            &["-j", "list", "table", "bridge", TABLE].map(String::from),
        )?)?;
        if !table["nftables"]
            .as_array()
            .context("bridge admission guard unavailable")?
            .iter()
            .any(|r| {
                r["table"]["family"] == "bridge"
                    && r["table"]["name"] == TABLE
                    && r["table"]["comment"] == OWNER
            })
        {
            bail!("bridge VLAN admission table is not marked as AEGIS-owned");
        }
    }
    Ok(exists)
}

fn tag_protocol(value: &Value) -> Option<u16> {
    match value.as_u64() {
        Some(0x8100) => return Some(0x8100),
        Some(0x88a8) => return Some(0x88a8),
        _ => {}
    }
    match value.as_str()? {
        "vlan" | "8021q" | "0x8100" | "33024" => Some(0x8100),
        "8021ad" | "0x88a8" | "34984" => Some(0x88a8),
        _ => None,
    }
}

fn guard_rule_matches(rule: &Value, name: &str) -> bool {
    if rule["family"] != "bridge"
        || rule["table"] != TABLE
        || rule["chain"] != "ingress"
        || rule["comment"] != format!("aegis-access:{name}")
    {
        return false;
    }
    let Some(expr) = rule["expr"].as_array() else {
        return false;
    };
    if expr.len() != 4 {
        return false;
    }
    let interface = &expr[0]["match"];
    let ethertype = &expr[1]["match"];
    let Some(protocols) = ethertype["right"]["set"].as_array() else {
        return false;
    };
    let expected = BTreeSet::from([0x8100, 0x88a8]);
    interface["op"] == "=="
        && interface["left"] == json!({"meta":{"key":"iifname"}})
        && interface["right"] == name
        && ethertype["op"] == "=="
        && ethertype["left"] == json!({"payload":{"protocol":"ether","field":"type"}})
        && protocols.len() == 2
        && protocols
            .iter()
            .filter_map(tag_protocol)
            .collect::<BTreeSet<_>>()
            == expected
        && expr[2]["counter"]["packets"].as_u64().is_some()
        && expr[2]["counter"]["bytes"].as_u64().is_some()
        && expr[3] == json!({"drop":null})
}

fn verify_guard(plan: &Plan) -> Result<()> {
    let names = access_names(plan);
    let exists = guard_exists()?;
    if names.is_empty() {
        if exists {
            bail!("obsolete VLAN admission guard remains");
        }
        return Ok(());
    }
    if !exists {
        bail!("VLAN access admission guard missing");
    }
    let table: Value = serde_json::from_slice(&tool_request(
        "nft",
        &["-j", "list", "table", "bridge", TABLE].map(String::from),
    )?)?;
    let rows = table["nftables"]
        .as_array()
        .context("VLAN guard contents missing")?;
    let rules = rows
        .iter()
        .filter_map(|r| r.get("rule"))
        .collect::<Vec<_>>();
    if rules.len() != names.len()
        || names
            .iter()
            .any(|name| !rules.iter().any(|rule| guard_rule_matches(rule, name)))
        || rows.iter().filter(|r| r.get("chain").is_some()).count() != 1
        || !rows.iter().any(|r| {
            r["chain"]["name"] == "ingress"
                && r["chain"]["hook"] == "prerouting"
                && r["chain"]["prio"] == -310
                && r["chain"]["policy"] == "accept"
        })
    {
        bail!("VLAN admission guard failed kernel readback");
    }
    Ok(())
}

pub(super) fn apply(dir: &Path, plan: &Plan) -> Result<()> {
    let started = Instant::now();
    let deadline = || -> Result<()> {
        if started.elapsed() > Duration::from_secs(20) {
            bail!("bridge VLAN configuration deadline exceeded");
        }
        Ok(())
    };
    let existing = guard_exists()?;
    let guard = guard_source(plan, existing);
    if !guard.is_empty() {
        let generated = dir.join("generated");
        storage::private_dir(&generated)?;
        let path = generated.join("bridge-vlan.nft");
        storage::atomic_bytes(&path, guard.as_bytes())?;
        tool_request(
            "nft",
            &["-c".into(), "-f".into(), path.display().to_string()],
        )?;
        tool_request("nft", &["-f".into(), path.display().to_string()])?;
    }
    verify_guard(plan)?;
    if plan.bridges.is_empty() {
        return Ok(());
    }
    let before = read_memberships()?;
    for bridge in &plan.bridges {
        deadline()?;
        let settings = bridge_settings(&bridge.name)?;
        if settings["vlan_filtering"] != true || settings["default_pvid"] != 0 {
            bail!("new bridge must have filtering enabled with default PVID zero before VLAN membership");
        }
        for port in &bridge.ports {
            if before.get(&port.name).is_some_and(|v| !v.is_empty()) {
                bail!("newly owned bridge contains unexpected VLAN memberships; refusing to clear them");
            }
            for command in commands(port) {
                deadline()?;
                tool_request("bridge", &command)?;
            }
        }
    }
    let observed = read_memberships()?;
    for bridge in &plan.bridges {
        for port in &bridge.ports {
            let actual = observed.get(&port.name).cloned().unwrap_or_default();
            if actual != expected(port) {
                bail!(
                    "bridge VLAN membership failed kernel readback on {}",
                    port.name
                );
            }
        }
    }
    Ok(())
}

pub fn observe(config: &NetworkConfig, inventory: &[InventoryInterface], live: bool) -> Value {
    let configured = config
        .interfaces
        .iter()
        .filter(|i| i.bridge_vlan.is_some())
        .collect::<Vec<_>>();
    if !live {
        return json!({"available":false,"reason":"lab_mode","bridges":configured.iter().map(|b|json!({"id":b.id,"name":b.name,"configured":b.bridge_vlan,"observed":Value::Null,"matches_configuration":Value::Null})).collect::<Vec<_>>()});
    }
    if configured.is_empty() {
        return json!({"available":true,"bridges":[]});
    }
    let result = (|| -> Result<Value> {
        let plan = plan(config, inventory)?;
        let membership = read_memberships()?;
        let guard = verify_guard(&plan).is_ok();
        let mut bridges = Vec::new();
        for bridge in configured {
            let Some(planned) = plan.bridges.iter().find(|b| b.id == bridge.id) else {
                bridges.push(json!({"id":bridge.id,"name":bridge.name,"configured":bridge.bridge_vlan,"observed":Value::Null,"matches_configuration":false,"reason":"interface_unavailable"}));
                continue;
            };
            let settings = bridge_settings(&bridge.name)?;
            let ports=planned.ports.iter().map(|p|json!({"interface_id":p.id,"interface":p.name,"vlans":membership.get(&p.name).cloned().unwrap_or_default()})).collect::<Vec<_>>();
            let matched = guard
                && settings["vlan_filtering"] == true
                && settings["default_pvid"] == 0
                && planned
                    .ports
                    .iter()
                    .all(|p| membership.get(&p.name).cloned().unwrap_or_default() == expected(p));
            bridges.push(json!({"id":bridge.id,"name":bridge.name,"configured":bridge.bridge_vlan,"observed":{"vlan_filtering":settings["vlan_filtering"],"default_pvid":settings["default_pvid"],"ports":ports,"access_admission_guard":guard},"matches_configuration":matched}));
        }
        Ok(json!({"available":true,"bridges":bridges}))
    })();
    result.unwrap_or_else(|_|json!({"available":false,"reason":"kernel_bridge_vlan_observation_unavailable","bridges":[]}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_native_and_invalid_tags_are_rejected() {
        assert!(vlans(Some(10), &[10]).is_err());
        assert!(vlans(None, &[10, 10]).is_err());
        assert!(vlans(Some(0), &[]).is_err());
        assert!(vlans(None, &[4095]).is_err());
        assert_eq!(
            vlans(Some(10), &[20, 30]).unwrap(),
            BTreeSet::from([10, 20, 30])
        );
    }
    #[test]
    fn pvid_and_cpu_membership_are_explicit_in_commands() {
        let p = PlannedPort {
            id: "bridge-main".into(),
            name: "br0".into(),
            mode: "router".into(),
            pvid: Some(10),
            tagged: vec![20],
            router: true,
        };
        let commands = commands(&p);
        assert_eq!(commands.len(), 2);
        assert_eq!(
            commands[0],
            vec!["vlan", "add", "dev", "br0", "vid", "10", "pvid", "untagged", "self"]
        );
        assert_eq!(
            commands[1],
            vec!["vlan", "add", "dev", "br0", "vid", "20", "self"]
        );
    }
    #[test]
    fn access_admission_rejects_both_customer_and_provider_tags() {
        let p = Plan {
            bridges: vec![PlannedBridge {
                id: "bridge-main".into(),
                name: "br0".into(),
                ports: vec![PlannedPort {
                    id: "port1".into(),
                    name: "lan0".into(),
                    mode: "access".into(),
                    pvid: Some(10),
                    tagged: vec![],
                    router: false,
                }],
            }],
        };
        let source = guard_source(&p, false);
        assert!(source.contains("ether type { 0x8100, 0x88a8 } counter drop"));
        assert!(source.contains("hook prerouting priority -310"));
        assert!(!source.contains("flush ruleset"));
        assert_eq!(
            guard_source(&Plan { bridges: vec![] }, true),
            "delete table bridge aegis_vlan\n"
        );
    }
    #[test]
    fn guard_readback_checks_actual_match_and_verdict_not_just_rule_comments() {
        let mut rule = json!({"family":"bridge","table":"aegis_vlan","chain":"ingress","comment":"aegis-access:lan0",
        "expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan0"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ether","field":"type"}},"right":{"set":["vlan","8021ad"]}}},
            {"counter":{"packets":0,"bytes":0}},
            {"drop":null}
        ]});
        assert!(guard_rule_matches(&rule, "lan0"));
        rule["expr"][1]["match"]["right"]["set"] = json!([33024, 34984]);
        assert!(guard_rule_matches(&rule, "lan0"));
        let mut changed = rule.clone();
        changed["expr"][3] = json!({"accept":null});
        assert!(!guard_rule_matches(&changed, "lan0"));
        changed = rule.clone();
        changed["expr"][1]["match"]["op"] = json!("!=");
        assert!(!guard_rule_matches(&changed, "lan0"));
        changed = rule.clone();
        changed["expr"][1]["match"]["right"]["set"] = json!([33024, 2048]);
        assert!(!guard_rule_matches(&changed, "lan0"));
        changed = rule.clone();
        changed["expr"][0]["match"]["right"] = json!("wan0");
        assert!(!guard_rule_matches(&changed, "lan0"));
    }
    #[test]
    fn kernel_membership_parser_expands_bounded_ranges_and_flags() {
        let parsed=parse_memberships(br#"[{"ifname":"lan0","vlans":[{"vlan":10,"flags":["PVID","Egress Untagged"]},{"vlan":20,"vlanEnd":22}]}]"#).unwrap();
        assert_eq!(parsed["lan0"].len(), 4);
        assert!(parsed["lan0"].contains(&Membership {
            vid: 10,
            pvid: true,
            untagged: true
        }));
        assert!(
            parse_memberships(br#"[{"ifname":"lan0","vlans":[{"vlan":10,"vlanEnd":65535}]}]"#)
                .is_err()
        );
        assert!(parse_memberships(br#"[{"ifname":"lan0","vlans":[{"vlan":0}]}]"#).is_err());
    }
}
