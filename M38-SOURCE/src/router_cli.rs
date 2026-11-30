//! M36 hierarchical appliance CLI. Deliberately not a shell or an alternate
//! network/firewall actuator: every mutation goes through the authenticated,
//! revisioned local controller and its confirmation/rollback transaction.
use crate::{control::{Client, ControlRequest, Operation, PROTOCOL_VERSION}, runtime};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{collections::BTreeMap, io::{self, BufRead, Read, Write}, net::{IpAddr, Ipv4Addr}, path::PathBuf};

const MAX_LINE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Empty,
    Quit,
    Help(Vec<String>),
    Location(Vec<String>),
    Execute { menu: Vec<String>, verb: String, args: BTreeMap<String, String> },
}

fn tokens(line: &str) -> Result<Vec<String>> {
    if line.len() > MAX_LINE || line.chars().any(|c| c.is_control() && c != '\t') {
        bail!("CLI input exceeds length limit or contains control characters");
    }
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut started = false;
    for ch in line.chars() {
        if escaped {
            match ch {
                '"' | '\\' => current.push(ch),
                _ => bail!("only escaped quotes and backslashes are supported"),
            }
            escaped = false;
            started = true;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
            started = true;
        } else if ch.is_whitespace() && !quoted {
            if started {
                out.push(std::mem::take(&mut current));
                started = false;
            }
        } else {
            if matches!(ch, ';' | '|' | '`' | '$') {
                bail!("CLI does not accept shell operators or substitution");
            }
            current.push(ch);
            started = true;
        }
    }
    if quoted || escaped { bail!("unterminated CLI quote or escape"); }
    if started { out.push(current); }
    if out.len() > 32 { bail!("too many CLI arguments"); }
    Ok(out)
}

fn path_segment(current: &mut Vec<String>, segment: &str) -> Result<()> {
    match segment {
        "" | "." => Ok(()),
        ".." => { current.pop(); Ok(()) },
        _ => {
            if segment.len() > 32 || !segment.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
                bail!("invalid CLI path segment");
            }
            current.push(segment.into());
            if current.len() > 5 { bail!("CLI path nesting too deep"); }
            Ok(())
        }
    }
}

pub fn parse(line: &str, cwd: &[String]) -> Result<Parsed> {
    let args = tokens(line.trim_end_matches(['\r', '\n']))?;
    if args.is_empty() { return Ok(Parsed::Empty); }
    if matches!(args[0].as_str(), "quit" | "exit") && args.len() == 1 { return Ok(Parsed::Quit); }
    if args[0] == "?" || args[0] == "help" { return Ok(Parsed::Help(cwd.into())); }
    let verbs = ["print", "set", "add", "remove", "confirm", "rollback", "export"];
    let verb_at = args.iter().position(|a| verbs.contains(&a.as_str()));
    let mut menu = if args[0].starts_with('/') { Vec::new() } else { cwd.to_vec() };
    let path_end = verb_at.unwrap_or(args.len());
    for token in &args[..path_end] {
        if token.starts_with('/') { menu.clear(); }
        for part in token.split('/') { path_segment(&mut menu, part)?; }
    }
    if verb_at.is_none() {
        if !args.iter().any(|a| a.contains('=')) && menu_supported(&menu) {
            return Ok(Parsed::Location(menu));
        }
        bail!("unknown CLI menu or verb; use help");
    }
    let idx = verb_at.unwrap();
    let mut options = BTreeMap::new();
    for pair in &args[idx + 1..] {
        if *pair == "detail" && options.insert("detail".into(), "yes".into()).is_none() { continue; }
        let (key, value) = pair.split_once('=').context("expected key=value argument")?;
        if key.is_empty() || value.is_empty() || key.len() > 32 || value.len() > 256 ||
            !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') ||
            options.insert(key.into(), value.into()).is_some() {
            bail!("invalid or duplicate CLI argument");
        }
    }
    if !menu_supported(&menu) { bail!("unknown CLI menu"); }
    Ok(Parsed::Execute { menu, verb: args[idx].clone(), args: options })
}

fn menu_supported(path: &[String]) -> bool {
    const MENUS: &[&str] = &[
        "", "interface", "interface ethernet", "interface bonding", "ip", "ip address",
        "ip route", "ip firewall", "ip firewall filter", "ip firewall nat", "ip firewall connection", "ip dns", "ipv6",
        "ipv6 address", "ipv6 route", "routing", "routing sdwan", "queue", "queue simple",
        "system", "system resource", "system health", "system service", "system log",
        "system update", "system backup", "system network", "system policy", "system ssh",
        "security", "security utm", "security geo", "security ips",
        "ai", "ai status", "ai providers", "ai credentials",
    ];
    MENUS.contains(&path.join(" ").as_str())
}

fn operation(menu: &[String]) -> Result<Operation> {
    let op = match menu.join(" ").as_str() {
        "interface" | "interface ethernet" | "interface bonding" | "ip address" |
        "ip route" | "ipv6 address" | "ipv6 route" | "routing sdwan" |
        "system network" => Operation::Network,
        "system policy" => Operation::Policy,
        "ip firewall" => Operation::Firewall,
        "ip firewall filter" | "ip firewall nat" => Operation::Policy,
        "ip firewall connection" => Operation::Connections,
        "ip dns" | "system service" => Operation::Services,
        "system" | "system resource" | "ai status" => Operation::Status,
        "system health" => Operation::Health,
        "system log" => Operation::Audit,
        "system update" => Operation::Updates,
        "system backup" => Operation::BackupVaultList,
        "system ssh" => Operation::Ssh,
        "queue simple" => Operation::Qos,
        "security utm" => Operation::Utm,
        "security geo" => Operation::Geo,
        "security ips" => Operation::Detection,
        "ai providers" => Operation::ProviderCatalog,
        "ai credentials" => Operation::ProviderCredentials,
        _ => bail!("select a CLI submenu before printing"),
    };
    Ok(op)
}

fn displayed(menu: &[String], response: &Value) -> Result<Value> {
    let path = menu.join(" ");
    let cfg = &response["config"];
    let value = match path.as_str() {
        "interface" => cfg["interfaces"].clone(),
        "interface ethernet" | "interface bonding" => Value::Array(
            cfg["interfaces"].as_array().context("network response omitted interfaces")?
                .iter().filter(|i| i["kind"] == if path == "interface ethernet" { "ethernet" } else { "bond" })
                .cloned().collect()),
        "ip address" | "ipv6 address" => {
            let want_v6 = path.starts_with("ipv6");
            let mut rows = Vec::new();
            for iface in cfg["interfaces"].as_array().context("network interfaces missing")? {
                if let Some(addresses) = iface["addresses"].as_array() {
                    for address in addresses {
                        if let Some(value) = address.as_str() {
                            if value.contains(':') == want_v6 {
                                rows.push(json!({"interface":iface["id"],"name":iface["name"],"address":value}));
                            }
                        }
                    }
                }
            }
            Value::Array(rows)
        }
        "ip route" | "ipv6 route" => Value::Array(
            cfg["routes"].as_array().context("network routes missing")?.iter()
                .filter(|route| route["destination"].as_str().unwrap_or("").contains(':') == path.starts_with("ipv6"))
                .cloned().collect()),
        "routing sdwan" => cfg["sdwan"].clone(),
        "ip firewall filter" => response["rules"].clone(),
        "ip firewall nat" => response["nat"].clone(),
        "system network" => response.clone(),
        _ => response.clone(),
    };
    Ok(value)
}

fn boolean(value: &str) -> Result<bool> {
    match value {
        "yes" | "true" | "enabled" => Ok(true),
        "no" | "false" | "disabled" => Ok(false),
        _ => bail!("expected yes/no"),
    }
}

fn bond_add(options: &BTreeMap<String, String>, config: &mut Value) -> Result<()> {
    const FIELDS: &[&str] = &["name", "slaves", "mode", "mtu", "label", "transfer",
        "miimon", "lacp-rate", "xmit-hash-policy", "updelay", "downdelay"];
    if options.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        bail!("unknown bonding field");
    }
    let name = options.get("name").context("bond requires name=")?;
    if name.is_empty() || name.len() > 15 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        bail!("invalid bond name");
    }
    let names = options.get("slaves").context("bond requires slaves=ether1,ether2")?
        .split(',').collect::<Vec<_>>();
    if !(2..=8).contains(&names.len()) || names.iter().any(|v| v.is_empty()) {
        bail!("bond requires 2-8 member names");
    }
    let bond_id = format!("bond-{name}");
    let interfaces = config["interfaces"].as_array_mut().context("network interfaces missing")?;
    if interfaces.iter().any(|i| i["name"].as_str() == Some(name.as_str()) || i["id"].as_str() == Some(bond_id.as_str())) {
        bail!("bond name or ID already exists");
    }
    let mut ids = Vec::new();
    let mut role = None::<String>;
    let mut max_mtu = 9216u16;
    for name in &names {
        let iface = interfaces.iter().find(|i| i["name"].as_str() == Some(*name)).context("bond member not enrolled")?;
        if iface["kind"].as_str().unwrap_or("ethernet") != "ethernet" || iface["enabled"] != true {
            bail!("bond members must be enabled physical Ethernet");
        }
        let current = iface["role"].as_str().context("member role missing")?.to_owned();
        if role.as_ref().is_some_and(|r| r != &current) { bail!("bond member roles must match"); }
        role = Some(current);
        max_mtu = max_mtu.min(iface["mtu"].as_u64().context("member MTU missing")? as u16);
        let id = iface["id"].as_str().context("member stable ID missing")?.to_owned();
        if ids.contains(&id) { bail!("duplicate bond member"); }
        ids.push(id);
    }
    let transfer = options.get("transfer").map(|s| s.as_str());
    let source_id = if let Some(source) = transfer {
        let match_id = interfaces.iter().find(|i| i["name"].as_str() == Some(source) || i["id"].as_str() == Some(source))
            .and_then(|i| i["id"].as_str()).context("transfer member not enrolled")?;
        if !ids.iter().any(|id| id == match_id) { bail!("transfer must be a selected bond member"); }
        Some(match_id.to_owned())
    } else { None };
    for iface in interfaces.iter() {
        if !ids.iter().any(|id| iface["id"] == id.as_str()) { continue; }
        let transferring = source_id.as_ref().is_some_and(|id| iface["id"] == id.as_str());
        if transferring {
            if !["static", "dhcp_fallback"].contains(&iface["ipv4_mode"].as_str().unwrap_or("")) {
                bail!("address transfer requires static or DHCP-fallback source");
            }
        } else if iface["ipv4_mode"] != "disabled" || iface["addresses"].as_array().is_some_and(|a| !a.is_empty()) ||
            !iface["fallback_address"].is_null() || iface["dhcp_server"] == true {
            bail!("member has layer-3 addressing; migrate it explicitly first");
        }
    }
    let mtu = options.get("mtu").map(|s| s.parse::<u16>()).transpose().context("invalid MTU")?.unwrap_or(max_mtu);
    if mtu > max_mtu { bail!("bond MTU cannot exceed member MTU"); }
    let mode = options.get("mode").map(|s| s.as_str()).unwrap_or("active-backup");
    let miimon = options.get("miimon").map(|s| s.parse::<u16>()).transpose().context("invalid miimon")?.unwrap_or(100);
    let bond = json!({"mode":mode, "miimon_ms":miimon,
        "xmit_hash_policy":options.get("xmit-hash-policy").map(|s| s.as_str()).unwrap_or("layer2+3"),
        "lacp_rate":options.get("lacp-rate").map(|s| s.as_str()).unwrap_or("slow"),
        "updelay_ms":options.get("updelay").map(|s| s.parse::<u16>()).transpose().context("invalid updelay")?.unwrap_or(0),
        "downdelay_ms":options.get("downdelay").map(|s| s.parse::<u16>()).transpose().context("invalid downdelay")?.unwrap_or(0)});
    let typed: crate::network::bonding::BondConfig = serde_json::from_value(bond.clone())?;
    typed.validate(ids.len())?;
    let mut new_link = json!({"id":bond_id,"mac":"","name":name,
        "label":options.get("label").map(|s| s.as_str()).unwrap_or(name),
        "role":role.context("no bond role")?,"enabled":true,"mtu":mtu,
        "ipv4_mode":"disabled","addresses":[],"fallback_address":null,
        "dhcp_server":false,"kind":"bond","members":ids,"stp":false,"bond":bond});
    if let Some(id) = source_id {
        let source = interfaces.iter_mut().find(|i| i["id"] == id.as_str()).context("lost transfer source")?;
        for field in ["ipv4_mode","addresses","fallback_address","dhcp_server","dhcp_route_distance","dhcp_use_peer_dns"] {
            new_link[field] = source[field].clone();
        }
        source["ipv4_mode"] = json!("disabled");
        source["addresses"] = json!([]);
        source["fallback_address"] = Value::Null;
        source["dhcp_server"] = json!(false);
        source["dhcp_route_distance"] = Value::Null;
        source["dhcp_use_peer_dns"] = json!(true);
        let mgmt = config["management"]["interfaces"].as_array_mut().context("management interfaces missing")?;
        for value in mgmt.iter_mut() {
            if value.as_str() == Some(id.as_str()) { *value = json!(bond_id); }
        }
        if let Some(routes) = config["routes"].as_array_mut() {
            for route in routes { if route["interface_id"] == id.as_str() { route["interface_id"] = json!(bond_id); } }
        }
    }
    config["interfaces"].as_array_mut().unwrap().push(new_link);
    Ok(())
}

fn update_network(menu: &[String], verb: &str, options: &BTreeMap<String,String>, config: &mut Value) -> Result<()> {
    let path = menu.join(" ");
    if path == "routing sdwan" && verb == "set" {
        if options.is_empty() { bail!("SD-WAN set requires a field"); }
        for (key, val) in options {
            let field = match key.as_str() { "enabled" => "enabled", "ipv6-enabled" => "ipv6_enabled", _ => bail!("unknown SD-WAN set field") };
            config["sdwan"][field] = json!(boolean(val)?);
        }
        return Ok(());
    }
    if path == "interface bonding" && verb == "add" {
        return bond_add(options, config);
    }
    if path == "interface bonding" && verb == "remove" {
        if options.len() != 1 { bail!("bond removal requires id=<bond-ID>"); }
        let id = options.get("id").context("missing bond id")?;
        let interfaces = config["interfaces"].as_array_mut().context("missing interfaces")?;
        let bond = interfaces.iter().find(|i| i["id"] == id.as_str() && i["kind"] == "bond")
            .context("bond not found")?;
        if bond["ipv4_mode"] != "disabled" || bond["addresses"].as_array().is_some_and(|a| !a.is_empty()) {
            bail!("remove bond addressing before deleting the bond");
        }
        interfaces.retain(|i| i["id"] != id.as_str());
        return Ok(()); // references are checked by the native network validator
    }
    if ["interface", "interface ethernet", "interface bonding"].contains(&path.as_str()) && verb == "set" {
        let id = options.get("id").context("set requires id=<stable interface identity>")?;
        let interfaces = config["interfaces"].as_array_mut().context("missing interfaces")?;
        let iface = interfaces.iter_mut().find(|i| i["id"] == id.as_str()).context("interface ID not found")?;
        if path == "interface bonding" && iface["kind"] != "bond" { bail!("interface is not a bond"); }
        if path == "interface ethernet" && iface["kind"] != "ethernet" { bail!("interface is not Ethernet"); }
        if options.len() < 2 { bail!("set requires a field to change"); }
        for (key, val) in options {
            match key.as_str() {
                "id" => {},
                "name" | "label" | "role" => iface[key.as_str()] = json!(val),
                "mtu" => iface["mtu"] = json!(val.parse::<u16>().context("invalid MTU")?),
                "disabled" => iface["enabled"] = json!(!boolean(val)?),
                "enabled" => iface["enabled"] = json!(boolean(val)?),
                "mode" | "lacp-rate" | "xmit-hash-policy" | "miimon" | "updelay" | "downdelay" if iface["kind"] == "bond" => {
                    let field = match key.as_str() {
                        "mode" => "mode", "lacp-rate" => "lacp_rate", "xmit-hash-policy" => "xmit_hash_policy",
                        "miimon" => "miimon_ms", "updelay" => "updelay_ms", _ => "downdelay_ms",
                    };
                    if ["miimon", "updelay", "downdelay"].contains(&key.as_str()) {
                        iface["bond"][field] = json!(val.parse::<u16>().context("invalid bond timing")?);
                    } else {
                        iface["bond"][field] = json!(val);
                    }
                },
                _ => bail!("unsupported interface set field"),
            }
        }
        if iface["kind"] == "bond" {
            let typed: crate::network::bonding::BondConfig = serde_json::from_value(iface["bond"].clone())?;
            typed.validate(iface["members"].as_array().context("bond members missing")?.len())?;
        }
        return Ok(());
    }
    if ["ip address", "ipv6 address"].contains(&path.as_str()) && ["add", "remove"].contains(&verb) {
        if options.len() != 2 { bail!("address changes require interface= and address="); }
        let id = options.get("interface").context("missing interface ID")?;
        let address = options.get("address").context("missing address")?;
        let parsed: ipnet::IpNet = address.parse().context("invalid address/prefix")?;
        if parsed.addr().is_ipv6() != (path == "ipv6 address") { bail!("address family does not match CLI menu"); }
        let interfaces = config["interfaces"].as_array_mut().context("missing interfaces")?;
        let iface = interfaces.iter_mut().find(|i| i["id"] == id.as_str()).context("interface ID not found")?;
        if iface["ipv4_mode"] != "static" { bail!("only static-mode interfaces support address changes"); }
        let addresses = iface["addresses"].as_array_mut().context("missing interface addresses")?;
        if verb == "add" {
            if addresses.iter().any(|a| a.as_str() == Some(address.as_str())) { bail!("address already configured"); }
            addresses.push(json!(address));
        } else {
            let before = addresses.len();
            addresses.retain(|a| a.as_str() != Some(address.as_str()));
            if before == addresses.len() { bail!("address not configured"); }
        }
        return Ok(());
    }
    bail!("this menu/verb does not support configuration; use print or help")
}

// Keep additions limited to typed, native AEGIS policy schema fields. In
// particular, no CLI input is ever concatenated into nft syntax or commands.
fn policy_firewall(menu: &[String], verb: &str, options: &BTreeMap<String, String>, policy: &mut Value) -> Result<()> {
    let filter = menu.join(" ") == "ip firewall filter";
    let key = if filter { "rules" } else { "nat" };
    let id = options.get("id").context("firewall rules require id= (unique, 1-64 characters)")?;
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("invalid rule ID");
    }
    if verb == "remove" {
        if options.len() != 1 { bail!("remove requires only id="); }
        let rows = policy[key].as_array_mut().context("policy rule list missing")?;
        let before = rows.len();
        rows.retain(|rule| rule["id"].as_str() != Some(id));
        if rows.len() == before { bail!("rule ID not found"); }
        return Ok(());
    }
    if verb != "add" { bail!("firewall menu supports add/remove/print"); }
    // Rule IDs are global across NAT and filter. Do not let two different
    // chains silently shadow one another when the native policy is compiled.
    let other = if filter { "nat" } else { "rules" };
    if policy[key].as_array().is_some_and(|r| r.iter().any(|x| x["id"].as_str() == Some(id))) ||
        policy[other].as_array().is_some_and(|r| r.iter().any(|x| x["id"].as_str() == Some(id))) {
        bail!("rule ID already exists");
    }
    if filter {
        const FIELDS: &[&str] = &["id", "name", "chain", "action", "family", "source", "destination", "protocol", "in-interface", "out-interface", "dst-port", "src-port", "disabled"];
        if options.keys().any(|k| !FIELDS.contains(&k.as_str())) { bail!("unsupported firewall filter field"); }
        let num_port = |k: &str| -> Result<Vec<u16>> {
            options.get(k).map(|v| v.parse::<u16>().context("invalid port").and_then(|p| if p == 0 { bail!("port must be nonzero") } else { Ok(vec![p]) })).transpose().map(|v|v.unwrap_or_default())
        };
        let item = json!({"id":id, "name":options.get("name").map(String::as_str).unwrap_or(id),
            "chain":options.get("chain").map(String::as_str).unwrap_or("forward"),
            "action":options.get("action").map(String::as_str).unwrap_or("drop"),
            "family":options.get("family").map(String::as_str).unwrap_or("inet"),
            "source":options.get("source").map(String::as_str).unwrap_or(""),
            "destination":options.get("destination").map(String::as_str).unwrap_or(""),
            "in_interface":options.get("in-interface").map(String::as_str).unwrap_or(""),
            "out_interface":options.get("out-interface").map(String::as_str).unwrap_or(""),
            "protocol":options.get("protocol").map(String::as_str).unwrap_or("any"),
            "source_ports":num_port("src-port")?, "destination_ports":num_port("dst-port")?,
            "source_port_ranges":[], "destination_port_ranges":[], "connection_states":[],
            "log":false,"enabled": !options.get("disabled").map(|v|boolean(v)).transpose()?.unwrap_or(false)});
        let _: crate::policy::Rule = serde_json::from_value(item.clone()).context("invalid filter rule schema")?;
        policy[key].as_array_mut().context("policy rule list missing")?.push(item);
    } else {
        const FIELDS: &[&str] = &["id", "kind", "source", "destination", "protocol", "in-interface", "out-interface", "dst-port", "to-address", "to-port", "disabled"];
        if options.keys().any(|k| !FIELDS.contains(&k.as_str())) { bail!("unsupported NAT field"); }
        let num_port = |k: &str| -> Result<Option<u16>> {
            options.get(k).map(|v| v.parse::<u16>().context("invalid port").and_then(|p| if p == 0 { bail!("port must be nonzero") } else { Ok(p) })).transpose()
        };
        let kind = options.get("kind").context("NAT add requires kind=masquerade|snat|dnat|redirect")?;
        let item = json!({"id":id,"kind":kind,
            "source":options.get("source").map(String::as_str).unwrap_or(""),
            "destination":options.get("destination").map(String::as_str).unwrap_or(""),
            "in_interface":options.get("in-interface").map(String::as_str).unwrap_or(""),
            "out_interface":options.get("out-interface").map(String::as_str).unwrap_or(""),
            "protocol":options.get("protocol").map(String::as_str).unwrap_or("any"),
            "destination_port":num_port("dst-port")?,
            "to_address":options.get("to-address").map(String::as_str).unwrap_or(""),
            "to_port":num_port("to-port")?,
            "enabled": !options.get("disabled").map(|v|boolean(v)).transpose()?.unwrap_or(false)});
        let _: crate::policy::NatRule = serde_json::from_value(item.clone()).context("invalid NAT rule schema")?;
        policy[key].as_array_mut().context("policy rule list missing")?.push(item);
    }
    Ok(())
}

fn update_policy(menu: &[String], verb: &str, options: &BTreeMap<String, String>, policy: &mut Value) -> Result<()> {
    if ["ip firewall filter", "ip firewall nat"].contains(&menu.join(" ").as_str()) {
        return policy_firewall(menu, verb, options, policy);
    }
    if verb != "set" || options.len() != 1 {
        bail!("policy menu supports only: set enabled=yes|no");
    }
    let enabled = boolean(options.get("enabled").context("expected enabled=yes|no")?)?;
    match menu.join(" ").as_str() {
        "security utm" => policy["utm"]["enabled"] = json!(enabled),
        "security geo" => policy["geo"]["enabled"] = json!(enabled),
        "security ips" => policy["ips"]["enabled"] = json!(enabled),
        "queue simple" => policy["qos"]["enabled"] = json!(enabled),
        "system ssh" => policy["management"]["ssh_enabled"] = json!(enabled),
        _ => bail!("this menu has no policy set operation"),
    }
    Ok(())
}

fn help() -> &'static str {
    "AEGIS RouterOS-style CLI (not a RouterOS interpreter)\n\
     Navigate: /interface  /ip/address  /ipv6/address  /routing/sdwan  ..  /  help  exit\n\
     Read: /interface print; /interface bonding print; /ip/firewall print\n\
     /ip/firewall/connection print; /ip/firewall/filter print; /ip/firewall/nat print\n\
     /system/resource print; /system/health print\n\
     /system/service print; /system/log print; /system/backup print; /system/update print\n\
     /queue/simple print; /security/utm print; /security/ips print; /ai/providers print\n\
     Set: /interface set id=<stable-ID> mtu=1500 label=\"WAN primary\" disabled=no\n\
     /ip/address add interface=<ID> address=192.0.2.10/24\n\
     /ip/address remove interface=<ID> address=192.0.2.10/24\n\
     /ipv6/address add interface=<ID> address=2001:db8::10/64\n\
     /routing/sdwan set enabled=yes ipv6-enabled=yes\n\
     /interface/bonding add name=bond0 slaves=ether1,ether2 mode=802.3ad transfer=ether1\n\
     /ip/firewall/filter add id=deny-test chain=forward action=drop protocol=tcp dst-port=23\n\
     /ip/firewall/nat add id=masq-uplink kind=masquerade out-interface=wan0\n\
     /ip/firewall/filter remove id=deny-test; /ip/firewall/nat remove id=masq-uplink\n\
     /security/utm set enabled=yes; /security/ips set enabled=yes\n\
     /system/ssh set enabled=no; /queue/simple set enabled=yes\n\
     /system/network confirm id=<commit-id>; /system/network rollback\n\
     /system/policy confirm id=<commit-id>  (required for firewall/policy changes)\n\
     Every change is staged and subject to AEGIS validation and rollback.\n\
     No shell operators, arbitrary scripts or executable commands are supported."
}

async fn request(client: &Client, token: &str, op: Operation, body: Value) -> Result<Value> {
    let reply = client.request(ControlRequest {
        version: PROTOCOL_VERSION,
        credential: token.to_owned(),
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        operation: op,
        body,
    }).await?;
    if !(200..300).contains(&reply.status) {
        // Do not reflect arbitrary privileged API response payloads in errors.
        bail!("controller rejected operation (HTTP {})", reply.status);
    }
    Ok(reply.body)
}

pub async fn execute(command: Parsed, client: &Client, token: &str) -> Result<Option<Value>> {
    let Parsed::Execute { menu, verb, args } = command else { return Ok(None); };
    if verb == "print" || verb == "export" {
        if !args.is_empty() && !(args.len() == 1 && args.get("detail").is_some()) {
            bail!("print accepts only optional detail");
        }
        let reply = request(client, token, operation(&menu)?, json!({})).await?;
        return Ok(Some(if verb == "export" { reply } else { displayed(&menu, &reply)? }));
    }
    if menu.join(" ") == "system network" && verb == "confirm" {
        if args.len() != 1 { bail!("confirm requires id=<commit-id>"); }
        let id = args.get("id").context("missing commit ID")?;
        return Ok(Some(request(client, token, Operation::ConfirmNetwork, json!({"id":id})).await?));
    }
    if menu.join(" ") == "system policy" && verb == "confirm" {
        if args.len() != 1 { bail!("policy confirmation requires id=<commit-id>"); }
        let id = args.get("id").context("missing policy commit ID")?;
        return Ok(Some(request(client, token, Operation::ConfirmPolicy, json!({"id":id})).await?));
    }
    if menu.join(" ") == "system network" && verb == "rollback" {
        if !args.is_empty() { bail!("rollback takes no arguments"); }
        return Ok(Some(request(client, token, Operation::RollbackNetwork, json!({})).await?));
    }
    if !["set", "add", "remove"].contains(&verb.as_str()) { bail!("unsupported CLI action"); }
    if ["security utm", "security geo", "security ips", "queue simple", "system ssh",
        "ip firewall filter", "ip firewall nat"]
        .contains(&menu.join(" ").as_str()) {
        let mut policy = request(client, token, Operation::Policy, json!({})).await?;
        let expected = policy["revision"].as_u64().context("policy revision missing")?;
        update_policy(&menu, &verb, &args, &mut policy)?;
        return Ok(Some(request(client, token, Operation::SetPolicy,
            json!({"expected_revision":expected,"policy":policy})).await?));
    }
    let response = request(client, token, Operation::Network, json!({})).await?;
    if !response["pending"].is_null() { bail!("resolve pending network transaction before another edit"); }
    let mut config = response["config"].clone();
    let expected = config["revision"].as_u64().context("network revision missing")?;
    update_network(&menu, &verb, &args, &mut config)?;
    Ok(Some(request(client, token, Operation::SetNetwork,
        json!({"expected_revision":expected,"config":config})).await?))
}

pub async fn run(state_dir: PathBuf, socket: PathBuf, one_shot: Option<String>) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 { bail!("AEGIS CLI requires an authenticated root console or root-owned management session"); }
    let credential = runtime::read_token(&state_dir)?;
    let client = Client { socket, expected_uid: 0 };
    if let Some(line) = one_shot {
        let parsed = parse(&line, &[])?;
        match parsed {
            Parsed::Execute { .. } => if let Some(value) = execute(parsed, &client, &credential).await? {
                println!("{}", serde_json::to_string_pretty(&value)?);
            },
            Parsed::Help(_) => println!("{}", help()),
            _ => bail!("--execute requires one complete management command"),
        }
        return Ok(());
    }
    println!("AEGIS administrative CLI. Type ? for help. Changes require confirmation.");
    let mut cwd = Vec::<String>::new();
    let input = io::stdin();
    let mut reader = input.lock();
    loop {
        print!("[admin@AEGIS] /{}> ", cwd.join("/"));
        io::stdout().flush()?;
        let mut bytes = Vec::new();
        let size = reader.by_ref().take((MAX_LINE + 2) as u64).read_until(b'\n', &mut bytes)?;
        if size == 0 { break; }
        if bytes.len() > MAX_LINE + 1 { bail!("CLI line exceeds limit"); }
        let line = std::str::from_utf8(&bytes).context("CLI requires UTF-8")?;
        match parse(line, &cwd) {
            Ok(Parsed::Quit) => break,
            Ok(Parsed::Empty) => {},
            Ok(Parsed::Help(_)) => println!("{}", help()),
            Ok(Parsed::Location(path)) => cwd = path,
            Ok(parsed @ Parsed::Execute { .. }) => match execute(parsed, &client, &credential).await {
                Ok(Some(value)) => println!("{}", serde_json::to_string_pretty(&value)?),
                Ok(None) => {},
                Err(error) => eprintln!("error: {error:#}"),
            },
            Err(error) => eprintln!("error: {error:#}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn menus_and_typing_are_hierarchical() {
        assert_eq!(parse("/interface", &[]).unwrap(), Parsed::Location(vec!["interface".into()]));
        assert_eq!(parse("..", &["interface".into(), "bonding".into()]).unwrap(), Parsed::Location(vec!["interface".into()]));
        assert!(matches!(parse("/ip address add interface=lan0 address=192.0.2.3/24", &[]).unwrap(), Parsed::Execute{..}));
        assert!(parse("/nonsense set enabled=yes", &[]).is_err());
        assert!(parse("/interface print | cat", &[]).is_err());
        assert!(parse("/interface set id=x id=y", &[]).is_err());
        assert!(parse("/interface set id=x label=\"unterminated", &[]).is_err());
    }
    #[test]
    fn rejects_shell_control_and_unbounded_lines() {
        for input in ["/interface print; reboot", "/interface print $(id)", "/ip address add interface=x address=1.1.1.1/24|cat"] {
            assert!(parse(input, &[]).is_err());
        }
        assert!(parse(&"z".repeat(MAX_LINE + 1), &[]).is_err());
    }
    #[test]
    fn policy_edits_are_restricted_to_typed_switches() {
        let mut p = json!({"revision":1,"utm":{"enabled":false},"management":{"ssh_enabled":false}});
        update_policy(&["security".into(),"utm".into()],"set",&BTreeMap::from([("enabled".into(),"yes".into())]),&mut p).unwrap();
        assert_eq!(p["utm"]["enabled"], true);
        assert!(update_policy(&["security".into(),"utm".into()],"set",&BTreeMap::from([("enabled".into(),"perhaps".into())]),&mut p).is_err());
        assert!(update_policy(&["system".into(),"ssh".into()],"set",&BTreeMap::from([("password".into(),"leak".into())]),&mut p).is_err());
    }
    #[test]
    fn lacp_bond_creation_and_address_transfer_are_transactional() {
        let mut c = json!({"interfaces":[
            {"id":"a1","kind":"ethernet","name":"ether1","role":"lan","mtu":1500,"enabled":true,"ipv4_mode":"static","addresses":["192.0.2.1/24"],"fallback_address":null,"dhcp_server":false},
            {"id":"a2","kind":"ethernet","name":"ether2","role":"lan","mtu":1500,"enabled":true,"ipv4_mode":"disabled","addresses":[],"fallback_address":null,"dhcp_server":false}
        ],"management":{"interfaces":["a1"]},"routes":[]});
        let options = BTreeMap::from([
            ("name".into(),"bond0".into()),("slaves".into(),"ether1,ether2".into()),
            ("mode".into(),"802.3ad".into()),("transfer".into(),"ether1".into()),
            ("lacp-rate".into(),"fast".into())]);
        update_network(&["interface".into(),"bonding".into()],"add",&options,&mut c).unwrap();
        assert_eq!(c["interfaces"][2]["bond"]["mode"], "802.3ad");
        assert_eq!(c["interfaces"][2]["addresses"][0], "192.0.2.1/24");
        assert_eq!(c["interfaces"][0]["ipv4_mode"], "disabled");
        assert_eq!(c["management"]["interfaces"][0], "bond-bond0");
        assert!(update_network(&["interface".into(),"bonding".into()],"remove",
          &BTreeMap::from([("id".into(),"bond-bond0".into())]),&mut c).is_err());
    }
    #[test]
    fn firewall_filter_and_nat_rule_updates_use_native_policy_schema() {
        let mut policy = json!({"rules": [], "nat": []});
        let filter_menu = vec!["ip".into(), "firewall".into(), "filter".into()];
        let nat_menu = vec!["ip".into(), "firewall".into(), "nat".into()];
        let filter = BTreeMap::from([("id".into(), "deny-telnet".into()),
            ("chain".into(), "forward".into()), ("action".into(), "drop".into()),
            ("protocol".into(), "tcp".into()), ("dst-port".into(), "23".into())]);
        update_policy(&filter_menu, "add", &filter, &mut policy).unwrap();
        assert_eq!(policy["rules"][0]["destination_ports"][0], 23);
        assert!(update_policy(&filter_menu, "add", &filter, &mut policy).is_err());
        let nat = BTreeMap::from([("id".into(), "public-masq".into()),
            ("kind".into(), "masquerade".into()),
            ("out-interface".into(), "wan0".into())]);
        update_policy(&nat_menu, "add", &nat, &mut policy).unwrap();
        assert_eq!(policy["nat"][0]["kind"], "masquerade");
        assert!(update_policy(&nat_menu, "add", &BTreeMap::from([
            ("id".into(),"deny-telnet".into()), ("kind".into(),"masquerade".into())]), &mut policy).is_err());
        assert!(update_policy(&filter_menu, "add", &BTreeMap::from([
            ("id".into(),"bad".into()), ("dst-port".into(),"0".into())]), &mut policy).is_err());
        update_policy(&filter_menu, "remove", &BTreeMap::from([("id".into(),"deny-telnet".into())]), &mut policy).unwrap();
        assert!(policy["rules"].as_array().unwrap().is_empty());
    }
    #[test]
    fn update_is_bounded_and_never_modifies_network_identity() {
        let mut config = json!({"interfaces":[{"id":"mac:aaa","name":"lan0","kind":"ethernet","enabled":true,"mtu":1500,"label":"LAN","ipv4_mode":"static","addresses":["192.0.2.1/24"]}],"sdwan":{"enabled":false}});
        let path = vec!["interface".into()];
        update_network(&path,"set",&BTreeMap::from([("id".into(),"mac:aaa".into()),("mtu".into(),"9000".into())]),&mut config).unwrap();
        assert_eq!(config["interfaces"][0]["mtu"], 9000);
        assert_eq!(config["interfaces"][0]["id"], "mac:aaa");
        assert!(update_network(&path,"set",&BTreeMap::from([("id".into(),"mac:aaa".into()),("kind".into(),"bond".into())]),&mut config).is_err());
        update_network(&["ip".into(),"address".into()],"add",&BTreeMap::from([("interface".into(),"mac:aaa".into()),("address".into(),"192.0.2.4/24".into())]),&mut config).unwrap();
        assert_eq!(config["interfaces"][0]["addresses"].as_array().unwrap().len(), 2);
        assert!(update_network(&["ipv6".into(),"address".into()],"add",&BTreeMap::from([("interface".into(),"mac:aaa".into()),("address".into(),"198.51.100.1/24".into())]),&mut config).is_err());
    }
}
