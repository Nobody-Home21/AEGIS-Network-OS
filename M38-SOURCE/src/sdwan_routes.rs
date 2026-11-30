//! Native SD-WAN route ownership and bound active-probe reconciliation.
//!
//! No shell is involved. All changes are appliance-root-only and occur inside
//! AEGIS's reserved routing-rule priorities, per-WAN tables and nft choice map.
//! The independent bootstrap firewall remains closed during initial activation.
use crate::{maintenance, network, policy::Policy, runtime, sdwan::{self, SdwanConfig, Uplink}, storage};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{ffi::CString, fs, net::Ipv4Addr, os::fd::RawFd, path::Path};

const ROOT: &str = "/run/aegis/sdwan";
const HEALTH_INTERVAL: u64 = 5;
const FAILURES: u16 = 3;
const SUCCESSES: u16 = 3;
const RECOVERY_HOLD: u64 = 10;
const PRIORITY: u32 = 19000;
const PROTOCOL: u32 = 242;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WanHealth {
    up: bool,
    good: u16,
    bad: u16,
    changed_at: u64,
}
impl WanHealth {
    fn new() -> Self { Self {up:false,good:0,bad:0,changed_at:0} }
    fn update(&mut self, success: bool, now: u64) -> bool {
        if success {
            self.good = self.good.saturating_add(1).min(SUCCESSES);
            self.bad = 0;
        } else {
            self.bad = self.bad.saturating_add(1).min(FAILURES);
            self.good = 0;
        }
        let was = self.up;
        if self.up && self.bad >= FAILURES {
            self.up = false;
            self.changed_at = now;
        } else if !self.up && self.good >= SUCCESSES
            && (self.changed_at == 0 || now.saturating_sub(self.changed_at) >= RECOVERY_HOLD) {
            self.up = true;
            self.changed_at = now;
        }
        was != self.up
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    boot_id: String,
    config_sha256: String,
    uplinks: Vec<(u32, u32, String)>, // table, mark, interface
    health: Vec<WanHealth>,
    /// Original per-WAN Linux RPF state. M33 selects loose RPF only on the
    /// specifically owned WAN ports so asymmetric dual-ISP replies work.
    #[serde(default)]
    rpfilter_before: Vec<(String,u8)>,
    last_sample_at: u64,
}
fn digest(config: &SdwanConfig) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(config)?)))
}
fn boot_id() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().into())
}
fn io_dir() -> Result<std::fs::File> {
    storage::private_dir(Path::new(ROOT))?;
    let file = storage::private_file(&Path::new(ROOT).join("operator.lock"), false)?;
    file.lock_exclusive().context("SD-WAN reconcile lock unavailable")?;
    Ok(file)
}
fn load_journal() -> Result<Option<Journal>> {
    let path = Path::new(ROOT).join("owned.json");
    if !path.exists() { return Ok(None); }
    let j: Journal = serde_json::from_slice(&storage::read_bounded(&path, 16 * 1024)?)?;
    if j.version != 1 || j.boot_id != boot_id()? || j.health.len() != j.uplinks.len() {
        bail!("SD-WAN ownership journal invalid or belongs to a different boot");
    }
    Ok(Some(j))
}
fn store_journal(j: &Journal) -> Result<()> {
    storage::atomic_json(&Path::new(ROOT).join("owned.json"), j)
}
fn rpfilter_path(device: &str) -> std::path::PathBuf {
    Path::new("/proc/sys/net/ipv4/conf").join(device).join("rp_filter")
}
fn read_rpfilter(device: &str) -> Result<u8> {
    let value=fs::read_to_string(rpfilter_path(device))?;
    match value.trim() {"0"=>Ok(0),"1"=>Ok(1),"2"=>Ok(2),_=>bail!("unsupported IPv4 reverse-path filter mode")}
}
fn configure_rpfilter(config: &SdwanConfig, previous: Option<&Journal>) -> Result<Vec<(String,u8)>> {
    let mut before=Vec::new();
    for wan in &config.uplinks {
        let actual=read_rpfilter(&wan.device)?;
        let original=previous.and_then(|old|old.rpfilter_before.iter()
            .find(|(device,_)|device==&wan.device).map(|(_,val)|*val)).unwrap_or(actual);
        before.push((wan.device.clone(),original));
    }
    // All paths were read before mutating any. A failed sysctl change stops
    // boot while the separate nft bootstrap forward guard is still in place.
    for wan in &config.uplinks {
        if read_rpfilter(&wan.device)?!=2 {
            fs::write(rpfilter_path(&wan.device),b"2\n")?;
            if read_rpfilter(&wan.device)?!=2 {bail!("could not set loose WAN reverse-path filtering");}
        }
    }
    Ok(before)
}
fn restore_rpfilter(before: &[(String,u8)]) -> Result<()> {
    for (device, prior) in before {
        // Do not override a foreign writer. Keep an explicit error and the
        // journal for recovery if another administrator changed the sysctl.
        if read_rpfilter(device)?!=2 {bail!("WAN reverse-path filtering changed externally; refusing restore");}
        fs::write(rpfilter_path(device),format!("{prior}\n"))?;
    }
    Ok(())
}
fn ip(args: &[String]) -> Result<String> {
    Ok(String::from_utf8(network::ip_request(args)?)?)
}
fn args(raw: &[&str]) -> Vec<String> { raw.iter().map(|v| (*v).to_owned()).collect() }
fn observed_rules() -> Result<Vec<Value>> {
    let value: Value = serde_json::from_str(&ip(&args(&["-j","-4","rule","show"]))?)?;
    value.as_array().cloned().context("unexpected ip-rule JSON")
}
fn observed_table(table: u32) -> Result<Vec<Value>> {
    // iproute2 exits 2 for a *missing* FIB table, even when stdout is `[]`.
    // A first-boot preflight must treat exactly that condition as empty.
    let output = match ip(&args(&["-j","-4","route","show","table",&table.to_string()])) {
        Ok(bytes) => bytes,
        Err(err) if err.to_string().contains("FIB table does not exist") => return Ok(vec![]),
        Err(err) => return Err(err),
    };
    let value: Value = serde_json::from_str(&output)?;
    value.as_array().cloned().context("unexpected ip-route JSON")
}
fn int_value(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}
fn rule_priority(row: &Value) -> Option<u64> {
    int_value(row.get("priority").or_else(|| row.get("pref")))
}
fn has_owned_route_shape(row: &Value, device: &str) -> bool {
    let dst = row.get("dst").and_then(Value::as_str).unwrap_or("default");
    let proto = row.get("protocol")
        .and_then(|v| v.as_str().map(str::to_owned).or_else(|| v.as_u64().map(|n|n.to_string())));
    let kind = row.get("type").and_then(Value::as_str).unwrap_or("unicast");
    dst == "default" && proto.as_deref() == Some("242")
        && (kind == "unreachable" || (kind == "unicast"
            && row.get("dev").and_then(Value::as_str) == Some(device)))
}
fn rule_matches(row: &Value, table: u32, value: u32, mask_value: u32) -> bool {
    let lookup = int_value(row.get("table"));
    let as_int = |field: &str| row.get(field).and_then(|v|v.as_str().and_then(|s|
        u32::from_str_radix(s.trim_start_matches("0x"),16).ok())
        .or_else(||v.as_u64().map(|n|n as u32)));
    lookup == Some(table as u64) && as_int("fwmark") == Some(value)
        && as_int("fwmask") == Some(mask_value)
}
fn prior_entries(cfg: &SdwanConfig) -> Vec<(u32,u32,String)> {
    cfg.uplinks.iter().enumerate().map(|(idx,w)| (w.table,sdwan::mark(idx),w.device.clone())).collect()
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Owned {
    table:u32, pref:u32, mark:u32, mask:u32, device:String,
}
fn objects(entries: &[(u32,u32,String)]) -> Vec<Owned> {
    if entries.is_empty(){return vec![];}
    let mut owned=vec![Owned{table:sdwan::QUARANTINE_TABLE,pref:sdwan::QUARANTINE_PRIORITY,
        mark:sdwan::QUARANTINE_MARK,mask:sdwan::MARK_MASK,device:String::new()}];
    for (index,(table,mark,device)) in entries.iter().enumerate() {
        owned.push(Owned{table:*table,pref:PRIORITY+index as u32,mark:*mark,
            mask:sdwan::MARK_MASK,device:device.clone()});
        owned.push(Owned{table:sdwan::PROBE_TABLE_BASE+index as u32,
            pref:sdwan::PROBE_PRIORITY_BASE+index as u32,
            mark:sdwan::PROBE_FLAG|mark,mask:sdwan::OWNED_MARK_MASK,
            device:device.clone()});
    }
    owned
}
fn verify_ownership(old: Option<&Journal>, target: &[(u32,u32,String)]) -> Result<()> {
    let old_objects=old.map(|j|objects(&j.uplinks)).unwrap_or_default();
    let new_objects=objects(target);
    let mut all=new_objects.clone();
    for item in &old_objects {if !all.contains(item){all.push(item.clone());}}
    let rules=observed_rules()?;
    for item in &all {
        let existing=rules.iter().filter(|r|rule_priority(r)==Some(item.pref as u64))
            .collect::<Vec<_>>();
        let owned=old_objects.contains(item);
        if existing.len()>1 || (existing.len()==1 &&
            (!owned || !rule_matches(existing[0],item.table,item.mark,item.mask))) {
            bail!("SD-WAN rule ownership conflict; local recovery required");
        }
        let table=observed_table(item.table)?;
        if !table.is_empty() && (!owned || table.len()!=1
            || !has_owned_route_shape(&table[0],&item.device)) {
            bail!("SD-WAN route table ownership conflict; refusing kernel modifications");
        }
    }
    for rule in &rules {
        if let Some(pref)=rule_priority(rule) {
            let reserved=(PRIORITY as u64..PRIORITY as u64+8).contains(&pref)
                || (sdwan::PROBE_PRIORITY_BASE as u64..sdwan::PROBE_PRIORITY_BASE as u64+8).contains(&pref)
                || pref==sdwan::QUARANTINE_PRIORITY as u64;
            if reserved && !old_objects.iter().any(|item| item.pref as u64==pref
                && rule_matches(rule,item.table,item.mark,item.mask)) {
                bail!("unowned kernel rule in SD-WAN reserved priority range");
            }
        }
    }
    Ok(())
}
fn unreachable(table:u32)->Result<()> {
    ip(&args(&["-4","route","replace","unreachable","default","table",&table.to_string(),
        "metric","1","proto",&PROTOCOL.to_string()]))?;
    Ok(())
}
fn gateway_route(w:&Uplink,table:u32)->Result<()> {
    ip(&args(&["-4","route","replace","default","via",&w.gateway4,"dev",&w.device,
        "onlink","table",&table.to_string(),"metric","1","proto",&PROTOCOL.to_string()]))?;
    Ok(())
}
fn insert_rule(item:&Owned)->Result<()> {
    ip(&args(&["-4","rule","add","priority",&item.pref.to_string(),
        "fwmark",&format!("0x{:08x}/0x{:08x}",item.mark,item.mask),
        "lookup",&item.table.to_string()]))?;
    Ok(())
}
fn remove_owned(item:&Owned)->Result<()> {
    // Interrupted boot/cleanup may have installed only one half of the pair.
    // Removal is idempotent, but never deletes somebody else's kernel object.
    let rules=observed_rules()?;
    let matching=rules.iter().filter(|r|rule_priority(r)==Some(item.pref as u64))
        .collect::<Vec<_>>();
    if matching.len()>1 || matching.iter().any(|r|!rule_matches(r,item.table,item.mark,item.mask)) {
        bail!("cannot remove an SD-WAN rule: priority ownership changed");
    }
    if !matching.is_empty() {
        ip(&args(&["-4","rule","del","priority",&item.pref.to_string(),
            "fwmark",&format!("0x{:08x}/0x{:08x}",item.mark,item.mask),
            "lookup",&item.table.to_string()]))?;
    }
    let found=observed_table(item.table)?;
    if found.is_empty() {return Ok(());}
    if found.len()!=1 || !has_owned_route_shape(&found[0],&item.device) {
        bail!("cannot remove route: the owned table has changed unexpectedly");
    }
    let kind=found[0].get("type").and_then(Value::as_str).unwrap_or("unicast");
    if kind=="unreachable" {
        ip(&args(&["-4","route","del","unreachable","default","table",&item.table.to_string()]))?;
    } else {
        ip(&args(&["-4","route","del","default","table",&item.table.to_string()]))?;
    }
    Ok(())
}
fn update_map(cfg: &SdwanConfig, available: &[bool]) -> Result<()> {
    let mapping = sdwan::healthy_map(cfg,available).map_err(anyhow::Error::msg)?;
    let elements = mapping.iter().map(|(key, routing_mark)| {
        let chain = sdwan::verdict_chain_for_mark(*routing_mark, cfg)
            .map_err(anyhow::Error::msg)?;
        Ok::<String, anyhow::Error>(format!("{key} : jump {chain}"))
    }).collect::<Result<Vec<_>>>()?.join(", ");
    let commands = format!("flush map inet aegis sdwan_choice\nadd element inet aegis sdwan_choice {{ {elements} }}\n");
    let path = Path::new(ROOT).join(".choice.nft");
    storage::atomic_bytes(&path,commands.as_bytes())?;
    let result = (|| {
        network::tool_request("nft",&args(&["-c","-f",path.to_str().context("invalid nft path")?]))?;
        network::tool_request("nft",&args(&["-f",path.to_str().context("invalid nft path")?]))?;
        Ok::<(),anyhow::Error>(())
    })();
    let _ = fs::remove_file(&path);
    result
}

/// A native TCP connect can only succeed over the explicitly chosen egress:
/// SO_BINDTODEVICE fixes the device and SO_MARK selects its owned WAN table.
/// This prevents main-table/default-route probes reporting another ISP healthy.
#[cfg(target_os="linux")]
fn tcp_probe(w: &Uplink, mark: u32, target: Ipv4Addr, port: u16) -> bool {
    unsafe {
        let fd: RawFd = libc::socket(libc::AF_INET,libc::SOCK_STREAM|libc::SOCK_NONBLOCK|libc::SOCK_CLOEXEC,0);
        if fd < 0 {return false;}
        let outcome = (|| -> Option<bool> {
            let name = CString::new(w.device.clone()).ok()?;
            if libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),(name.as_bytes_with_nul().len()) as libc::socklen_t) != 0 {return None;}
            if libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_MARK,
                (&mark as *const u32).cast(),std::mem::size_of::<u32>() as libc::socklen_t) != 0 {return None;}
            let source = w.source4.split('/').next()?.parse::<Ipv4Addr>().ok()?;
            let local = libc::sockaddr_in { sin_family: libc::AF_INET as u16, sin_port:0,
                sin_addr:libc::in_addr{s_addr:u32::from_ne_bytes(source.octets())}, sin_zero:[0;8] };
            if libc::bind(fd,(&local as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t) != 0 {return None;}
            let remote = libc::sockaddr_in { sin_family:libc::AF_INET as u16,
                sin_port:port.to_be(),sin_addr:libc::in_addr{s_addr:u32::from_ne_bytes(target.octets())},sin_zero:[0;8] };
            let rc = libc::connect(fd,(&remote as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t);
            if rc == 0 {return Some(true);}
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {return None;}
            let mut poll = libc::pollfd{fd,events:libc::POLLOUT,revents:0};
            if libc::poll(&mut poll,1,450) != 1 {return None;}
            let mut error: libc::c_int = 0;
            let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_ERROR,
                (&mut error as *mut libc::c_int).cast(),&mut size) != 0 || error != 0 {return None;}
            Some(true)
        })().unwrap_or(false);
        libc::close(fd);
        outcome
    }
}
#[cfg(not(target_os="linux"))]
fn tcp_probe(_w:&Uplink,_mark:u32,_target:Ipv4Addr,_port:u16)->bool {false}

/// Join each owned probe handle before filtering results. A panic is a failed probe.
/// Iterator::filter passes a shared reference; JoinHandle::join consumes its handle.
pub(crate) fn count_successful_probe_workers(workers: Vec<std::thread::JoinHandle<bool>>) -> usize {
    workers.into_iter()
        .map(|worker| worker.join().unwrap_or(false))
        .filter(|success| *success)
        .count()
}

fn sample(w: &Uplink, mark: u32) -> bool {
    if fs::read_to_string(format!("/sys/class/net/{}/carrier",w.device))
        .ok().is_none_or(|s|s.trim()!="1") {return false;}
    let targets=w.probes4.clone();
    let workers=targets.into_iter().map(|p| {
        let device=w.clone();
        std::thread::spawn(move || p.host.parse::<Ipv4Addr>()
            .ok().is_some_and(|ip|tcp_probe(&device,mark,ip,p.port)))
    }).collect::<Vec<_>>();
    let total=workers.len();
    let yes = count_successful_probe_workers(workers);
    yes>total/2
}

fn reconcile_samples(cfg:&SdwanConfig,journal:&mut Journal,now:u64,force:bool)->Result<bool> {
    if !force && now.saturating_sub(journal.last_sample_at)<HEALTH_INTERVAL {return Ok(false);}
    let results=cfg.uplinks.iter().enumerate().map(|(idx,w)| {
        let w=w.clone();
        std::thread::spawn(move || sample(&w,sdwan::PROBE_FLAG|sdwan::mark(idx)))
    }).collect::<Vec<_>>();
    let flags=results.into_iter().map(|worker|worker.join().unwrap_or(false)).collect::<Vec<_>>();
    journal.last_sample_at=now;
    let mut changed=false;
    for (idx, (wan,success)) in journal.health.iter_mut().zip(flags).enumerate() {
        if wan.update(success,now) {
            changed=true;
            // Preserve the current per-flow NAT identity. Down WAN becomes
            // unreachable; up WAN is installed before new-flow selection.
            if wan.up {gateway_route(&cfg.uplinks[idx],cfg.uplinks[idx].table)?;}
            else {unreachable(cfg.uplinks[idx].table)?;}
        }
    }
    // Every nft reload reconstructs the entire owned table, and resets its
    // selection map to QUARANTINE_MARK. Refresh the bounded map even if link
    // health has not changed, otherwise healthy WANs could remain unusable.
    update_map(cfg,&journal.health.iter().map(|h|h.up).collect::<Vec<_>>())?;
    Ok(changed)
}

pub fn bootstrap(dir: &Path) -> Result<Value> {
    maintenance::require_appliance()?;
    let _lock=io_dir()?;
    let state:runtime::Snapshot=serde_json::from_slice(&storage::read_bounded(
        &dir.join("state.json"),storage::MAX_STATE)?)?;
    state.policy.validate().map_err(anyhow::Error::msg)?;
    let config=&state.policy.sdwan;
    let previous=load_journal()?;
    let target=prior_entries(config);
    // Never reorder WAN marks while a connection table may still contain them.
    if previous.as_ref().is_some_and(|j|config.enabled && j.uplinks!=target) {
        bail!("SD-WAN WAN identity/order changed within one boot; cold boot or explicit recovery required");
    }
    verify_ownership(previous.as_ref(),&target)?;
    if !config.enabled {
        if let Some(old)=previous {
            for item in &objects(&old.uplinks) { remove_owned(item)?; }
            restore_rpfilter(&old.rpfilter_before)?;
            fs::remove_file(Path::new(ROOT).join("owned.json"))?;
        }
        crate::sdwan_dualstack::bootstrap(config)?;
        return Ok(json!({"enabled":false,"active":false}));
    }
    // Record exact ownership *before* writing to the kernel. A power loss
    // halfway through bootstrap can then resume safely with verified objects;
    // otherwise the next boot would see its own orphaned routes as foreign.
    let prior_rpf=config.uplinks.iter().map(|w|read_rpfilter(&w.device).map(|v|(w.device.clone(),v)))
        .collect::<Result<Vec<_>>>()?;
    let journal=Journal {version:1,boot_id:boot_id()?,config_sha256:digest(config)?,
        uplinks:target.clone(),health:vec![WanHealth::new();config.uplinks.len()],
        rpfilter_before: previous.as_ref().filter(|p|p.rpfilter_before.len()==config.uplinks.len())
            .map(|p|p.rpfilter_before.clone()).unwrap_or(prior_rpf),last_sample_at:0};
    store_journal(&journal)?;
    configure_rpfilter(config,Some(&journal))?;
    // The untrusted model, legacy ECMP service and ordinary firewall API
    // cannot own or modify these exact native route/mark identities.
    let catalog=objects(&target);
    for item in &catalog {
        if item.pref>=sdwan::PROBE_PRIORITY_BASE && item.pref<sdwan::PROBE_PRIORITY_BASE+8 {
            let idx=(item.pref-sdwan::PROBE_PRIORITY_BASE) as usize;
            gateway_route(&config.uplinks[idx],item.table)?;
        } else {
            unreachable(item.table)?;
        }
        if observed_rules()?.iter().all(|r|rule_priority(r)!=Some(item.pref as u64)) {
            insert_rule(item)?;
        }
    }
    // Probes are blocked by the independent bootstrap INPUT guard until the
    // controller starts; intentionally keep ALL client packets quarantined.
    update_map(config,&vec![false;config.uplinks.len()])?;
    crate::sdwan_dualstack::bootstrap(config)?;
    Ok(json!({"enabled":true,"uplinks":config.uplinks.len(),"healthy":0,
        "client_routes":"unreachable_until_qualified","active_probe_routes":true}))
}

/// Called from the existing authenticated Rust actuator's periodic tick.
pub fn tick(policy: &Policy) -> Result<Option<Value>> {
    if !policy.sdwan.enabled {return Ok(None);}
    maintenance::require_appliance()?;
    let _lock=io_dir()?;
    let mut j=load_journal()?.context("SD-WAN is configured but no owned route journal exists")?;
    if j.config_sha256!=digest(&policy.sdwan)? || j.uplinks!=prior_entries(&policy.sdwan) {
        bail!("SD-WAN operational route identity differs from active policy");
    }
    let now=runtime::now();
    if now.saturating_sub(j.last_sample_at)<HEALTH_INTERVAL {return Ok(None);}
    let changed=reconcile_samples(&policy.sdwan,&mut j,now,false)?;
    // Tunnels remain at their validated quarantine fwmark until this succeeds.
    sync_wireguard(&policy.sdwan,&j.health)?;
    // M34's independent IPv6 and egress-anchor reconcilers execute only
    // after the physical WAN socket marks follow the qualified underlay.
    let health4=j.health.iter().map(|h|h.up).collect::<Vec<_>>();
    let dual=match crate::sdwan_dualstack::tick(policy,&health4) {
        Ok(value)=>value,
        Err(err)=>{
            let _=crate::sdwan_dualstack::emergency_quarantine(&policy.sdwan);
            return Err(err);
        }
    };
    store_journal(&j)?;
    if changed || dual.is_some() {
        Ok(Some(json!({"sdwan_health_changed":changed,"healthy":j.health.iter().filter(|h|h.up).count(),
            "total":j.health.len(),"dualstack":dual})))
    } else {Ok(None)}
}

/// Read-only keepalived eligibility check. A node with no fresh independently
/// qualified WAN must drop its HA VIP, instead of becoming a blackhole master.
/// This never selects WANs or mutates state and cannot be influenced by AI text.
pub fn ha_ready(dir:&Path) -> Result<bool> {
    maintenance::require_appliance()?;
    let state:runtime::Snapshot=serde_json::from_slice(&storage::read_bounded(
        &dir.join("state.json"),storage::MAX_STATE)?)?;
    if !state.policy.sdwan.enabled {return Ok(true);}
    let journal=match load_journal()? {Some(j)=>j,None=>return Ok(false)};
    if journal.config_sha256!=digest(&state.policy.sdwan)? ||
       journal.uplinks!=prior_entries(&state.policy.sdwan) {return Ok(false);}
    let current=runtime::now();
    if current.saturating_sub(journal.last_sample_at)>20 {return Ok(false);}
    Ok(journal.health.iter().any(|h|h.up)
        && crate::sdwan_dualstack::ha_ready(&state.policy.sdwan,current)?)
}

/// Apply each native WireGuard interface's *outer UDP socket* fwmark.
/// The advanced service starts its tunnels with a quarantine mark. This
/// native operation only changes the selected tunnel mark after at least one
/// independently probed WAN is ready, keeping its encrypted transport inside
/// the same owned policy-routing tables used for LAN sessions.
fn decode_fwmark(raw: &str) -> Result<u32> {
    let text=raw.trim();
    if text=="off" {return Ok(0);}
    let hex=text.strip_prefix("0x").context("WireGuard fwmark must be hex or off")?;
    Ok(u32::from_str_radix(hex,16)?)
}
fn sync_wireguard(cfg:&SdwanConfig,health:&[WanHealth])->Result<()> {
    if cfg.wireguard_overlays.is_empty() {return Ok(());}
    let chosen=health.iter().position(|h|h.up)
        .map(sdwan::mark).unwrap_or(sdwan::QUARANTINE_MARK);
    let value=format!("0x{chosen:08x}");
    for tunnel in &cfg.wireguard_overlays {
        let actual=String::from_utf8(network::tool_request("wg",
            &args(&["show",tunnel,"fwmark"]))?)?;
        if decode_fwmark(&actual)?!=chosen {
            network::tool_request("wg",&args(&["set",tunnel,"fwmark",&value]))?;
            let observed=String::from_utf8(network::tool_request("wg",
                &args(&["show",tunnel,"fwmark"]))?)?;
            if decode_fwmark(&observed)?!=chosen {
                bail!("WireGuard SD-WAN socket mark did not match the owned WAN route");
            }
        }
    }
    Ok(())
}

pub fn status(live:bool) -> Value {
    if !live {return json!({"active":false,"mode":"lab"});}
    match load_journal() {
        Ok(Some(j))=>json!({"active":true,"healthy":j.health.iter().filter(|h|h.up).count(),
            "uplinks":j.uplinks.len(),"dualstack":crate::sdwan_dualstack::status(),
            "states":j.health.iter().zip(j.uplinks.iter()).map(|(health,(table,_,device))|
                json!({"device":device,"table":table,"up":health.up,"good":health.good,"bad":health.bad})).collect::<Vec<_>>()}),
        Ok(None)=>json!({"active":false}),
        Err(e)=>json!({"active":false,"error":e.to_string()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn probe_workers_count_success_and_fail_closed_on_panic() {
        assert_eq!(count_successful_probe_workers(Vec::new()), 0);
        let workers = vec![
            std::thread::spawn(|| true),
            std::thread::spawn(|| false),
            std::thread::spawn(|| -> bool { panic!("expected probe thread failure") }),
        ];
        assert_eq!(count_successful_probe_workers(workers), 1);
    }
    #[test]
    fn guarded_health_hysteresis() {
        let mut h=WanHealth::new();
        assert!(!h.update(true,10));
        assert!(!h.update(true,11));
        assert!(h.update(true,12));
        assert!(!h.update(false,13));
        assert!(!h.update(false,14));
        assert!(h.update(false,15));
        assert!(!h.update(true,16));
        assert!(!h.update(true,17));
        assert!(!h.update(true,18));
        assert!(h.update(true,25));
    }
    #[test]
    fn wireguard_mark_format_is_canonicalized() {
        assert_eq!(decode_fwmark("0x10\n").unwrap(),0x10);
        assert_eq!(decode_fwmark("0x00000010\n").unwrap(),0x10);
        assert_eq!(decode_fwmark("off").unwrap(),0);
        assert!(decode_fwmark("10").is_err());
    }
}
