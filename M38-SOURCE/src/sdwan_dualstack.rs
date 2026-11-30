//! M34 native IPv6 underlay and stable-egress anchor controller.
//!
//! This module is called *only* from the authenticated, privileged M33 route
//! actuator while holding its exclusive lock. It owns an independent IPv6
//! route journal, the IPv6 verdict map, and optional dual-stack WireGuard
//! anchor routes. It does not own firewall ACCEPT decisions or bypass IPS.
//! Internet applications using a public-IP-changing direct WAN cannot have
//! their existing TCP identity preserved. Anchor mode retains the external
//! identity only while the independent egress anchor remains reachable.
use crate::{network, policy::Policy, runtime, sdwan::{self, EgressAnchor, SdwanConfig, Uplink}, storage};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{ffi::CString, fs, net::{IpAddr, Ipv4Addr, Ipv6Addr}, os::fd::RawFd, path::Path};

const ROOT: &str = "/run/aegis/sdwan";
const PROTOCOL: &str = "242";
const HEALTH_INTERVAL: u64 = 5;
const FAILED_SAMPLES: u8 = 3;
const RECOVERY_SAMPLES: u8 = 3;
const RECOVERY_HOLD: u64 = 10;
const V6_MAIN_PRIORITY: u32 = 19000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Health { up:bool, good:u8, bad:u8, since:u64 }
impl Health {
    fn new() -> Self {Self{up:false,good:0,bad:0,since:0}}
    fn update(&mut self,good:bool,now:u64)->bool {
        if good {self.good=self.good.saturating_add(1).min(RECOVERY_SAMPLES);self.bad=0;}
        else {self.bad=self.bad.saturating_add(1).min(FAILED_SAMPLES);self.good=0;}
        let was=self.up;
        if self.up && self.bad>=FAILED_SAMPLES {self.up=false;self.since=now;}
        if !self.up && self.good>=RECOVERY_SAMPLES && (self.since==0 || now.saturating_sub(self.since)>=RECOVERY_HOLD) {
            self.up=true;self.since=now;
        }
        self.up!=was
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedJournal {
    version:u32,
    boot_id:String,
    config_hash:String,
    ipv6:bool,
    /// Table/device order is immutable within a boot due to conntrack marks.
    uplinks:Vec<(u32,String)>,
    anchor:Option<String>,
    health6:Vec<Health>,
    anchor_health:Health,
    last_sample:u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct RouteOwner {family:&'static str,table:u32,priority:u32,mark:u32,mask:u32,device:String,probe:bool}
fn journal_path()->std::path::PathBuf{Path::new(ROOT).join("dualstack-owned.json")}
fn boot_id()->Result<String>{Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_owned())}
fn digest(cfg:&SdwanConfig)->Result<String>{Ok(hex::encode(Sha256::digest(serde_json::to_vec(cfg)?)))}
fn load()->Result<Option<OwnedJournal>> {
    let p=journal_path(); if !p.exists(){return Ok(None);}
    let j:OwnedJournal=serde_json::from_slice(&storage::read_bounded(&p,32*1024)?)?;
    if j.version!=1 || j.boot_id!=boot_id()? || j.health6.len()!=j.uplinks.len() {
        bail!("M34 dual-stack route journal is foreign, stale or corrupt; manual fail-closed recovery required");
    }
    Ok(Some(j))
}
fn store(j:&OwnedJournal)->Result<()>{storage::atomic_json(&journal_path(),j)}
fn ip(v:&[String])->Result<String>{Ok(String::from_utf8(network::ip_request(v)?)?)}
fn cmd(v:&[&str])->Vec<String>{v.iter().map(|x|(*x).to_owned()).collect()}
fn json_rules(family:&str)->Result<Vec<Value>> {
    let raw=ip(&cmd(&[family,"-j","rule","show"]))?;
    Ok(serde_json::from_str::<Value>(&raw)?.as_array().cloned().context("invalid ip -j rule output")?)
}
fn json_routes(family:&str,table:u32)->Result<Vec<Value>>{
    let raw=match ip(&cmd(&[family,"-j","route","show","table",&table.to_string()])) {
        Ok(result)=>result,
        Err(e) if e.to_string().contains("FIB table does not exist")=>return Ok(vec![]),
        Err(e)=>return Err(e),
    };
    Ok(serde_json::from_str::<Value>(&raw)?.as_array().cloned().context("invalid ip -j route output")?)
}
fn num(v:Option<&Value>)->Option<u64>{match v? {Value::Number(n)=>n.as_u64(),Value::String(s)=>s.parse().ok(),_=>None}}
fn marknum(v:Option<&Value>)->Option<u32>{
    match v? {
        Value::Number(n)=>n.as_u64().and_then(|x|u32::try_from(x).ok()),
        Value::String(s)=>if let Some(h)=s.strip_prefix("0x") {u32::from_str_radix(h,16).ok()}else{s.parse().ok()},
        _=>None,
    }
}
fn matches_rule(row:&Value,own:&RouteOwner)->bool {
    num(row.get("priority").or_else(||row.get("pref")))==Some(own.priority as u64)
        && num(row.get("table"))==Some(own.table as u64)
        && marknum(row.get("fwmark"))==Some(own.mark)
        && marknum(row.get("fwmask"))==Some(own.mask)
}
fn matches_route(row:&Value,own:&RouteOwner)->bool {
    let dst=row.get("dst").and_then(Value::as_str).unwrap_or("default");
    let proto=row.get("protocol").and_then(Value::as_str).map(str::to_owned).or_else(||num(row.get("protocol")).map(|x|x.to_string()));
    let kind=row.get("type").and_then(Value::as_str).unwrap_or("unicast");
    dst=="default" && proto.as_deref()==Some(PROTOCOL)
      && (kind=="unreachable" || (kind=="unicast" && row.get("dev").and_then(Value::as_str)==Some(own.device.as_str())))
}
fn owners(j:&OwnedJournal)->Vec<RouteOwner> {
    let mut out=Vec::new();
    if j.ipv6 {
        out.push(RouteOwner{family:"-6",table:sdwan::QUARANTINE_TABLE,priority:sdwan::QUARANTINE_PRIORITY,
            mark:sdwan::QUARANTINE_MARK,mask:sdwan::MARK_MASK,device:String::new(),probe:false});
        for (index,(table,device)) in j.uplinks.iter().enumerate(){
            out.push(RouteOwner{family:"-6",table:*table,priority:V6_MAIN_PRIORITY+index as u32,
                mark:sdwan::mark(index),mask:sdwan::MARK_MASK,device:device.clone(),probe:false});
            out.push(RouteOwner{family:"-6",table:sdwan::PROBE_TABLE_BASE+index as u32,
                priority:sdwan::PROBE_PRIORITY_BASE+index as u32,mark:sdwan::PROBE_FLAG|sdwan::mark(index),
                mask:sdwan::OWNED_MARK_MASK,device:device.clone(),probe:true});
        }
    }
    if let Some(tunnel)=&j.anchor {
        for family in ["-4","-6"] {
            out.push(RouteOwner{family,table:sdwan::ANCHOR_TABLE,priority:sdwan::ANCHOR_PRIORITY,
                mark:sdwan::ANCHOR_MARK,mask:sdwan::MARK_MASK,device:tunnel.clone(),probe:false});
            out.push(RouteOwner{family,table:sdwan::ANCHOR_PROBE_TABLE,priority:sdwan::ANCHOR_PROBE_PRIORITY,
                mark:sdwan::PROBE_FLAG|sdwan::ANCHOR_MARK,mask:sdwan::OWNED_MARK_MASK,device:tunnel.clone(),probe:true});
        }
    }
    out
}
fn reserved(own:&RouteOwner)->bool {
    (18900..=18907).contains(&own.priority) || (19000..=19007).contains(&own.priority)
        || [sdwan::QUARANTINE_PRIORITY,sdwan::ANCHOR_PRIORITY,sdwan::ANCHOR_PROBE_PRIORITY].contains(&own.priority)
}
fn preflight(old:Option<&OwnedJournal>,new:&OwnedJournal)->Result<()> {
    let old_owners=old.map(owners).unwrap_or_default();
    let mut union=old_owners.clone();
    for x in owners(new) {if !union.contains(&x){union.push(x);}}
    for family in ["-4","-6"] {
        let rules=json_rules(family)?;
        for own in union.iter().filter(|x|x.family==family){
            let matches=rules.iter().filter(|r|num(r.get("priority").or_else(||r.get("pref")))==Some(own.priority as u64)).collect::<Vec<_>>();
            if matches.len()>1 || matches.iter().any(|r| !old_owners.contains(own) || !matches_rule(r,own)) {
                bail!("M34 route rule ownership collision: {family} priority {}",own.priority);
            }
            let table=json_routes(family,own.table)?;
            if !table.is_empty() && (!old_owners.contains(own) || table.len()!=1 || !matches_route(&table[0],own)) {
                bail!("M34 reserved routing table conflict: {family} {}",own.table);
            }
        }
        // Fail closed for previously unknown foreign priorities, even if they
        // were not part of the current configured list.
        for rule in &rules {
            let priority=num(rule.get("priority").or_else(||rule.get("pref"))).unwrap_or(u64::MAX);
            let possible=RouteOwner{family,table:0,priority:priority as u32,mark:0,mask:0,device:String::new(),probe:false};
            if priority<=u32::MAX as u64 && reserved(&possible)
                && !(family=="-4" && priority!=sdwan::ANCHOR_PRIORITY as u64 && priority!=sdwan::ANCHOR_PROBE_PRIORITY as u64)
                && !old_owners.iter().any(|x|x.family==family && matches_rule(rule,x)) {
                bail!("unexpected route rule at a reserved M34 priority {family} {priority}");
            }
        }
    }
    Ok(())
}
fn unreachable(family:&str,table:u32)->Result<()>{
    ip(&cmd(&[family,"route","replace","unreachable","default","table",&table.to_string(),"metric","1","proto",PROTOCOL]))?;Ok(())
}
fn wan_route6(w:&Uplink,table:u32)->Result<()>{
    let v6=w.ipv6.as_ref().context("WAN missing IPv6 config")?;
    ip(&cmd(&["-6","route","replace","default","via",&v6.gateway6,"dev",&w.device,
        "onlink","table",&table.to_string(),"metric","1","proto",PROTOCOL]))?;Ok(())
}
fn tunnel_route(family:&str,device:&str,table:u32)->Result<()>{
    ip(&cmd(&[family,"route","replace","default","dev",device,"table",&table.to_string(),
        "metric","1","proto",PROTOCOL]))?;Ok(())
}
fn install_rule(item:&RouteOwner)->Result<()>{
    ip(&cmd(&[item.family,"rule","add","priority",&item.priority.to_string(),"fwmark",
        &format!("0x{:08x}/0x{:08x}",item.mark,item.mask),"lookup",&item.table.to_string()]))?;Ok(())
}
fn remove_own(item:&RouteOwner)->Result<()> {
    let rules=json_rules(item.family)?;
    let matches=rules.iter().filter(|r|num(r.get("priority").or_else(||r.get("pref")))==Some(item.priority as u64)).collect::<Vec<_>>();
    if matches.len()>1 || matches.iter().any(|r|!matches_rule(r,item)) {bail!("M34 ownership changed; route removal denied");}
    if !matches.is_empty() {
        ip(&cmd(&[item.family,"rule","del","priority",&item.priority.to_string(),"fwmark",
            &format!("0x{:08x}/0x{:08x}",item.mark,item.mask),"lookup",&item.table.to_string()]))?;
    }
    let found=json_routes(item.family,item.table)?;
    if found.is_empty(){return Ok(());}
    if found.len()!=1 || !matches_route(&found[0],item) {bail!("M34 route table was modified by a foreign owner");}
    if found[0].get("type").and_then(Value::as_str)==Some("unreachable") {
        ip(&cmd(&[item.family,"route","del","unreachable","default","table",&item.table.to_string()]))?;
    } else {
        ip(&cmd(&[item.family,"route","del","default","table",&item.table.to_string()]))?;
    }
    Ok(())
}
fn map6(cfg:&SdwanConfig,up:&[bool])->Result<()> {
    if !cfg.ipv6_enabled {return Ok(());}
    let healthy=if cfg.egress_anchor.is_some(){vec![false;cfg.uplinks.len()]}else{up.to_vec()};
    let entries=sdwan::healthy_map(cfg,&healthy).map_err(anyhow::Error::msg)?;
    let mut lines=Vec::new();
    for (slot,mark) in entries {
        lines.push(format!("{slot} : jump {}",sdwan::verdict_chain_for_mark(mark,cfg).map_err(anyhow::Error::msg)?));
    }
    let content=format!("flush map inet aegis sdwan_choice6\nadd element inet aegis sdwan_choice6 {{ {} }}\n",lines.join(", "));
    let p=Path::new(ROOT).join(".choice6.nft");
    storage::atomic_bytes(&p,content.as_bytes())?;
    let out=(||{
        network::tool_request("nft",&cmd(&["-c","-f",p.to_str().context("path")?]))?;
        network::tool_request("nft",&cmd(&["-f",p.to_str().context("path")?]))?;
        Ok::<(),anyhow::Error>(())
    })();
    let _=fs::remove_file(&p);out
}

/// Socket bound to a physical WAN or the managed encrypted tunnel; the
/// fwmark selects only our owned probe FIB, not a leaked main-table route.
#[cfg(target_os="linux")]
fn connect_probe(device:&str,source:IpAddr,host:IpAddr,port:u16,mark:u32)->bool {
    if std::mem::discriminant(&source)!=std::mem::discriminant(&host) || port==0 {return false;}
    unsafe {
        let fam=if host.is_ipv6(){libc::AF_INET6}else{libc::AF_INET};
        let fd:RawFd=libc::socket(fam,libc::SOCK_STREAM|libc::SOCK_NONBLOCK|libc::SOCK_CLOEXEC,0);
        if fd<0{return false;}
        let success=(||->Option<bool>{
            let name=CString::new(device).ok()?;
            if libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),name.as_bytes_with_nul().len() as libc::socklen_t)!=0{return None;}
            if libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_MARK,
                (&mark as *const u32).cast(),std::mem::size_of::<u32>() as libc::socklen_t)!=0{return None;}
            let (rc,connect_rc)=match (source,host) {
                (IpAddr::V4(src),IpAddr::V4(dst))=>{
                    let local=libc::sockaddr_in{sin_family:libc::AF_INET as u16,sin_port:0,
                        sin_addr:libc::in_addr{s_addr:u32::from_ne_bytes(src.octets())},sin_zero:[0;8]};
                    let remote=libc::sockaddr_in{sin_family:libc::AF_INET as u16,sin_port:port.to_be(),
                        sin_addr:libc::in_addr{s_addr:u32::from_ne_bytes(dst.octets())},sin_zero:[0;8]};
                    (libc::bind(fd,(&local as *const libc::sockaddr_in).cast(),std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t),
                     remote)
                }
                (IpAddr::V6(src),IpAddr::V6(dst))=>{
                    let local=libc::sockaddr_in6{sin6_family:libc::AF_INET6 as u16,sin6_port:0,sin6_flowinfo:0,
                        sin6_addr:libc::in6_addr{s6_addr:src.octets()},sin6_scope_id:0};
                    if libc::bind(fd,(&local as *const libc::sockaddr_in6).cast(),std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)!=0 {return None;}
                    let remote=libc::sockaddr_in6{sin6_family:libc::AF_INET6 as u16,sin6_port:port.to_be(),sin6_flowinfo:0,
                        sin6_addr:libc::in6_addr{s6_addr:dst.octets()},sin6_scope_id:0};
                    let connected=libc::connect(fd,(&remote as *const libc::sockaddr_in6).cast(),std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t);
                    if connected==0 {return Some(true);}
                    if std::io::Error::last_os_error().raw_os_error()!=Some(libc::EINPROGRESS){return None;}
                    let mut poll=libc::pollfd{fd,events:libc::POLLOUT,revents:0};
                    if libc::poll(&mut poll,1,500)!=1 {return None;}
                    let mut error:libc::c_int=0;let mut size=std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    if libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_ERROR,(&mut error as *mut libc::c_int).cast(),&mut size)!=0 || error!=0 {return None;}
                    return Some(true);
                }
                _=>return None,
            };
            if rc!=0 {return None;}
            let connected=libc::connect(fd,(&connect_rc as *const libc::sockaddr_in).cast(),std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t);
            if connected==0 {return Some(true);}
            if std::io::Error::last_os_error().raw_os_error()!=Some(libc::EINPROGRESS){return None;}
            let mut poll=libc::pollfd{fd,events:libc::POLLOUT,revents:0};
            if libc::poll(&mut poll,1,500)!=1 {return None;}
            let mut error:libc::c_int=0;let mut size=std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_ERROR,(&mut error as *mut libc::c_int).cast(),&mut size)!=0 || error!=0 {return None;}
            Some(true)
        })().unwrap_or(false);
        libc::close(fd);success
    }
}
#[cfg(not(target_os="linux"))]
fn connect_probe(_: &str,_:IpAddr,_:IpAddr,_:u16,_:u32)->bool{false}
fn source6(w:&Uplink)->Option<Ipv6Addr>{w.ipv6.as_ref()?.source6.split('/').next()?.parse().ok()}
fn sample6(w:&Uplink,index:usize)->bool{
    if fs::read_to_string(format!("/sys/class/net/{}/carrier",w.device)).ok().is_none_or(|v|v.trim()!="1"){return false;}
    let Some(src)=source6(w) else{return false;};
    let Some(path)=w.ipv6.as_ref() else {return false;};
    let tasks=path.probes6.iter().map(|probe| {
        let name=w.device.clone();let probe=probe.clone();
        std::thread::spawn(move||probe.host.parse::<Ipv6Addr>().ok().is_some_and(|remote|
            connect_probe(&name,IpAddr::V6(src),IpAddr::V6(remote),probe.port,sdwan::PROBE_FLAG|sdwan::mark(index))))
    }).collect::<Vec<_>>();
    let count=tasks.len();let ok=crate::sdwan_routes::count_successful_probe_workers(tasks);
    ok>count/2
}
fn anchor_ready(anchor:&EgressAnchor)->bool{
    let source4=anchor.source4.split('/').next().and_then(|ip|ip.parse::<Ipv4Addr>().ok());
    let source6=anchor.source6.split('/').next().and_then(|ip|ip.parse::<Ipv6Addr>().ok());
    let peer4=anchor.peer4.parse::<Ipv4Addr>();let peer6=anchor.peer6.parse::<Ipv6Addr>();
    match (source4,source6,peer4,peer6){
        (Some(s4),Some(s6),Ok(p4),Ok(p6))=>{
            let a=anchor.tunnel.clone();let b=anchor.tunnel.clone();let port=anchor.probe_port;
            let v4=std::thread::spawn(move||connect_probe(&a,IpAddr::V4(s4),IpAddr::V4(p4),port,sdwan::PROBE_FLAG|sdwan::ANCHOR_MARK));
            let v6=std::thread::spawn(move||connect_probe(&b,IpAddr::V6(s6),IpAddr::V6(p6),port,sdwan::PROBE_FLAG|sdwan::ANCHOR_MARK));
            v4.join().unwrap_or(false) && v6.join().unwrap_or(false)
        }
        _=>false,
    }
}
fn entries(cfg:&SdwanConfig)->Vec<(u32,String)>{cfg.uplinks.iter().map(|w|(w.table,w.device.clone())).collect()}
fn template(cfg:&SdwanConfig)->Result<OwnedJournal>{
    Ok(OwnedJournal{version:1,boot_id:boot_id()?,config_hash:digest(cfg)?,ipv6:cfg.enabled&&cfg.ipv6_enabled,
        uplinks:if cfg.enabled {entries(cfg)}else{vec![]},
        anchor:if cfg.enabled {cfg.egress_anchor.as_ref().map(|x|x.tunnel.clone())}else{None},
        health6:if cfg.enabled {vec![Health::new();cfg.uplinks.len()]}else{vec![]},
        anchor_health:Health::new(),last_sample:0})
}
/// Only called while M33's root-owned socket/lock holds the global SD-WAN
/// lifecycle. It is safe to repeat after a partial interruption.
pub fn bootstrap(cfg:&SdwanConfig)->Result<Value>{
    let old=load()?;let mut current=template(cfg)?;
    if let Some(previous)=old.as_ref(){
        if previous.uplinks!=current.uplinks && !previous.uplinks.is_empty() && !current.uplinks.is_empty(){
            bail!("M34 WAN identity changed within one boot; cold boot or explicit recovery needed");
        }
        if previous.anchor!=current.anchor && previous.anchor.is_some() && current.anchor.is_some(){
            bail!("M34 anchor tunnel identity changed within one boot");
        }
    }
    preflight(old.as_ref(),&current)?;
    let newowners=owners(&current);
    if let Some(previous)=old.as_ref(){
        for item in owners(previous).iter().filter(|x|!newowners.contains(x)) {remove_own(item)?;}
    }
    if !current.ipv6 && current.anchor.is_none(){
        if journal_path().exists(){fs::remove_file(journal_path())?;}
        return Ok(json!({"enabled":false,"ipv6":false,"anchor":false}));
    }
    // A durable ownership record precedes any kernel object creation.
    store(&current)?;
    for own in &newowners {
        // Route may be absent on first boot; quarantined until probes qualify.
        // Tunnel probe paths remain unreachable until WireGuard exists.
        if current.ipv6 && own.family=="-6" && own.probe
            && (sdwan::PROBE_PRIORITY_BASE..sdwan::PROBE_PRIORITY_BASE+8).contains(&own.priority) {
            wan_route6(&cfg.uplinks[(own.priority-sdwan::PROBE_PRIORITY_BASE) as usize],own.table)?;
        } else if own.probe && own.table==sdwan::ANCHOR_PROBE_TABLE {
            unreachable(own.family,own.table)?;
        } else {
            unreachable(own.family,own.table)?;
        }
        if json_rules(own.family)?.iter().all(|r|num(r.get("priority").or_else(||r.get("pref")))!=Some(own.priority as u64)) {
            install_rule(own)?;
        }
    }
    if current.ipv6 {map6(cfg,&vec![false;cfg.uplinks.len()])?;}
    current.last_sample=0;store(&current)?;
    Ok(json!({"ipv6":current.ipv6,"anchor":current.anchor,"routes":"fail_closed_until_verified"}))
}

pub fn tick(policy:&Policy,physical4:&[bool])->Result<Option<Value>>{
    let cfg=&policy.sdwan;
    if !cfg.enabled || (!cfg.ipv6_enabled && cfg.egress_anchor.is_none()){return Ok(None);}
    let mut j=load()?.context("M34 dual-stack kernel routes have not been bootstrapped")?;
    if j.config_hash!=digest(cfg)? || j.uplinks!=entries(cfg) || j.ipv6!=cfg.ipv6_enabled || j.anchor!=cfg.egress_anchor.as_ref().map(|a|a.tunnel.clone()) {
        bail!("M34 runtime configuration differs from owned routing state");
    }
    let now=runtime::now();
    if now.saturating_sub(j.last_sample)<HEALTH_INTERVAL{return Ok(None);}
    if physical4.len()!=cfg.uplinks.len() {bail!("Physical IPv4 health vector mismatches M34 underlays");}
    j.last_sample=now;
    let mut changed=false;
    if j.ipv6 {
        let tasks=cfg.uplinks.iter().enumerate().map(|(index,w)|{let w=w.clone();std::thread::spawn(move||sample6(&w,index))}).collect::<Vec<_>>();
        let observations=tasks.into_iter().map(|task|task.join().unwrap_or(false)).collect::<Vec<_>>();
        let mut routes_changed=false;
        for (i,seen) in observations.into_iter().enumerate(){
            routes_changed|=j.health6[i].update(seen,now);
        }
        changed|=routes_changed;
        if routes_changed {
            // Only isolate new flows if route ownership is actually changing.
            // Replacing healthy routes every five seconds would otherwise
            // create avoidable per-flow blackouts and a forwarding microburst.
            map6(cfg,&vec![false;cfg.uplinks.len()])?;
            for (i,wan) in cfg.uplinks.iter().enumerate(){
                if j.health6[i].up {wan_route6(wan,wan.table)?;}else{unreachable("-6",wan.table)?;}
            }
        }
        // Always refresh after a firewall policy reload: the compiler safely
        // initializes the new map to quarantine, even when health is unchanged.
        let healthy=j.health6.iter().map(|x|x.up).collect::<Vec<_>>();
        map6(cfg,&healthy)?;
    }
    if let Some(anchor)=&cfg.egress_anchor {
        // The probe FIB always has the tunnel route, even when the client FIB
        // is quarantined. A failed tunnel is thereby able to recover itself.
        if !Path::new("/sys/class/net").join(&anchor.tunnel).exists(){
            for family in ["-4","-6"] {unreachable(family,sdwan::ANCHOR_PROBE_TABLE)?;}
        } else {
            for family in ["-4","-6"] {tunnel_route(family,&anchor.tunnel,sdwan::ANCHOR_PROBE_TABLE)?;}
        }
        let underlay=physical4.iter().copied().any(|x|x);
        let good=underlay && anchor_ready(anchor);
        changed|=j.anchor_health.update(good,now);
        for family in ["-4","-6"] {
            if j.anchor_health.up {tunnel_route(family,&anchor.tunnel,sdwan::ANCHOR_TABLE)?;}
            else {unreachable(family,sdwan::ANCHOR_TABLE)?;}
        }
    }
    store(&j)?;
    Ok(changed.then(||json!({"sdwan_m34_changed":true,"ipv6_healthy":j.health6.iter().filter(|x|x.up).count(),
        "anchor_up":j.anchor_health.up})))
}

/// Emergency isolation after an actuator failure. This can only touch exact
/// journal-owned M34 route objects, never a foreign FIB/table or firewall rule.
/// The caller retains the original error; an independent bootstrap firewall
/// protects startup even if a kernel mutation itself cannot be completed.
pub fn emergency_quarantine(cfg:&SdwanConfig)->Result<()> {
    let Some(mut journal)=load()? else {return Ok(());};
    if journal.config_hash!=digest(cfg)? || journal.uplinks!=entries(cfg) {
        bail!("refusing to quarantine foreign dual-stack route ownership");
    }
    if journal.ipv6 {
        map6(cfg,&vec![false;cfg.uplinks.len()])?;
        for wan in &cfg.uplinks {unreachable("-6",wan.table)?;}
    }
    if journal.anchor.is_some(){
        for family in ["-4","-6"] {unreachable(family,sdwan::ANCHOR_TABLE)?;}
    }
    for health in &mut journal.health6 {*health=Health::new();}
    journal.anchor_health=Health::new();journal.last_sample=0;
    store(&journal)
}

pub fn ha_ready(cfg:&SdwanConfig, now:u64)->Result<bool>{
    if !cfg.ipv6_enabled && cfg.egress_anchor.is_none(){return Ok(true);}
    let Some(j)=load()? else{return Ok(false)};
    if j.config_hash!=digest(cfg)? || now.saturating_sub(j.last_sample)>20{return Ok(false);}
    if cfg.egress_anchor.is_some(){return Ok(j.anchor_health.up);}
    Ok(j.health6.iter().any(|x|x.up))
}
pub fn status()->Value {
    match load(){
        Ok(Some(j))=>json!({"ipv6":j.ipv6,"healthy6":j.health6.iter().filter(|x|x.up).count(),
            "anchor":j.anchor,"anchor_healthy":j.anchor_health.up,"last_sample":j.last_sample}),
        Ok(None)=>json!({"ipv6":false,"anchor":false}),
        Err(e)=>json!({"active":false,"error":e.to_string()}),
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn health_holds_and_recovers(){
        let mut h=Health::new();assert!(!h.update(true,1));assert!(!h.update(true,2));
        assert!(h.update(true,3));assert!(!h.update(false,4));assert!(!h.update(false,5));
        assert!(h.update(false,6));assert!(!h.update(true,7));assert!(!h.update(true,8));
        assert!(!h.update(true,9));assert!(h.update(true,17));
    }
    #[test]
    fn anchor_route_ids_do_not_overlap_physical_or_qos(){
        assert_eq!(sdwan::ANCHOR_MARK & sdwan::MARK_MASK,sdwan::ANCHOR_MARK);
        assert_eq!(sdwan::ANCHOR_MARK & crate::qos::QOS_MARK_MASK,0);
        assert!((0..8).all(|i|sdwan::mark(i)!=sdwan::ANCHOR_MARK));
    }
}
