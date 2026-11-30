//! Per-port NIC feature inspection and guarded, single-bit driver changes.
use super::{inventory, load_state, lock, valid_mac, InventoryInterface, NetworkConfig};
use crate::{policy::Policy, storage};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{ffi::{CStr, CString}, fs, path::Path};

const FEATURES: [(&str, &str, &str); 4] = [
    ("rx-checksum", "Receive checksum", "The NIC validates incoming transport checksums. Disabling returns validation to the kernel."),
    ("tx-checksum-ip-generic", "Transmit checksum", "The NIC completes outgoing checksums. Disabling requires dependent transmit offloads to be idle."),
    ("tx-tcp-segmentation", "TCP segmentation · IPv4", "The NIC segments outbound IPv4 TCP. Enabling requires active scatter/gather and IPv4 transmit checksumming."),
    ("tx-tcp6-segmentation", "TCP segmentation · IPv6", "The NIC segments outbound IPv6 TCP. Enabling requires active scatter/gather and IPv6 transmit checksumming."),
];

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Bit { name: [u8;32], active: u8, available: u8, requested: u8, fixed: u8 }
#[repr(C)]
#[derive(Clone)]
struct DriverState { count: u32, bits: [Bit;256] }
extern "C" {
    fn aegis_nic_read(name: *const libc::c_char, index: u32, mac: *const u8, state: *mut DriverState) -> i32;
    fn aegis_nic_set(name: *const libc::c_char, index: u32, mac: *const u8, prior: *const DriverState, feature: u32, on: i32) -> i32;
    fn aegis_nic_block(prior: *const DriverState, feature: u32, on: i32) -> *const libc::c_char;
}
impl DriverState {
    fn name(bit: &Bit) -> &[u8] { &bit.name[..bit.name.iter().position(|b| *b == 0).unwrap_or(32)] }
    fn index(&self, name: &str) -> Option<usize> {
        self.bits[..self.count as usize].iter().position(|b| Self::name(b) == name.as_bytes())
    }
    fn digest(&self) -> String {
        let mut bytes = Vec::with_capacity(self.count as usize * 36);
        for bit in &self.bits[..self.count as usize] {
            bytes.extend_from_slice(&bit.name);
            bytes.extend_from_slice(&[bit.active,bit.available,bit.requested,bit.fixed]);
        }
        storage::digest(&bytes)
    }
}
struct Port { name: CString, index: u32, mac: [u8;6] }
impl Port {
    fn read(&self) -> Result<DriverState> {
        let mut state = DriverState { count:0, bits:[Bit::default();256] };
        // All buffers are owned for the duration of the call. The C API enforces both array bounds.
        let rc = unsafe { aegis_nic_read(self.name.as_ptr(),self.index,self.mac.as_ptr(),&mut state) };
        ensure!(rc == 0, "Reading NIC feature state failed: {}",std::io::Error::from_raw_os_error(-rc));
        ensure!(state.count > 0 && state.count <= 256, "Invalid NIC feature report");
        Ok(state)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inspect { pub interface_id: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change { pub interface_id: String, pub feature: String, pub enabled: bool, pub expected_view: String }
#[derive(Serialize, Deserialize)]
struct Receipt {
    boot: String, identity: String, before: String, intended: String, feature: String, enabled: bool,
    status: String, at: u64,
}
fn reconcile(r: &Receipt, boot: &str, identity: &str, hash: &str) -> Option<&'static str> {
    if r.boot != boot { return Some("previous boot ended before verification"); }
    if r.identity != identity { return None; }
    if r.intended == hash { return Some("verified after interruption"); }
    if r.before == hash { return Some("original state verified"); }
    None
}
fn boot() -> Result<String> { Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_owned()) }

fn dependencies(config: &NetworkConfig, policy: &Policy, nic: &InventoryInterface) -> Result<Vec<String>> {
    let saved = config.interfaces.iter().find(|i| i.id == nic.id).context("Port is not configured in Aegis")?;
    let mut reasons = Vec::new();
    let base = Path::new("/sys/class/net").join(&nic.name);
    if !saved.enabled || saved.name != nic.name || !nic.carrier || nic.operstate != "up" {
        reasons.push("Enable the configured Ethernet port and establish carrier under its configured name.".into());
    }
    if fs::read_to_string(base.join("device/class")).unwrap_or_default().trim() != "0x020000" {
        reasons.push("A directly attached PCI Ethernet function is required.".into());
    }
    if nic.master.is_some() || config.interfaces.iter().any(|i| i.enabled &&
        (i.parent.as_deref()==Some(nic.id.as_str()) || i.members.contains(&nic.id))) ||
        fs::read_dir(&base)?.collect::<std::io::Result<Vec<_>>>()?.iter().any(|e| e.file_name().to_string_lossy().starts_with("upper_")) {
        reasons.push("A bridge, VLAN, bond or other upper device uses this port. Resolve its attachment first.".into());
    }
    let device = base.join("device");
    if device.join("physfn").try_exists()? || match fs::read_to_string(device.join("sriov_numvfs")) {
        Ok(v) => v.trim().parse::<u32>()? != 0,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => false, Err(e) => return Err(e.into())
    } { reasons.push("A virtual function or assigned SR-IOV function shares this hardware.".into()); }
    if policy.advanced.ha.enabled && policy.advanced.ha.interface==nic.name {
        reasons.push("HA uses this interface. Move HA to a qualified peer or port before tuning it.".into());
    }
    if policy.sdwan.enabled && (policy.sdwan.lan.iter().any(|name| name==&nic.name)
        || policy.sdwan.uplinks.iter().any(|wan| wan.device==nic.name)) {
        reasons.push("Active SD-WAN connection affinity, health, and NAT depend on this port. Disable SD-WAN and reconcile its connections before changing checksum or segmentation offloads.".into());
    }
    if policy.advanced.tunnels.iter().any(|t| t.enabled && t.parent==nic.name) {
        reasons.push("An enabled Aegis tunnel uses this port. Resolve the tunnel dependency first.".into());
    }
    // XDP attachments are reported by iproute2 when a program is bound.
    let links: Vec<Value> = serde_json::from_slice(&super::ip_request(
        &["-j","-d","link","show","dev",&nic.name].map(String::from))?)?;
    ensure!(links.len()==1 && links[0]["ifindex"].as_u64()==Some(nic.ifindex as u64), "Port identity changed during inspection");
    if links[0].get("xdp").is_some_and(|x| !x.is_null()) {
        reasons.push("An XDP program is attached. Resolve packet-processing ownership first.".into());
    }
    let qdiscs: Vec<Value> = serde_json::from_slice(&super::tool_request("tc",
        &["-j","qdisc","show","dev",&nic.name].map(String::from))?)?;
    ensure!(!qdiscs.is_empty(), "Could not verify the port's active traffic-control configuration");
    if qdiscs.iter().any(|q| !matches!(q["kind"].as_str(), Some("mq"|"fq"|"fq_codel"|"pfifo_fast"|"noqueue"))) {
        reasons.push("An active traffic-control queue or classifier owns this port. Resolve its dependencies before changing NIC features.".into());
    }
    let root_filters: Vec<Value> = serde_json::from_slice(&super::tool_request("tc",
        &["-j","filter","show","dev",&nic.name,"root"].map(String::from))?)?;
    if !root_filters.is_empty() {reasons.push("An active root traffic-control filter uses this port. Resolve its ownership before tuning.".into());}
    let chains: Value = serde_json::from_slice(&super::tool_request("nft",
        &["-j","list","chains"].map(String::from))?)?;
    let chains = chains["nftables"].as_array().context("Cannot verify the live firewall hooks")?;
    let owned = |name: &str| chains.iter().any(|row| {
        let c=&row["chain"];
        c["family"]=="inet" && c["table"]=="aegis" && c["name"]==name && c["hook"]=="forward"
    });
    if !owned("forward") { reasons.push("The Aegis forwarding policy must be active before tuning a live NIC.".into()); }
    if owned("ips") && !policy.ips.enabled {
        reasons.push("The live inspection hook and saved IPS configuration disagree. Reconcile inspection before changing NIC features.".into());
    }
    if !owned("ips") && policy.ips.enabled {
        reasons.push("Configured IPS has no observed forwarding hook. Restore its runtime state before tuning.".into());
    }
    Ok(reasons)
}

fn blockers(state: &DriverState, slot: usize, enabled: bool, global: &[String], policy: &Policy, name: &str) -> Vec<String> {
    let mut reasons = global.to_vec();
    if policy.ips.enabled && (slot >= 2 || policy.ips.interfaces.is_empty() || policy.ips.interfaces.iter().any(|i| i==name)) {
        reasons.push("The configured inline inspection path must retain its packet features. Segmentation changes also affect packets crossing between inspected and uninspected ports.".into());
    }
    if slot >= 2 && policy.qos.enabled && policy.qos.links.iter().any(|l| l.interface == name) {
        reasons.push("QoS shapes this port. Resolve its shaping policy before changing packet segmentation.".into());
    }
    let message = unsafe { aegis_nic_block(state,slot as u32,enabled as i32) };
    if !message.is_null() { reasons.push(unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()); }
    reasons
}

pub fn run(dir: &Path, policy: &Policy, live: bool, id: &str, change: Option<&Change>) -> Result<Value> {
    ensure!(valid_mac(id), "Select a physical interface by its configured MAC address");
    if !live {
        ensure!(change.is_none(),"NIC writes require a live appliance");
        return Ok(json!({"available":false,"reason":"Lab mode has no appliance NIC driver. Inspect a live Ethernet port.","features":[]}));
    }
    let _network_lock = lock(dir)?;
    let inventory = inventory()?;
    let net = load_state(dir,&inventory)?;
    let nic = inventory.iter().find(|nic|nic.kind=="ethernet" && nic.id==id).context("Configured physical port is absent")?;
    let mac: [u8;6] = hex::decode(id.replace(':',""))?.try_into().map_err(|_|anyhow::anyhow!("Invalid MAC"))?;
    let port = Port { name:CString::new(nic.name.as_str())?,index:nic.ifindex,mac };
    let state = port.read()?;
    let driver = fs::canonicalize(Path::new(&nic.device_path).join("driver")).context("NIC driver binding unavailable")?;
    let identity = format!("{}|{}|{}|{}",nic.id,nic.device_path,driver.display(),nic.ifindex);
    let boot = boot()?;
    let hash = state.digest();
    let mut global = dependencies(&net.config,policy,nic)?;
    if net.pending.is_some() {global.push("Finish the pending network change first.".into());}
    let path = dir.join(format!("nic-offload-{}.json",hex::encode(mac)));
    let mut last: Option<Receipt> = if path.try_exists()? {
        Some(serde_json::from_slice(&storage::read_bounded(&path,8192)?)?)
    } else {None};
    if let Some(r) = &mut last {
        if r.status=="pending" || r.status=="uncertain" {
            let recovered = reconcile(r,&boot,&identity,&hash);
            if let Some(status)=recovered {r.status=status.into();storage::atomic_json(&path,r)?;}
            else {global.push("An interrupted change has unverified hardware state. Restore the previous feature set or reset the driver during maintenance and reboot before retrying.".into());}
        }
    }
    let fingerprint = storage::digest(&serde_json::to_vec(&(&boot,&identity,&hash,policy.revision,net.config.revision,&global))?);
    let mut rows=Vec::new();
    for (slot,(key,label,explanation)) in FEATURES.iter().enumerate() {
        let bit=state.index(key).map(|i|state.bits[i]);
        rows.push(json!({"feature":key,"label":label,"explanation":explanation,
            "active":bit.map(|b|b.active!=0),"requested":bit.map(|b|b.requested!=0),
            "enable_blockers":blockers(&state,slot,true,&global,policy,&nic.name),
            "disable_blockers":blockers(&state,slot,false,&global,policy,&nic.name)}));
    }
    if let Some(c)=change {
        ensure!(c.expected_view==fingerprint,"Port, policy or dependencies changed. Refresh the NIC view.");
        let slot=FEATURES.iter().position(|f|f.0==c.feature).context("Unsupported hardware offload")?;
        let reasons=blockers(&state,slot,c.enabled,&global,policy,&nic.name);
        ensure!(reasons.is_empty(),"{}",reasons.join(" "));
        let index=state.index(&c.feature).context("Missing driver feature")?;
        let mut intended=state.clone();
        intended.bits[index].active=u8::from(c.enabled);
        intended.bits[index].requested=u8::from(c.enabled);
        let mut receipt=Receipt {boot,identity,before:hash,intended:intended.digest(),feature:c.feature.clone(),
            enabled:c.enabled,status:"pending".into(),at:crate::runtime::now()};
        storage::atomic_json(&path,&receipt)?;
        let rc=unsafe { aegis_nic_set(port.name.as_ptr(),port.index,mac.as_ptr(),&state,slot as u32,c.enabled as i32) };
        receipt.status=match rc {0=>"verified",x if x == -libc::EUCLEAN=>"uncertain",x if x == -libc::ECANCELED=>"rolled back",_=>"rejected"}.into();
        storage::atomic_json(&path,&receipt)?;
        if rc!=0 {bail!("Driver change {}: {}. Reload this port for its measured state.",receipt.status,std::io::Error::from_raw_os_error(-rc));}
        return Ok(json!({"changed":true,"feature":c.feature,"enabled":c.enabled,"status":receipt.status,"interface_id":id}));
    }
    Ok(json!({"available":true,"interface_id":id,"name":nic.name,"driver":driver.file_name().context("Malformed driver binding")?.to_string_lossy(),
         "view":fingerprint,"features":rows,"last_change":last,"lifetime":"current driver instance"}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_write_resolves_only_against_the_same_port_and_boot() {
        let r=Receipt {boot:"boot".into(),identity:"port".into(),before:"off".into(),intended:"on".into(),
            feature:"rx-checksum".into(),enabled:true,status:"pending".into(),at:123};
        assert_eq!(reconcile(&r,"boot","port","on"),Some("verified after interruption"));
        assert_eq!(reconcile(&r,"boot","port","off"),Some("original state verified"));
        assert_eq!(reconcile(&r,"boot","port","other"),None);
        assert_eq!(reconcile(&r,"boot","replacement","on"),None);
        assert_eq!(reconcile(&r,"another boot","port","on"),Some("previous boot ended before verification"));
    }
}
