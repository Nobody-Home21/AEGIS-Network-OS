//! Cross-engine policy coordination. Runtime serializes these transitions with
//! durable state; a failed change replays the prior complete configuration.
use crate::{
    geo,
    policy::{self, ActiveAction, Policy},
    qos, ssh, storage, utm,
};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub fn interfaces(p: &Policy) -> Vec<String> {
    p.effective_interfaces()
        .iter()
        .map(|i| i.name.clone())
        .collect()
}
pub fn dnsmasq_required(p: &Policy) -> bool {
    p.dns.enabled
        || (p.dhcpv4_server_enabled() && !p.dhcp.is_empty())
        || p.advanced
            .dhcp_relay
            .iter()
            .any(|r| r.enabled && !r.local_address.contains(':'))
}

pub fn dhcpv6_required(p: &Policy) -> bool {
    p.advanced
        .dhcp_relay
        .iter()
        .any(|r| r.enabled && r.local_address.contains(':'))
        || p.advanced.ipv6.iter().any(|r| {
            r.enabled
                && (p.advanced.router_advertisements_enabled()
                    || (p.advanced.dhcpv6_server_enabled()
                        && r.mode != crate::advanced::RaMode::Slaac))
        })
}

/// Detect incompatible managed listeners before any native service is stopped.
/// TCP and UDP remain independent; VXLAN devices may share their demultiplexed
/// port, whereas a WireGuard wildcard listener must not claim another service.
pub fn validate_service_ports(p: &Policy) -> Result<()> {
    let mut listeners = std::collections::BTreeMap::new();
    let mut reserve = |protocol: &'static str, port: u16, name: String| -> Result<()> {
        if let Some(previous) = listeners.insert((protocol, port), name.clone()) {
            bail!("{name} conflicts with {previous} on {protocol} port {port}");
        }
        Ok(())
    };
    reserve("TCP", p.management.https_port, "Management HTTPS".into())?;
    if p.management.ssh_enabled {
        reserve("TCP", 22, "Management SSH".into())?;
    }
    if p.dns.enabled || p.dns.system_resolver_enabled() {
        reserve("TCP", 53, "DNS".into())?;
        reserve("UDP", 53, "DNS".into())?;
    }
    if (p.dhcpv4_server_enabled() && !p.dhcp.is_empty())
        || p.advanced
            .dhcp_relay
            .iter()
            .any(|r| r.enabled && !r.local_address.contains(':'))
    {
        reserve("UDP", 67, "DHCP server or relay".into())?;
    }
    if p.advanced.dhcpv6_server_enabled()
        && p.advanced
            .ipv6
            .iter()
            .any(|r| r.enabled && r.mode != crate::advanced::RaMode::Slaac)
        || p.advanced
            .dhcp_relay
            .iter()
            .any(|r| r.enabled && r.local_address.contains(':'))
    {
        reserve("UDP", 547, "DHCPv6 server or relay".into())?;
    }
    if p.advanced.prefix_delegation.iter().any(|r| r.enabled) {
        reserve("UDP", 546, "DHCPv6 delegation client".into())?;
    }
    if p.advanced.time.enabled {
        reserve("UDP", 123, "Managed time service".into())?;
    }
    if p.advanced.routing.enabled && !p.advanced.routing.bgp.is_empty() {
        reserve("TCP", 179, "BGP".into())?;
    }
    if p.advanced.ha.enabled && p.advanced.ha.state_sync {
        reserve("UDP", 3780, "HA state synchronization".into())?;
    }
    if p.utm.enabled {
        reserve("TCP", p.utm.proxy.port, "Web proxy".into())?;
        if p.utm.antivirus.enabled {
            reserve("TCP", utm::ICAP_PORT, "Content inspection".into())?;
        }
    }
    let vxlan = p
        .advanced
        .tunnels
        .iter()
        .filter(|t| t.enabled && t.kind == crate::advanced::TunnelKind::Vxlan)
        .map(|t| t.destination_port)
        .collect::<std::collections::BTreeSet<_>>();
    for port in vxlan {
        reserve("UDP", port, "VXLAN".into())?;
    }
    for tunnel in p.advanced.wireguard.iter().filter(|t| t.enabled) {
        reserve(
            "UDP",
            tunnel.listen_port,
            format!("WireGuard {}", tunnel.name),
        )?;
    }
    Ok(())
}

/// Describe configured inspection paths without treating a declaration as
/// observed native health or decrypted-traffic IDS coverage.
pub fn protection_coverage(p: &Policy) -> Value {
    let geographic_output_interfaces = if p.geo.enabled {
        p.geo
            .scopes
            .iter()
            .filter(|s| {
                s.enabled
                    && s.chain == geo::GeoChain::Output
                    && s.direction == geo::GeoDirection::Outbound
            })
            .flat_map(|s| s.interfaces.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>()
    } else {
        Default::default()
    };
    let wan_interfaces = p
        .effective_interfaces()
        .into_iter()
        .filter(|i| i.zone == "wan")
        .map(|i| i.name)
        .collect::<std::collections::BTreeSet<_>>();
    json!({
        "proxy_enabled":p.utm.enabled,
        "geo_enabled":p.geo.enabled,
        "geo_output_interfaces":geographic_output_interfaces,
        "geo_covers_configured_wan_output":!wan_interfaces.is_empty() && wan_interfaces.is_subset(&geographic_output_interfaces),
        "proxy_geographic_rule_requirement":"output/outbound scope on each actual origin egress path",
        "routed_ips_enabled":p.ips.enabled,
        "suricata_scope":"routed_forwarded_packets",
        "suricata_decrypted_proxy_http":false,
        "proxy_content_antivirus":p.utm.enabled && p.utm.antivirus.enabled,
        "tls_bump_configured":p.utm.enabled && p.utm.proxy.tls.enabled,
        "splice_domains_uninspected":p.utm.proxy.tls.splice_domains,
        "native_health_reported_separately":true
    })
}

/// IPv6 service intent is independent of receiving an IPv4 WAN lease. Enabling
/// forwarding does not add a firewall allow; delegated/tunnel traffic still
/// needs the configured routed policy and an actual upstream route.
pub fn ipv6_forwarding_required(p: &Policy, base_forwarding: bool, address_conflict: bool) -> bool {
    if address_conflict {
        return false;
    }
    let delegated = p.advanced.prefix_delegation.iter().any(|r| r.enabled);
    let advertised = p.advanced.ipv6.iter().any(|r| r.enabled);
    let virtual_routing = p.advanced.routing.enabled
        || p.advanced.wireguard.iter().any(|r| r.enabled)
        || p.advanced.tunnels.iter().any(|r| r.enabled);
    delegated
        || advertised
        || ((base_forwarding || virtual_routing)
            && p.effective_interfaces()
                .iter()
                .flat_map(|i| &i.addresses)
                .any(|a| a.parse::<ipnet::IpNet>().is_ok_and(|n| n.addr().is_ipv6())))
}

/// Reference tracking is shared with the stable-identity network transaction.
/// A deleted interface must not leave an enabled or staged security policy
/// silently pointing at a different path.
pub fn references_interface(p: &Policy, name: &str) -> bool {
    p.geo
        .scopes
        .iter()
        .any(|s| s.interfaces.iter().any(|i| i == name))
        || p.qos.links.iter().any(|l| l.interface == name)
        || p.qos.rules.iter().any(|r| r.interface == name)
        || p.qos.vlan_priority_maps.iter().any(|m| m.interface == name)
        || p.granular_rules.iter().any(|r| {
            r.in_interfaces
                .iter()
                .chain(&r.out_interfaces)
                .any(|i| i == name)
        })
        || p.advanced
            .dhcp_relay
            .iter()
            .any(|r| r.interface == name || r.server_interface == name)
        || p.advanced.ipv6.iter().any(|r| r.interface == name)
        || p.advanced
            .prefix_delegation
            .iter()
            .any(|r| r.uplink == name || r.downstream.iter().any(|d| d.interface == name))
        || p.advanced.tunnels.iter().any(|r| r.parent == name)
        || p.advanced
            .vrfs
            .iter()
            .any(|r| r.interfaces.iter().any(|i| i == name))
        || p.advanced.routing.ospf.iter().any(|r| r.interface == name)
        || p.advanced.ha.interface == name
        || p.advanced.ha.sync_interface == name
}

/// Routed policy follows a validated exact-address transfer to a bridge.
/// Device queuing, VLAN PCP, and VRF membership follow device identity only.
pub fn rename_interfaces(
    p: &mut Policy,
    routed: &std::collections::BTreeMap<String, String>,
    devices: &std::collections::BTreeMap<String, String>,
) {
    let rename = |name: &mut String, map: &std::collections::BTreeMap<String, String>| {
        if let Some(next) = map.get(name) {
            *name = next.clone();
        }
    };
    for scope in &mut p.geo.scopes {
        for name in &mut scope.interfaces {
            rename(name, routed);
        }
    }
    for rule in &mut p.granular_rules {
        for name in rule
            .in_interfaces
            .iter_mut()
            .chain(&mut rule.out_interfaces)
        {
            rename(name, routed);
        }
    }
    for link in &mut p.qos.links {
        rename(&mut link.interface, devices);
    }
    for rule in &mut p.qos.rules {
        rename(&mut rule.interface, devices);
    }
    for mapping in &mut p.qos.vlan_priority_maps {
        rename(&mut mapping.interface, devices);
    }
    for relay in &mut p.advanced.dhcp_relay {
        rename(&mut relay.interface, routed);
        rename(&mut relay.server_interface, routed);
    }
    for lan in &mut p.advanced.ipv6 {
        rename(&mut lan.interface, routed);
    }
    for delegation in &mut p.advanced.prefix_delegation {
        rename(&mut delegation.uplink, routed);
        for downstream in &mut delegation.downstream {
            rename(&mut downstream.interface, routed);
        }
    }
    for tunnel in &mut p.advanced.tunnels {
        rename(&mut tunnel.parent, routed);
    }
    for vrf in &mut p.advanced.vrfs {
        for name in &mut vrf.interfaces {
            rename(name, devices);
        }
    }
    for ospf in &mut p.advanced.routing.ospf {
        rename(&mut ospf.interface, routed);
    }
    rename(&mut p.advanced.ha.interface, routed);
    rename(&mut p.advanced.ha.sync_interface, devices);
}

/// Runs only after the controller has stopped, before a native topology change.
/// Forwarding is held by the independent boot guard while native resources are
/// removed and the confirmed/candidate configuration is subsequently replayed.
pub fn stop_owned(dir: &Path) -> Result<()> {
    use fs2::FileExt;
    crate::maintenance::require_appliance()?;
    crate::updates::check_dir(dir)?;
    let writer = storage::private_file(&dir.join("writer.lock"), false)?;
    writer
        .try_lock_exclusive()
        .context("stop the controller before stopping native extensions")?;
    utm::stop(&utm_paths(dir, true)).context("owned UTM shutdown failed")?;
    qos::apply(dir, &qos::QosConfig::default(), &[]).context("owned QoS shutdown failed")?;
    crate::advanced::stop_owned(&advanced_paths(dir, true))
        .context("owned operational service shutdown failed")?;
    Ok(())
}
fn absolute(dir: &Path) -> PathBuf {
    if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/var/lib/aegis"))
            .join(dir)
    }
}
pub fn utm_paths(dir: &Path, live: bool) -> utm::UtmPaths {
    if live {
        utm::UtmPaths::appliance()
    } else {
        utm::UtmPaths::new(&absolute(dir))
    }
}
pub fn utm_authority(dir: &Path) -> utm::UtmPaths {
    let root = absolute(dir);
    utm::UtmPaths {
        data: root.join("utm-authority"),
        run: root.join("utm-authority-runtime"),
    }
}
pub fn advanced_authority(dir: &Path) -> PathBuf {
    absolute(dir).join("advanced-authority")
}
pub fn advanced_paths(dir: &Path, live: bool) -> PathBuf {
    if live {
        PathBuf::from("/var/lib/aegis/advanced")
    } else {
        absolute(dir).join("advanced")
    }
}
pub fn secret_ids(p: &Policy) -> std::collections::BTreeSet<String> {
    p.advanced
        .wireguard
        .iter()
        .flat_map(|w| {
            std::iter::once(w.private_key_id.clone())
                .chain(w.peers.iter().filter_map(|q| q.preshared_key_id.clone()))
        })
        .collect()
}
/// Authoritative keys live in the atomically restored controller bank. Native
/// services receive private copies outside that bank and cannot traverse it.
pub fn hydrate_secrets(dir: &Path, p: &Policy, live: bool) -> Result<()> {
    use base64::Engine;
    ssh::prepare(dir, p, live)?;
    for id in secret_ids(p) {
        let source = advanced_authority(dir)
            .join("secrets")
            .join(format!("{id}.key"));
        if !source.exists() {
            continue;
        }
        let value = utm::read_regular(&source, 128)?;
        let decoded = base64::engine::general_purpose::STANDARD.decode(&value)?;
        if decoded.len() != 32
            || decoded.iter().all(|b| *b == 0)
            || base64::engine::general_purpose::STANDARD
                .encode(&decoded)
                .as_bytes()
                != value
        {
            bail!("invalid authoritative VPN key");
        }
        let destination = advanced_paths(dir, live).join("secrets");
        storage::private_dir(&destination)?;
        storage::atomic_bytes(&destination.join(format!("{id}.key")), &value)?;
    }
    let authority = utm_authority(dir);
    if authority.ca_cert().exists() || authority.ca_key().exists() {
        let cert = utm::read_regular(&authority.ca_cert(), utm::MAX_CA_BYTES as u64)?;
        let key = utm::read_regular(&authority.ca_key(), utm::MAX_CA_BYTES as u64)?;
        let native = utm_paths(dir, live);
        let changed = utm::read_regular(&native.ca_cert(), utm::MAX_CA_BYTES as u64)
            .ok()
            .as_deref()
            != Some(cert.as_slice())
            || utm::read_regular(&native.ca_key(), utm::MAX_CA_BYTES as u64)
                .ok()
                .as_deref()
                != Some(key.as_slice());
        if changed {
            if live {
                utm::stop(&native)?;
            }
            utm::import_ca(&native, &cert, &key)?;
        }
    }
    Ok(())
}
pub fn backup_bound(name: &str) -> Option<u64> {
    if let Some(bound) = ssh::backup_bound(name) {
        return Some(bound);
    }
    if let Some(file) = name.strip_prefix("geo/databases/") {
        if file.strip_suffix(".csv").is_some_and(geo::valid_digest) {
            return Some(geo::MAX_UPLOAD_BYTES as u64);
        }
        if file.strip_suffix(".json").is_some_and(geo::valid_digest) {
            return Some(1024 * 1024);
        }
    }
    if [
        "utm-authority/ca/inspection-ca.pem",
        "utm-authority/ca/inspection-ca.key",
    ]
    .contains(&name)
    {
        return Some(utm::MAX_CA_BYTES as u64);
    }
    if name
        .strip_prefix("advanced-authority/secrets/")
        .and_then(|s| s.strip_suffix(".key"))
        .is_some_and(crate::advanced::identifier)
    {
        return Some(128);
    }
    None
}
pub fn export_backup(
    dir: &Path,
    p: &Policy,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
    let mut files = ssh::export_backup(dir, p)?;
    for digest in p.geo.database_sha256.iter().chain(p.geo.ipv6_database_sha256.iter()) {
        let csv = format!("geo/databases/{digest}.csv");
        let metadata = format!("geo/databases/{digest}.json");
        anyhow::ensure!(geo::valid_digest(digest), "invalid Geo dataset identity");
        files.insert(csv.clone(), utm::read_regular(&dir.join(csv), geo::MAX_UPLOAD_BYTES as u64)?);
        files.insert(metadata.clone(), utm::read_regular(&dir.join(metadata), 1024 * 1024)?);
    }
    for name in [
        "utm-authority/ca/inspection-ca.pem",
        "utm-authority/ca/inspection-ca.key",
    ] {
        if dir.join(name).exists() {
            files.insert(
                name.into(),
                utm::read_regular(&dir.join(name), utm::MAX_CA_BYTES as u64)?,
            );
        }
    }
    for id in secret_ids(p) {
        let name = format!("advanced-authority/secrets/{id}.key");
        if dir.join(&name).exists() {
            files.insert(name.clone(), utm::read_regular(&dir.join(&name), 128)?);
        }
    }
    // The complete snapshot is validated once by the archive exporter.
    Ok(files)
}
pub fn validate_backup(
    files: &std::collections::BTreeMap<String, Vec<u8>>,
    p: &Policy,
) -> Result<()> {
    use base64::Engine;
    ssh::validate_backup(files, p)?;
    let mut bundle = geo::GeoBundle::default();
    let mut expected_geo_files = std::collections::BTreeSet::new();
    for digest in p
        .geo
        .database_sha256
        .iter()
        .chain(p.geo.ipv6_database_sha256.iter())
    {
        expected_geo_files.insert(format!("geo/databases/{digest}.csv"));
        expected_geo_files.insert(format!("geo/databases/{digest}.json"));
        let data = files
            .get(&format!("geo/databases/{digest}.csv"))
            .context("backup has no selected Geo database")?;
        let metadata = files
            .get(&format!("geo/databases/{digest}.json"))
            .context("backup has no Geo metadata")?;
        let summary: geo::GeoDatabaseSummary = serde_json::from_slice(metadata)?;
        let db = geo::parse_csv(data, Some(summary.family))?;
        if &db.summary.sha256 != digest || db.summary != summary {
            bail!("backup Geo identity is inconsistent");
        }
        if p.geo.ipv6_database_sha256.as_ref() == Some(digest)
            && db.summary.family != geo::GeoFamily::Ipv6
        {
            bail!("backup IPv6 Geo slot does not contain an IPv6 dataset");
        }
        let slot = match db.summary.family {
            geo::GeoFamily::Ipv4 => &mut bundle.ipv4,
            geo::GeoFamily::Ipv6 => &mut bundle.ipv6,
        };
        if slot.is_some() {
            bail!("backup contains duplicate Geo address families");
        }
        *slot = Some(db);
    }
    geo::compile_policy(p, &bundle)?;
    for name in files.keys().filter(|s| s.starts_with("geo/")) {
        if !expected_geo_files.contains(name) {
            bail!("unexpected Geo backup identity");
        }
    }
    let cert = files.get("utm-authority/ca/inspection-ca.pem");
    let key = files.get("utm-authority/ca/inspection-ca.key");
    if cert.is_some() != key.is_some()
        || (p.utm.enabled && p.utm.proxy.tls.enabled && cert.is_none())
    {
        bail!("backup inspection CA and key are missing or incomplete");
    }
    if let (Some(cert), Some(key)) = (cert, key) {
        let certs = rustls_pemfile::certs(&mut std::io::Cursor::new(cert))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let key = rustls_pemfile::private_key(&mut std::io::Cursor::new(key))?
            .context("backup inspection key missing")?;
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("backup inspection certificate/key mismatch")?;
    }
    let ids = secret_ids(p);
    for (name, bytes) in files
        .iter()
        .filter(|(name, _)| name.starts_with("advanced-authority/"))
    {
        let id = name
            .strip_prefix("advanced-authority/secrets/")
            .and_then(|s| s.strip_suffix(".key"))
            .context("invalid VPN backup path")?;
        let decoded = base64::engine::general_purpose::STANDARD.decode(bytes)?;
        if !ids.contains(id)
            || decoded.len() != 32
            || decoded.iter().all(|b| *b == 0)
            || base64::engine::general_purpose::STANDARD
                .encode(&decoded)
                .as_bytes()
                != bytes
        {
            bail!("invalid or unreferenced VPN secret");
        }
    }
    for w in p.advanced.wireguard.iter().filter(|w| w.enabled) {
        for id in std::iter::once(&w.private_key_id)
            .chain(w.peers.iter().filter_map(|p| p.preshared_key_id.as_ref()))
        {
            if !files.contains_key(&format!("advanced-authority/secrets/{id}.key")) {
                bail!("backup lacks an enabled VPN's secret");
            }
        }
    }
    Ok(())
}

pub fn compile_nft(dir: &Path, p: &Policy, actions: &[ActiveAction], at: u64) -> Result<String> {
    let mut text = policy::compile_nft(p, actions, at).map_err(anyhow::Error::msg)?;
    let names = interfaces(p);
    text.push_str(&geo::compile_policy_or_recover(dir, p)?.nft);
    text.push_str(&qos::compile_nft(&p.qos, &names)?);
    Ok(text)
}
/// The hot containment path replaces the small core ruleset only. Unchanged
/// geographic interval sets and queue classification remain installed.
pub fn compile_delta(
    dir: &Path,
    p: &Policy,
    old: &Policy,
    actions: &[ActiveAction],
    at: u64,
) -> Result<String> {
    let mut text = policy::compile_nft(p, actions, at).map_err(anyhow::Error::msg)?;
    let names = interfaces(p);
    if p.geo != old.geo || p.management != old.management || names != interfaces(old) {
        text.push_str(&geo::compile_policy_or_recover(dir, p)?.nft);
    }
    if p.qos != old.qos || names != interfaces(old) {
        text.push_str(&qos::compile_nft(&p.qos, &names)?);
    }
    Ok(text)
}
pub fn remember(dir: &Path, p: &Policy) -> Result<()> {
    let compiled = geo::compile_policy_or_recover(dir, p)?;
    geo::remember_policy_compiled(dir, p, &compiled.nft)
}
fn remember_transition(dir: &Path, previous: Option<&Policy>, next: &Policy) -> Result<()> {
    remember(dir, next)?;
    let mut protected = vec![next];
    if let Some(previous) = previous {
        protected.push(previous);
    }
    geo::prune_policy_compiled(dir, &protected)?;
    Ok(())
}
pub fn write_generated(dir: &Path, p: &Policy) -> Result<()> {
    let generated = dir.join("generated");
    storage::private_dir(&generated)?;
    storage::atomic_json(
        &generated.join("qos-plan.json"),
        &qos::plan(&p.qos, &interfaces(p))?,
    )?;
    let compiled = utm::compile(&p.utm, &utm_paths(dir, false))?;
    storage::atomic_bytes(&generated.join("squid.conf"), compiled.squid.as_bytes())?;
    storage::atomic_bytes(&generated.join("clamd.conf"), compiled.clamd.as_bytes())?;
    storage::atomic_bytes(&generated.join("redis.conf"), compiled.redis.as_bytes())?;
    storage::atomic_json(
        &generated.join("advanced-plan.json"),
        &crate::advanced::compile(&p.advanced, p, &advanced_paths(dir, false))?,
    )?;
    Ok(())
}
/// SSH participates in the service generation even when the optional routing
/// and operational-service configuration is otherwise empty. Disabled SSH has
/// a neutral projection, so unrelated management edits do not restart services.
pub fn operational_services_changed(previous: &Policy, next: &Policy) -> Result<bool> {
    Ok(previous.advanced != next.advanced
        || previous.effective_interfaces() != next.effective_interfaces()
        || ssh::generation_inputs(previous)? != ssh::generation_inputs(next)?)
}

pub fn transition(
    dir: &Path,
    previous: Option<&Policy>,
    next: &Policy,
    actions: &[ActiveAction],
    at: u64,
    live: bool,
) -> Result<()> {
    if !live {
        return if previous.is_none_or(|p| {
            p.geo != next.geo
                || p.management != next.management
                || interfaces(p) != interfaces(next)
        }) {
            remember_transition(dir, previous, next)
        } else {
            Ok(())
        };
    }
    if previous.is_none() {
        // Withdraw interrupted owned scopes before private key hydration; a
        // missing or changed SSH identity must never bypass pending ownership.
        crate::advanced::recover(&advanced_paths(dir, true))
            .context("interrupted operational service recovery failed")?;
    }
    let operational_changed = previous
        .map(|p| operational_services_changed(p, next))
        .transpose()?
        .unwrap_or(true);
    if operational_changed || previous.is_none_or(|p| p.utm != next.utm) {
        hydrate_secrets(dir, next, true)?;
    }
    if operational_changed {
        crate::advanced::apply(&next.advanced, next, &advanced_paths(dir, true))
            .context("Operational service activation failed")?;
    }
    if previous.is_none_or(|p| p.qos != next.qos || interfaces(p) != interfaces(next)) {
        qos::apply(dir, &next.qos, &interfaces(next)).context("QoS activation failed")?;
    }
    let paths = utm_paths(dir, true);
    if previous.is_none_or(|p| p.utm != next.utm) {
        utm::apply(&next.utm, &paths).context("UTM activation failed")?;
    }
    if next.utm.enabled {
        utm::sync_actions(&paths, &next.effective_interfaces(), actions, at, true)
            .context("proxy containment synchronization failed")?;
    }
    if previous.is_none_or(|p| {
        p.geo != next.geo || p.management != next.management || interfaces(p) != interfaces(next)
    }) {
        remember_transition(dir, previous, next)?;
    }
    Ok(())
}
pub fn geo_status(dir: &Path, p: &Policy, live: bool) -> Result<Value> {
    // The source may be a full 1 GiB file. Status is polled frequently by the
    // web console, so never hash/parse it or recompile nftables on a read-only
    // request. This is a catalog projection, explicitly NOT integrity proof.
    let (stored, stored_error) = match geo::stored_databases(dir) {
        Ok(rows) => (rows, None),
        Err(error) => (vec![], Some(error.to_string())),
    };
    let (databases, countries, coverage, error) = match geo::status_bundle_metadata(dir, &p.geo, &stored) {
        Ok(bundle) => (
            serde_json::to_value(bundle.ipv4.iter().chain(bundle.ipv6.iter())
                .map(|db| &db.summary).collect::<Vec<_>>())?,
            serde_json::to_value(geo::bundle_countries(&p.geo, &bundle))?,
            serde_json::to_value(geo::bundle_coverage(&bundle))?,
            None,
        ),
        Err(e) => (
            json!([]), json!([]), json!({"ipv4":false,"ipv6":false}),
            Some(e.to_string()),
        ),
    };
    let summary = databases.as_array().and_then(|v| v.first()).cloned().unwrap_or(Value::Null);
    Ok(json!({
        "config":p.geo,"database":summary,"databases":databases,"coverage":coverage,
        "countries":countries,"database_error":error,
        "recovery":Value::Null,"compile_error":Value::Null,"live_apply":live,
        "verification":"catalog_metadata_only_not_content_integrity",
        "compile_status":"not_evaluated_on_read_only_status",
        "stored_databases":stored,"stored_database_error":stored_error,
        "default_action":"allow","country_policy_is_authorization":false
    }))
}
pub fn status(dir: &Path, p: &Policy, live: bool) -> Result<Value> {
    Ok(
        json!({"coverage":protection_coverage(p),"geo":geo_status(dir,p,live)?,"qos":qos::status(&p.qos,&interfaces(p),live)?,
       "utm":utm::status(&p.utm,&utm_paths(dir,live),live),
       "advanced":crate::advanced::status(&p.advanced,p,&advanced_paths(dir,live),live)?,
       "ssh":ssh::status(dir,p,live)?}),
    )
}
/// Probe only services which the policy asks Aegis to own. Missing ownership
/// and exited processes are degradation, never evidence of successful coverage.
pub fn services_degraded(dir: &Path, p: &Policy) -> Result<bool> {
    if p.qos.enabled && !qos::healthy(&p.qos, &interfaces(p))? {
        return Ok(true);
    }
    let native_utm = utm_paths(dir, true);
    // An interrupted launch still needs withdrawal when the recovered desired
    // policy disables UTM. Do not mistake an incomplete ownership journal for
    // an intentionally stopped stack.
    if utm::startup_recovery_pending(&native_utm) || utm::reload_recovery_pending(&native_utm) {
        return Ok(true);
    }
    if p.utm.enabled {
        let observed = utm::status(&p.utm, &native_utm, true);
        if observed["proxy_readiness"]["ready"] != true {
            return Ok(true);
        }
        let expected = utm::enabled_service_names(&p.utm);
        if expected.iter().any(|name| {
            !observed["services"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|r| r["service"] == *name && r["owned_running"] == true)
            })
        }) {
            return Ok(true);
        }
    }
    if crate::advanced::startup_recovery_pending()? {
        return Ok(true);
    }
    if p.management.ssh_enabled || p.advanced != crate::advanced::AdvancedConfig::default() {
        let observed = crate::advanced::status(&p.advanced, p, &advanced_paths(dir, true), true)?;
        if observed["interrupted_transaction"] == true
            || observed["services"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|r| r["state"] != "running"))
            || observed["interfaces"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|r| r["owned"] != true))
        {
            return Ok(true);
        }
    }
    Ok(false)
}
