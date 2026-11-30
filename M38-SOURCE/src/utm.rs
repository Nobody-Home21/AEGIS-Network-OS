//! Typed UTM configuration, native compilation, certificate custody and owned
//! service lifecycle. No policy string is accepted as native configuration.
use anyhow::{bail, ensure, Context, Result};
use fs2::FileExt;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    process::CommandExt,
};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[path = "utm_reload.rs"]
mod proxy_reload;

pub const PROXY_UID: u32 = 65520;
pub const SCANNER_UID: u32 = 65521;
pub const REDIS_UID: u32 = 65522;
pub const BROKER_UID: u32 = 65523;
pub const ICAP_PORT: u16 = 11344;
pub const MAX_CA_BYTES: usize = 64 * 1024;
pub const CACHE_LOG_LIMIT: u64 = 2 * 1024 * 1024;
/// Full signed-database cold load measured at95s on the qualification TCG guest.
pub const CLAMD_STARTUP_TIMEOUT_SECONDS: u64 = 180;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct UtmConfig {
    pub enabled: bool,
    pub proxy: ProxyConfig,
    pub antivirus: AntivirusConfig,
    pub cache: CacheConfig,
    pub redis: RedisConfig,
}
impl Default for UtmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            proxy: ProxyConfig::default(),
            antivirus: AntivirusConfig::default(),
            cache: CacheConfig::default(),
            redis: RedisConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// Numeric address on a managed LAN; wildcard listeners are rejected.
    pub listen_address: String,
    pub port: u16,
    pub allowed_networks: Vec<String>,
    pub connect_ports: Vec<u16>,
    /// The firewall compiler must deny direct web/QUIC forwarding for these
    /// clients; the explicit proxy remains the permitted web path.
    pub enforce_proxy: bool,
    pub tls: TlsConfig,
    pub max_connections_per_client: u16,
}
impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_address: "127.0.0.1".into(),
            port: 3128,
            allowed_networks: vec!["127.0.0.1/32".into()],
            connect_ports: vec![443],
            enforce_proxy: true,
            tls: TlsConfig::default(),
            max_connections_per_client: 64,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    pub enabled: bool,
    /// Exact DNS domains and their descendants. These are visible exemptions
    /// from decryption, never reported as inspected content.
    pub splice_domains: Vec<String>,
    /// Default only for a subsequent explicit CA-generation operation. This
    /// does not rotate the current CA or cap Squid's origin-mimicking leaf
    /// certificate dates. The old, previously inert name remains a read alias
    /// so persisted policies retain their configured preference.
    #[serde(alias = "certificate_validity_days")]
    pub ca_default_validity_days: u16,
    /// Additional public trust anchors for enterprise origin servers. System
    /// roots remain enabled; private keys and arbitrary trust-file paths are
    /// never accepted in policy.
    pub upstream_ca_certificates_pem: Vec<String>,
}
impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            splice_domains: vec![],
            ca_default_validity_days: 365,
            upstream_ca_certificates_pem: vec![],
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AntivirusConfig {
    pub enabled: bool,
    /// Independently authorize the periodic signature updater. A manual,
    /// signed update remains available when this switch or UTM is disabled.
    pub automatic_updates: bool,
    pub update_checks_per_day: u8,
    pub max_object_bytes: u64,
    pub max_expanded_bytes: u64,
    pub max_archive_depth: u16,
    pub max_archive_files: u32,
    pub scan_timeout_seconds: u16,
    pub transaction_timeout_seconds: u16,
    pub concurrent_scans: u16,
    pub signature_max_age_hours: u16,
}
impl Default for AntivirusConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            automatic_updates: false,
            update_checks_per_day: 12,
            max_object_bytes: 32 * 1024 * 1024,
            max_expanded_bytes: 128 * 1024 * 1024,
            max_archive_depth: 12,
            max_archive_files: 4096,
            scan_timeout_seconds: 45,
            transaction_timeout_seconds: 120,
            concurrent_scans: 4,
            signature_max_age_hours: 72,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub enabled: bool,
    pub memory_mib: u32,
    pub disk_mib: u32,
    pub max_object_bytes: u64,
}
impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            memory_mib: 64,
            disk_mib: 512,
            max_object_bytes: 16 * 1024 * 1024,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RedisConfig {
    pub enabled: bool,
    pub memory_mib: u32,
    pub verdict_ttl_seconds: u32,
}
impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            memory_mib: 32,
            verdict_ttl_seconds: 300,
        }
    }
}

pub fn validate(c: &UtmConfig) -> Result<()> {
    let address: IpAddr = c
        .proxy
        .listen_address
        .parse()
        .context("proxy listen address must be numeric")?;
    if address.is_unspecified()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(a) if a.is_broadcast())
    {
        bail!("proxy must bind an explicit unicast address");
    }
    if c.proxy.port < 1024 || c.proxy.port == ICAP_PORT {
        bail!("proxy port must be unprivileged and distinct from ICAP");
    }
    if c.proxy.allowed_networks.is_empty() || c.proxy.allowed_networks.len() > 64 {
        bail!("configure 1–64 explicit proxy client networks");
    }
    let mut nets = BTreeSet::new();
    for n in &c.proxy.allowed_networks {
        let net: IpNet = n.parse().context("invalid proxy client network")?;
        if net.to_string() != *n
            || net.addr() != net.network()
            || net.prefix_len() == 0
            || !nets.insert(n)
        {
            bail!("proxy client networks must be unique canonical non-default networks");
        }
        if net.addr().is_multicast() {
            bail!("multicast cannot be a proxy client network");
        }
    }
    if c.proxy.connect_ports.is_empty()
        || c.proxy.connect_ports.len() > 16
        || c.proxy.connect_ports.iter().any(|p| *p == 0)
        || c.proxy.connect_ports.iter().collect::<BTreeSet<_>>().len()
            != c.proxy.connect_ports.len()
    {
        bail!("configure 1–16 distinct CONNECT ports");
    }
    if !(1..=1024).contains(&c.proxy.max_connections_per_client) {
        bail!("proxy connection limit must be 1–1024");
    }
    ca_generation_days(&c.proxy.tls, None)?;
    if c.proxy.tls.splice_domains.len() > 256 {
        bail!("too many TLS exemptions");
    }
    let mut domains = BTreeSet::new();
    for d in &c.proxy.tls.splice_domains {
        if !valid_domain(d) || !domains.insert(d) {
            bail!("TLS exemption must be a unique lowercase DNS domain");
        }
    }
    if !c.proxy.tls.enabled && !c.proxy.tls.splice_domains.is_empty() {
        bail!("TLS exemptions require TLS inspection");
    }
    validate_public_ca_certificates(&c.proxy.tls.upstream_ca_certificates_pem)?;
    let av = &c.antivirus;
    if !(1..=50).contains(&av.update_checks_per_day) {
        bail!("automatic signature checks must be 1–50 per day");
    }
    if !(1024..=256 * 1024 * 1024).contains(&av.max_object_bytes)
        || !(av.max_object_bytes..=1024 * 1024 * 1024).contains(&av.max_expanded_bytes)
    {
        bail!("invalid bounded antivirus object/expansion limits");
    }
    if !(1..=32).contains(&av.max_archive_depth)
        || !(1..=100_000).contains(&av.max_archive_files)
        || !(1..=120).contains(&av.scan_timeout_seconds)
        || !(av.scan_timeout_seconds..=600).contains(&av.transaction_timeout_seconds)
        || !(1..=32).contains(&av.concurrent_scans)
        || !(1..=720).contains(&av.signature_max_age_hours)
    {
        bail!("invalid antivirus resource, timeout or signature age limit");
    }
    // Strict RESPMOD is pre-cache in Squid. Never pretend it rescans a hit.
    if av.enabled && c.cache.enabled {
        bail!(
            "HTTP object caching cannot be enabled with mandatory full-object scanning; Redis verdict caching is supported"
        );
    }
    if !(8..=4096).contains(&c.cache.memory_mib)
        || !(64..=1_048_576).contains(&c.cache.disk_mib)
        || !(1024..=256 * 1024 * 1024).contains(&c.cache.max_object_bytes)
    {
        bail!("invalid HTTP cache limits");
    }
    if !(8..=4096).contains(&c.redis.memory_mib)
        || !(1..=3600).contains(&c.redis.verdict_ttl_seconds)
    {
        bail!("invalid Redis cache limits");
    }
    Ok(())
}

/// Resolve the explicit request or configured default at CA creation time.
/// Neither this preference nor changing it alters an existing CA or origin
/// certificate validation. Squid's mimicked leaf dates remain a separate
/// native certificate-generation behavior.
pub fn ca_generation_days(tls: &TlsConfig, requested: Option<u16>) -> Result<u16> {
    let days = requested.unwrap_or(tls.ca_default_validity_days);
    if !(1..=825).contains(&days) {
        bail!("inspection CA generation validity must be 1–825 days");
    }
    Ok(days)
}

/// Pure public-PEM/DER and resource validation. Native activation additionally
/// checks CA constraints, signing usage and current validity with OpenSSL.
pub fn validate_public_ca_certificates(certificates: &[String]) -> Result<()> {
    if certificates.len() > 16 || certificates.iter().map(String::len).sum::<usize>() > 256 * 1024 {
        bail!("upstream trust bundle exceeds bounded certificate count/size");
    }
    let mut identities = BTreeSet::new();
    for certificate in certificates {
        if certificate.len() > MAX_CA_BYTES {
            bail!("upstream certificate exceeds size limit");
        }
        let text = certificate.trim();
        let body = text
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
            .context("upstream trust accepts only public CERTIFICATE PEM blocks")?;
        if !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/= \t\r\n".contains(&b))
        {
            bail!("upstream trust entry must contain exactly one public certificate");
        }
        let parsed = rustls_pemfile::certs(&mut std::io::Cursor::new(text.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if parsed.len() != 1 || !identities.insert(crate::storage::digest(parsed[0].as_ref())) {
            bail!("upstream trust certificates must be distinct and valid PEM");
        }
        rustls::RootCertStore::empty()
            .add(parsed[0].clone())
            .map_err(|_| anyhow::anyhow!("upstream certificate has invalid DER structure"))?;
    }
    Ok(())
}
fn valid_domain(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.parse::<IpAddr>().is_err()
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtmPaths {
    pub data: PathBuf,
    pub run: PathBuf,
}
impl UtmPaths {
    /// Test/offline compilation root. Live services use `appliance()`.
    pub fn new(root: &Path) -> Self {
        Self {
            data: root.join("utm-data"),
            run: root.join("utm-run"),
        }
    }
    pub fn appliance() -> Self {
        Self {
            data: "/var/lib/aegis/utm".into(),
            run: "/run/aegis-utm".into(),
        }
    }
    pub fn ca_cert(&self) -> PathBuf {
        self.data.join("ca/inspection-ca.pem")
    }
    pub fn ca_key(&self) -> PathBuf {
        self.data.join("ca/inspection-ca.key")
    }
    pub fn clamd_socket(&self) -> PathBuf {
        self.run.join("clamd/clamd.sock")
    }
    pub fn redis_socket(&self) -> PathBuf {
        self.run.join("redis/redis.sock")
    }
    pub fn spool(&self) -> PathBuf {
        self.data.join("spool")
    }
    pub fn config(&self) -> PathBuf {
        self.run.join("utm.json")
    }
    pub fn policy_digest(c: &UtmConfig) -> Result<String> {
        Ok(crate::storage::digest(&serde_json::to_vec(c)?))
    }
}
fn config_path(p: &Path) -> Result<String> {
    let s = p.to_str().context("non-UTF8 UTM path")?;
    if !p.is_absolute()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("UTM paths must be absolute and configuration-safe");
    }
    Ok(s.to_owned())
}

#[derive(Debug, Clone, Serialize)]
pub struct CompiledUtm {
    pub squid: String,
    pub clamd: String,
    pub freshclam: String,
    pub redis: String,
    pub policy_digest: String,
    pub mandatory_scan: bool,
    pub http_cache_active: bool,
}
pub fn compile(c: &UtmConfig, p: &UtmPaths) -> Result<CompiledUtm> {
    validate(c)?;
    let data = config_path(&p.data)?;
    let run = config_path(&p.run)?;
    let listen = if c.proxy.listen_address.contains(':') {
        format!("[{}]:{}", c.proxy.listen_address, c.proxy.port)
    } else {
        format!("{}:{}", c.proxy.listen_address, c.proxy.port)
    };
    let mut squid = format!(
        "# AEGIS owned; explicit proxy; typed configuration only\nmime_table {SQUID_MIME_TABLE}\npinger_enable off\nworkers 1\nvisible_hostname aegis-proxy\npid_filename {run}/proxy/squid.pid\ncache_effective_user aegis-proxy\ncache_effective_group aegis-proxy\ncache_log {run}/proxy/cache.log\naccess_log none\ncache_store_log none\nlogfile_rotate 2\nshutdown_lifetime 5 seconds\nrequest_header_max_size 32 KB\nreply_header_max_size 32 KB\nrequest_timeout {} seconds\nread_timeout {} seconds\nconnect_timeout 10 seconds\nclient_lifetime 10 minutes\npersistent_request_timeout 30 seconds\nacl aegis_clients src {}\ninclude \"{run}/ai-acls.conf\"\nacl aegis_connect method CONNECT\nacl aegis_connect_ports port {}\nacl aegis_web_ports port 80 {}\nacl aegis_connections maxconn {}\nhttp_access deny !aegis_clients\nhttp_access deny manager\nhttp_access deny aegis_connections\nhttp_access deny !aegis_web_ports\nhttp_access deny aegis_connect !aegis_connect_ports\nhttp_access allow aegis_clients\nhttp_access deny all\nforwarded_for delete\nvia on\n",
        c.antivirus.transaction_timeout_seconds,
        c.antivirus.transaction_timeout_seconds,
        c.proxy.allowed_networks.join(" "),
        c.proxy
            .connect_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(" "),
        c.proxy
            .connect_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(" "),
        c.proxy.max_connections_per_client
    );
    if c.proxy.tls.enabled {
        squid.push_str(&format!("http_port {listen} ssl-bump tls-cert={data}/ca/inspection-ca.pem tls-key={data}/ca/inspection-ca.key generate-host-certificates=on dynamic_cert_mem_cache_size=16MB\nsslcrtd_program /usr/libexec/squid/security_file_certgen -s {data}/cert-db -M 16MB\nsslcrtd_children 4 startup=1 idle=1\nacl aegis_bump_step1 at_step SslBump1\nssl_bump peek aegis_bump_step1\n"));
        if !c.proxy.tls.splice_domains.is_empty() {
            squid.push_str(&format!(
                "acl aegis_tls_exempt ssl::server_name {}\nssl_bump splice aegis_tls_exempt\n",
                c.proxy
                    .tls
                    .splice_domains
                    .iter()
                    .map(|d| format!(".{d}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        squid.push_str("ssl_bump bump all\nsslproxy_cert_error deny all\ntls_outgoing_options min-version=1.2 default-ca=on");
        if !c.proxy.tls.upstream_ca_certificates_pem.is_empty() {
            squid.push_str(&format!(" cafile={run}/upstream-ca-bundle.pem"));
        }
        squid.push('\n');
    } else {
        squid.push_str(&format!("http_port {listen}\n"));
    }
    if c.antivirus.enabled {
        squid.push_str(&format!("include \"{run}/icap-auth.conf\"\n"));
        squid.push_str(&format!("icap_enable on\nicap_preview_enable off\nicap_send_client_ip on\nadaptation_meta X-Aegis-Origin-IP \"%<a\" all\nicap_service aegis_av respmod_precache icap://127.0.0.1:{ICAP_PORT}/scan bypass=off max-conn={}\nadaptation_access aegis_av allow all\nicap_connect_timeout 5 seconds\nicap_io_timeout {} seconds\nicap_persistent_connections off\ncache deny all\ncache_mem 8 MB\n",c.antivirus.concurrent_scans,c.antivirus.transaction_timeout_seconds));
    } else if c.cache.enabled {
        squid.push_str(&format!("cache_mem {} MB\nmaximum_object_size {} bytes\ncache_dir rock {data}/cache {}\ncache allow all\n",c.cache.memory_mib,c.cache.max_object_bytes,c.cache.disk_mib));
    } else {
        squid.push_str("cache deny all\ncache_mem 8 MB\n");
    }
    let av = &c.antivirus;
    let clamd = format!(
        "# AEGIS owned ClamAV; mandatory alerts for incomplete inspection\nForeground yes\nUser aegis-scan\nLocalSocket {run}/clamd/clamd.sock\nLocalSocketMode 660\nFixStaleSocket no\nDatabaseDirectory {data}/signatures\nTemporaryDirectory {data}/scan-tmp\nPidFile {run}/clamd/clamd.pid\nLogFile {run}/clamd/clamd.log\nLogFileMaxSize 2M\nLogTime yes\nLogClean no\nMaxThreads {}\nMaxQueue {}\nReadTimeout {}\nCommandReadTimeout 5\nSendBufTimeout 5000\nStreamMaxLength {}\nMaxFileSize {}\nMaxScanSize {}\nMaxRecursion {}\nMaxFiles {}\nMaxScanTime {}\nSelfCheck 60\nConcurrentDatabaseReload no\nScanArchive yes\nScanPE yes\nScanELF yes\nScanOLE2 yes\nScanPDF yes\nScanHTML yes\nHeuristicAlerts yes\nAlertExceedsMax yes\nAlertEncrypted yes\nAlertBrokenExecutables yes\nFollowDirectorySymlinks no\nFollowFileSymlinks no\n",
        av.concurrent_scans,
        av.concurrent_scans * 2,
        av.scan_timeout_seconds,
        av.max_object_bytes,
        av.max_object_bytes,
        av.max_expanded_bytes,
        av.max_archive_depth,
        av.max_archive_files,
        u32::from(av.scan_timeout_seconds) * 1000
    );
    let freshclam = format!(
        "DatabaseOwner aegis-scan\nDatabaseDirectory {data}/signatures\nDatabaseMirror database.clamav.net\nConnectTimeout 10\nReceiveTimeout 30\nMaxAttempts 2\nForeground yes\nChecks {}\nNotifyClamd {run}/clamd.conf\nUpdateLogFile {run}/clamd/freshclam.log\nLogFileMaxSize 2M\nLogTime yes\n",
        av.update_checks_per_day
    );
    let redis = format!(
        "# Metadata cache only; authoritative policy is outside Redis\nbind 127.0.0.1\nport 0\nprotected-mode yes\nunixsocket {run}/redis/redis.sock\nunixsocketperm 660\ndaemonize no\nset-proc-title no\npidfile {run}/redis/redis.pid\nlogfile \"\"\nloglevel warning\nsave \"\"\nappendonly no\nmaxmemory {}mb\nmaxmemory-policy allkeys-lru\nmaxclients 64\ntimeout 10\ntcp-keepalive 30\ndir {data}/redis\nuser default on nopass ~aegis:av:* -@all +get +set +ping\n",
        c.redis.memory_mib
    );
    Ok(CompiledUtm {
        squid,
        clamd,
        freshclam,
        redis,
        policy_digest: UtmPaths::policy_digest(c)?,
        mandatory_scan: c.antivirus.enabled,
        http_cache_active: c.cache.enabled && !c.antivirus.enabled,
    })
}

/// Race-resistant bounded file reads used for custody, identities and receipts.
pub fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let f = o.open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.len() > limit {
        bail!("UTM input is not a bounded regular file");
    }
    let mut bytes = Vec::new();
    f.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("UTM file exceeds limit");
    }
    Ok(bytes)
}
fn checked_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    for component in path.ancestors() {
        if let Ok(m) = fs::symlink_metadata(component) {
            if !m.is_dir() || m.file_type().is_symlink() {
                bail!("UTM directory ancestor is not a real directory");
            }
        }
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        if unsafe { libc::geteuid() } == 0 {
            let s = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            if unsafe { libc::chown(s.as_ptr(), uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    Ok(())
}
pub fn prepare_paths(p: &UtmPaths) -> Result<()> {
    config_path(&p.data)?;
    config_path(&p.run)?;
    checked_dir(&p.data, 0, 0, 0o751)?;
    checked_dir(&p.run, 0, 0, 0o751)?;
    checked_dir(&p.data.join("ca"), 0, PROXY_UID, 0o750)?;
    for (dir, uid, mode) in [
        (p.data.join("cache"), PROXY_UID, 0o700),
        (p.data.join("cert-db"), PROXY_UID, 0o700),
        (p.run.join("proxy"), PROXY_UID, 0o700),
        (p.data.join("signatures"), SCANNER_UID, 0o750),
        (p.data.join("scan-tmp"), SCANNER_UID, 0o700),
        (p.run.join("clamd"), SCANNER_UID, 0o750),
        (p.run.join("redis"), REDIS_UID, 0o750),
        (p.data.join("redis"), REDIS_UID, 0o700),
        (p.spool(), BROKER_UID, 0o700),
    ] {
        checked_dir(&dir, uid, uid, mode)?;
    }
    Ok(())
}
fn write_config(path: &Path, text: &[u8], mode: u32) -> Result<()> {
    crate::storage::atomic_bytes(path, text)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}
pub fn write_compiled(c: &UtmConfig, p: &UtmPaths) -> Result<CompiledUtm> {
    let compiled = compile(c, p)?;
    prepare_paths(p)?;
    for (name, text) in [
        ("squid.conf", &compiled.squid),
        ("clamd.conf", &compiled.clamd),
        ("freshclam.conf", &compiled.freshclam),
        ("redis.conf", &compiled.redis),
    ] {
        write_config(&p.run.join(name), text.as_bytes(), 0o644)?;
    }
    write_config(&p.config(), &serde_json::to_vec(c)?, 0o644)?;
    let mut upstream_bundle = String::new();
    for (index, certificate) in c.proxy.tls.upstream_ca_certificates_pem.iter().enumerate() {
        let certificate = certificate.trim().to_string() + "\n";
        write_config(
            &p.run.join(format!("upstream-ca-{index}.pem")),
            certificate.as_bytes(),
            0o644,
        )?;
        upstream_bundle.push_str(&certificate);
    }
    write_config(
        &p.run.join("upstream-ca-bundle.pem"),
        upstream_bundle.as_bytes(),
        0o644,
    )?;
    for name in ["ai-acls.conf"] {
        let path = p.run.join(name);
        if !path.exists() {
            write_config(&path, proxy_reload::EMPTY_ACL, 0o644)?;
        }
    }
    if !p.run.join("ai-content-containment.json").exists() {
        write_config(&p.run.join("ai-content-containment.json"), b"[]\n", 0o644)?;
    }
    if c.antivirus.enabled {
        let secret_path = p.run.join("icap-secret");
        let secret = if secret_path.exists() {
            read_shared_control(&secret_path, 128)?
        } else {
            hex::encode(rand::random::<[u8; 32]>()).into_bytes()
        };
        if secret.len() != 64 || !secret.iter().all(u8::is_ascii_hexdigit) {
            bail!("invalid ICAP authentication secret");
        }
        write_shared_control(&secret_path, &secret)?;
        let include = format!(
            "adaptation_meta X-Aegis-Auth \"{}\" all\n",
            std::str::from_utf8(&secret)?
        );
        write_shared_control(&p.run.join("icap-auth.conf"), include.as_bytes())?;
    }
    Ok(compiled)
}

fn write_shared_control(path: &Path, bytes: &[u8]) -> Result<()> {
    write_config(path, bytes, 0o640)?;
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        if unsafe { libc::chown(name.as_ptr(), 0, BROKER_UID) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn read_shared_control(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        bail!("invalid bounded UTM control file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::geteuid() };
        let owner = if uid == BROKER_UID { 0 } else { uid };
        if metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
            bail!("UTM control file ownership or write permissions are unsafe");
        }
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("UTM control file grew beyond bound");
    }
    Ok(bytes)
}

pub(crate) fn icap_authentication_secret(p: &UtmPaths) -> Result<Vec<u8>> {
    let secret = read_shared_control(&p.run.join("icap-secret"), 128)?;
    if secret.len() != 64 || !secret.iter().all(u8::is_ascii_hexdigit) {
        bail!("invalid ICAP authentication secret");
    }
    Ok(secret)
}

#[derive(Debug, Clone, Serialize)]
pub struct NativePrograms {
    pub squid: PathBuf,
    pub clamd: PathBuf,
    pub redis: PathBuf,
    pub freshclam: PathBuf,
    pub openssl: PathBuf,
    pub certgen: PathBuf,
    pub aegis: PathBuf,
}
fn binary(name: &str) -> Result<PathBuf> {
    for d in ["/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"] {
        let p = Path::new(d).join(name);
        if p.is_file() {
            return Ok(fs::canonicalize(p)?);
        }
    }
    bail!("required native program {name} is unavailable")
}
impl NativePrograms {
    pub fn discover() -> Result<Self> {
        Ok(Self {
            squid: binary("squid")?,
            clamd: binary("clamd")?,
            redis: binary("redis-server")?,
            freshclam: binary("freshclam")?,
            openssl: binary("openssl")?,
            certgen: [
                "/usr/libexec/squid/security_file_certgen",
                "/usr/lib/squid/security_file_certgen",
            ]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .context("Squid certificate helper unavailable")?,
            aegis: binary("aegis")?,
        })
    }
}

/// Execute a fixed native utility with a hard deadline and bounded outputs.
/// Arguments come from typed fields or controlled paths; no shell is involved.
pub fn run_native(binary: &Path, args: &[String], seconds: u64) -> Result<Vec<u8>> {
    run_native_identity(binary, args, seconds, None)
}
fn run_native_identity(
    binary: &Path,
    args: &[String],
    seconds: u64,
    uid: Option<u32>,
) -> Result<Vec<u8>> {
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    #[cfg(unix)]
    if let Some(uid) = uid {
        unsafe {
            command.pre_exec(move || {
                if libc::geteuid() != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "native identity transition requires root",
                    ));
                }
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(uid) != 0
                    || libc::setuid(uid) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = command
        .spawn()
        .context("cannot launch UTM native program")?;
    let mut output = child.stdout.take().context("native stdout unavailable")?;
    let mut diagnostics = child.stderr.take().context("native stderr unavailable")?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        for fd in [output.as_raw_fd(), diagnostics.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                let error = std::io::Error::last_os_error();
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        }
    }
    let mut bytes = Vec::new();
    let mut errors = Vec::new();
    fn drain(source: &mut dyn Read, bytes: &mut Vec<u8>) -> Result<()> {
        let mut buffer = [0u8; 4096];
        loop {
            match source.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if bytes.len() + n > 64 * 1024 {
                        bail!("native program output exceeded bound");
                    }
                    bytes.extend_from_slice(&buffer[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }
    let start = Instant::now();
    loop {
        if let Err(error) =
            drain(&mut output, &mut bytes).and_then(|_| drain(&mut diagnostics, &mut errors))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        if let Some(status) = child.try_wait()? {
            drain(&mut output, &mut bytes)?;
            drain(&mut diagnostics, &mut errors)?;
            if !status.success() {
                bail!("native UTM program rejected operation ({status})");
            }
            // Squid 6 can print a fatal missing-support-file error while its
            // parse-only command still exits zero. Do not mistake that for a
            // usable native configuration. Keep diagnostics private here.
            if String::from_utf8_lossy(&errors).contains("FATAL:") {
                bail!("native UTM program reported a fatal configuration error");
            }
            return Ok(bytes);
        }
        if start.elapsed() > Duration::from_secs(seconds) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("native UTM operation exceeded deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Both immutable image profiles normalize this ordinary root-owned support
/// file. Do not inherit a native build's potentially different /etc default.
pub const SQUID_MIME_TABLE: &str = "/usr/share/squid/mime.conf";
const MAX_SQUID_MIME_BYTES: u64 = 256 * 1024;
fn verify_squid_mime_file(path: &Path, expected_owner: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options
        .open(path)
        .context("required Squid MIME support file is unavailable")?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner
        || metadata.mode() & 0o022 != 0
        || metadata.len() == 0
        || metadata.len() > MAX_SQUID_MIME_BYTES
    {
        bail!("Squid MIME support file is not a bounded, protected, owned regular file");
    }
    Ok(())
}

pub fn native_preflight(c: &UtmConfig, p: &UtmPaths) -> Result<()> {
    validate(c)?;
    if !c.enabled {
        return Ok(());
    }
    let squid = binary("squid")?;
    let version = run_native(&squid, &["-v".into()], 8)?;
    let version = String::from_utf8_lossy(&version);
    squid_rotation_signal(&version)?;
    verify_squid_mime_file(Path::new(SQUID_MIME_TABLE), 0)?;
    if c.proxy.tls.enabled
        && (!version.contains("--with-openssl") || !version.contains("--enable-ssl-crtd"))
    {
        bail!("native Squid lacks verified OpenSSL/certificate generation support");
    }
    if c.antivirus.enabled && !version.contains("--enable-icap-client") {
        bail!("native Squid lacks ICAP client support");
    }
    if c.cache.enabled && !version.contains("rock") {
        bail!("native Squid Rock cache support could not be established");
    }
    if c.proxy.tls.enabled {
        verify_ca(p)?;
        for (index, certificate) in c.proxy.tls.upstream_ca_certificates_pem.iter().enumerate() {
            let path = p.run.join(format!("upstream-ca-{index}.pem"));
            if read_regular(&path, MAX_CA_BYTES as u64)?
                != (certificate.trim().to_string() + "\n").as_bytes()
            {
                bail!("upstream certificate file differs from authoritative policy");
            }
            verify_public_ca_certificate(&path)?;
        }
    }
    if c.antivirus.enabled {
        binary("clamd")?;
        if !p.data.join("signatures/daily.cvd").is_file()
            && !p.data.join("signatures/daily.cld").is_file()
        {
            bail!(
                "ClamAV signature database is missing; update signatures before enabling mandatory inspection"
            );
        }
    }
    if c.redis.enabled {
        binary("redis-server")?;
    }
    run_native(
        &squid,
        &[
            "-k".into(),
            "parse".into(),
            "-f".into(),
            config_path(&p.run.join("squid.conf"))?,
        ],
        15,
    )?;
    Ok(())
}

fn squid_rotation_signal(version: &str) -> Result<i32> {
    // The pinned 6.13 and 7.6 profiles use SIGUSR1 for native -k rotate.
    // --enable-async-io does NOT define the obsolete USE_ASYNC_IO signal
    // switch. Inferring SIGQUIT from that option can terminate the proxy.
    // Retain our exact-owned pidfd; never ask -k to reread a mutable PID file.
    let mut releases = version
        .lines()
        .filter_map(|line| line.strip_prefix("Squid Cache: Version "));
    let release = releases.next().map(str::trim);
    let mut options = version.lines().filter_map(|line| {
        if let Some(options) = line.strip_prefix("configure options:") {
            return Some(options);
        }
        // Squid's OpenSSL feature banner does not end with a newline in
        // the pinned native build. Preserve that real output format,
        // while refusing to infer options from an arbitrary prefix.
        let (openssl, options) = line
            .strip_prefix("This binary uses OpenSSL ")?
            .split_once(". configure options:")?;
        (!openssl.trim().is_empty()
            && openssl.len() <= 128
            && openssl
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' '))
        .then_some(options)
    });
    if !matches!(release, Some("6.13" | "7.6"))
        || releases.next().is_some()
        || version.matches("configure options:").count() != 1
        || options.next().is_none_or(|value| value.trim().is_empty())
        || options.next().is_some()
    {
        bail!("Squid log-rotation signal cannot be established for this native build");
    }
    Ok(libc::SIGUSR1)
}

fn owned_cache_log(path: &Path, writable: bool) -> Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true).write(writable);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("Squid log is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != PROXY_UID || metadata.nlink() != 1 || metadata.mode() & 0o022 != 0 {
            bail!("Squid log ownership, link count or write permissions are unsafe");
        }
    }
    Ok(Some(file))
}

/// Periodic live maintenance, called by the controller every 15 seconds.
/// The active file rotates at 2 MiB and may grow between observations. Each
/// retained archive is independently capped at 2 MiB; no log contents or
/// private ICAP metadata are returned. Requires the real root appliance.
pub fn maintain_logs(c: &UtmConfig, p: &UtmPaths) -> Result<Value> {
    crate::maintenance::require_appliance()?;
    if !c.enabled {
        return Ok(json!({"enabled":false,"rotated":false}));
    }
    let lock = crate::storage::private_file(&p.run.join("log-maintenance.lock"), false)?;
    if lock.try_lock_exclusive().is_err() {
        return Ok(json!({"enabled":true,"busy":true,"rotated":false}));
    }
    let path = p.run.join("proxy/cache.log");
    let active = owned_cache_log(&path, false)?.context("owned Squid cache log is unavailable")?;
    let metadata = active.metadata()?;
    let before = metadata.len();
    let mut rotated = false;
    if before >= CACHE_LOG_LIMIT {
        let processes: Vec<OwnedProcess> =
            serde_json::from_slice(&read_shared_control(&journal(p), 64 * 1024)?)?;
        if processes.len() > 5 {
            bail!("invalid UTM process journal");
        }
        let squid = processes
            .iter()
            .find(|process| process.name == "squid")
            .context("owned Squid process is unavailable for log rotation")?;
        if !still_owned(squid) {
            bail!("Squid process ownership changed before log rotation");
        }
        let version = run_native(&binary("squid")?, &["-v".into()], 8)?;
        let signal = squid_rotation_signal(std::str::from_utf8(&version)?)?;
        signal_owned(squid, signal)?;
        let started = Instant::now();
        loop {
            if !still_owned(squid) {
                bail!("Squid exited during log rotation");
            }
            if let Some(current) = owned_cache_log(&path, false)? {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let current = current.metadata()?;
                    if (current.dev(), current.ino()) != (metadata.dev(), metadata.ino()) {
                        rotated = true;
                        break;
                    }
                }
            }
            if started.elapsed() > Duration::from_secs(3) {
                bail!("owned Squid log rotation was not confirmed within its deadline");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let mut trimmed = 0;
    for index in 0..2 {
        if let Some(mut archive) =
            owned_cache_log(&p.run.join(format!("proxy/cache.log.{index}")), true)?
        {
            let length = archive.metadata()?.len();
            if length > CACHE_LOG_LIMIT {
                archive.seek(SeekFrom::Start(length - CACHE_LOG_LIMIT))?;
                let mut tail = Vec::with_capacity(CACHE_LOG_LIMIT as usize);
                (&mut archive)
                    .take(CACHE_LOG_LIMIT)
                    .read_to_end(&mut tail)?;
                archive.seek(SeekFrom::Start(0))?;
                archive.write_all(&tail)?;
                archive.set_len(tail.len() as u64)?;
                archive.sync_data()?;
                trimmed += 1;
            }
        }
    }
    Ok(
        json!({"enabled":true,"rotated":rotated,"active_bytes_before":before,"rotation_threshold_bytes":CACHE_LOG_LIMIT,"archive_limit_bytes":CACHE_LOG_LIMIT,"retained_archives":2,"archives_trimmed":trimmed}),
    )
}

pub fn verify_public_ca_certificate(path: &Path) -> Result<()> {
    let openssl = binary("openssl")?;
    let certificate = config_path(path)?;
    run_native(
        &openssl,
        &[
            "x509".into(),
            "-in".into(),
            certificate.clone(),
            "-noout".into(),
            "-checkend".into(),
            "0".into(),
        ],
        8,
    )?;
    let details = run_native(
        &openssl,
        &[
            "x509".into(),
            "-in".into(),
            certificate,
            "-noout".into(),
            "-ext".into(),
            "basicConstraints,keyUsage".into(),
            "-dates".into(),
        ],
        8,
    )?;
    let details = String::from_utf8_lossy(&details);
    if !details.contains("CA:TRUE")
        || (details.contains("X509v3 Key Usage") && !details.contains("Certificate Sign"))
    {
        bail!("upstream trust requires a CA certificate authorized to sign certificates");
    }
    let date = details
        .lines()
        .find_map(|line| line.strip_prefix("notBefore="))
        .context("upstream CA lacks validity start")?;
    if chrono::NaiveDateTime::parse_from_str(date, "%b %e %H:%M:%S %Y GMT")?
        .and_utc()
        .timestamp()
        > crate::runtime::now() as i64
    {
        bail!("upstream CA is not yet valid");
    }
    Ok(())
}

/// Validate the CA/key pairing and current validity with OpenSSL. No private key
/// bytes or OpenSSL diagnostic output are returned to callers.
pub fn verify_ca(p: &UtmPaths) -> Result<Value> {
    let cert = read_regular(&p.ca_cert(), MAX_CA_BYTES as u64)?;
    let key = read_regular(&p.ca_key(), MAX_CA_BYTES as u64)?;
    if !cert.starts_with(b"-----BEGIN CERTIFICATE-----")
        || !key.windows(11).any(|w| w == b"PRIVATE KEY")
    {
        bail!("inspection CA must be PEM certificate and private key");
    }
    let openssl = binary("openssl")?;
    let cert_path = config_path(&p.ca_cert())?;
    let key_path = config_path(&p.ca_key())?;
    run_native(
        &openssl,
        &[
            "x509".into(),
            "-in".into(),
            cert_path.clone(),
            "-noout".into(),
            "-checkend".into(),
            "0".into(),
        ],
        8,
    )?;
    let text = run_native(
        &openssl,
        &[
            "x509".into(),
            "-in".into(),
            cert_path.clone(),
            "-noout".into(),
            "-ext".into(),
            "basicConstraints,keyUsage".into(),
        ],
        8,
    )?;
    let text = String::from_utf8_lossy(&text);
    if !text.contains("CA:TRUE") || !text.contains("Certificate Sign") {
        bail!("inspection certificate must have CA basic constraints and keyCertSign usage");
    }
    let public_cert = run_native(
        &openssl,
        &[
            "x509".into(),
            "-in".into(),
            cert_path.clone(),
            "-pubkey".into(),
            "-noout".into(),
        ],
        8,
    )?;
    let public_key = run_native(
        &openssl,
        &["pkey".into(), "-in".into(), key_path, "-pubout".into()],
        8,
    )?;
    if public_cert != public_key {
        bail!("inspection CA certificate and private key do not match");
    }
    let dates = run_native(
        &openssl,
        &[
            "x509".into(),
            "-in".into(),
            cert_path,
            "-noout".into(),
            "-dates".into(),
            "-subject".into(),
        ],
        8,
    )?;
    let dates_text = String::from_utf8_lossy(&dates);
    let not_before = dates_text
        .lines()
        .find_map(|l| l.strip_prefix("notBefore="))
        .context("missing CA validity start")?;
    let not_before = chrono::NaiveDateTime::parse_from_str(not_before, "%b %e %H:%M:%S %Y GMT")?
        .and_utc()
        .timestamp();
    if not_before > crate::runtime::now() as i64 {
        bail!("inspection CA is not yet valid");
    }
    Ok(
        json!({"available":true,"sha256":crate::storage::digest(&cert),"details":dates_text,"private_key_exported":false}),
    )
}
pub fn ca_status(p: &UtmPaths) -> Value {
    match verify_ca(p) {
        Ok(v) => v,
        Err(e) => json!({"available":false,"reason":e.to_string()}),
    }
}

pub fn import_ca(p: &UtmPaths, certificate: &[u8], private_key: &[u8]) -> Result<Value> {
    if certificate.is_empty()
        || private_key.is_empty()
        || certificate.len() > MAX_CA_BYTES
        || private_key.len() > MAX_CA_BYTES
    {
        bail!("inspection CA material exceeds bounds");
    }
    prepare_paths(p)?;
    ensure_proxy_stopped(p)?;
    let stage = p
        .data
        .join(format!(".ca-stage-{:016x}", rand::random::<u64>()));
    checked_dir(&stage, 0, 0, 0o700)?;
    let staged = UtmPaths {
        data: stage.clone(),
        run: p.run.clone(),
    };
    checked_dir(&stage.join("ca"), 0, 0, 0o700)?;
    let result = (|| -> Result<Value> {
        write_config(&staged.ca_cert(), certificate, 0o600)?;
        write_config(&staged.ca_key(), private_key, 0o600)?;
        let status = verify_ca(&staged)?;
        // Preserve the previous pair as one generation. Activation is a directory
        // exchange while services are stopped by the caller's transaction.
        let previous = p.data.join("ca.previous");
        if previous.exists() {
            fs::remove_dir_all(&previous)?;
        }
        fs::rename(p.data.join("ca"), &previous)?;
        if let Err(e) = fs::rename(stage.join("ca"), p.data.join("ca")) {
            let _ = fs::rename(&previous, p.data.join("ca"));
            return Err(e.into());
        }
        checked_dir(&p.data.join("ca"), 0, PROXY_UID, 0o750)?;
        #[cfg(unix)]
        {
            for (file, mode) in [(p.ca_cert(), 0o644), (p.ca_key(), 0o640)] {
                fs::set_permissions(&file, fs::Permissions::from_mode(mode))?;
                if unsafe { libc::geteuid() } == 0 {
                    let s = std::ffi::CString::new(file.as_os_str().as_encoded_bytes())?;
                    if unsafe { libc::chown(s.as_ptr(), 0, PROXY_UID) } != 0 {
                        return Err(std::io::Error::last_os_error().into());
                    }
                }
            }
        }
        File::open(&p.data)?.sync_all()?;
        // Generated leaf certificates are tied to the old issuer. They must
        // never survive a CA rotation and be served under the new trust state.
        let cert_db = p.data.join("cert-db");
        if cert_db.exists() {
            fs::remove_dir_all(&cert_db)?;
        }
        Ok(status)
    })();
    let _ = fs::remove_dir_all(stage);
    result
}
pub fn generate_ca(p: &UtmPaths, days: u16) -> Result<Value> {
    if !(1..=825).contains(&days) {
        bail!("CA validity outside supported range");
    }
    prepare_paths(p)?;
    let stage = p
        .data
        .join(format!(".ca-generate-{:016x}", rand::random::<u64>()));
    checked_dir(&stage, 0, 0, 0o700)?;
    let result = (|| -> Result<Value> {
        let cert = stage.join("ca.pem");
        let key = stage.join("ca.key");
        run_native(
            &binary("openssl")?,
            &[
                "req".into(),
                "-x509".into(),
                "-newkey".into(),
                "rsa:3072".into(),
                "-sha256".into(),
                "-nodes".into(),
                "-days".into(),
                days.to_string(),
                "-subj".into(),
                "/CN=AEGIS Managed TLS Inspection CA/O=AEGIS".into(),
                "-addext".into(),
                "basicConstraints=critical,CA:TRUE,pathlen:0".into(),
                "-addext".into(),
                "keyUsage=critical,keyCertSign,cRLSign".into(),
                "-keyout".into(),
                config_path(&key)?,
                "-out".into(),
                config_path(&cert)?,
            ],
            30,
        )?;
        import_ca(
            p,
            &read_regular(&cert, MAX_CA_BYTES as u64)?,
            &read_regular(&key, MAX_CA_BYTES as u64)?,
        )
    })();
    let _ = fs::remove_dir_all(stage);
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedProcess {
    pub name: String,
    pub pid: u32,
    pub start_time: u64,
    pub executable: PathBuf,
    pub arguments_sha256: String,
    pub boot_id: String,
    pub session: u32,
    pub network_namespace: u64,
    pub uid: u32,
}
#[derive(Debug, Clone, Copy)]
struct ProcessClock {
    terminal: bool,
    start_time: u64,
    session: u32,
}
#[derive(Debug)]
enum ProcessEnded {
    Missing,
    Terminal(ProcessClock),
}
impl std::fmt::Display for ProcessEnded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => formatter.write_str("native process is absent"),
            Self::Terminal(clock) => write!(
                formatter,
                "native process has exited (start {}, session {})",
                clock.start_time, clock.session
            ),
        }
    }
}
impl std::error::Error for ProcessEnded {}
fn missing_process(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
    })
}
fn process_clock(pid: u32) -> Result<ProcessClock> {
    let bytes = read_regular(Path::new(&format!("/proc/{pid}/stat")), 4096)?;
    parse_process_clock(&bytes)
}
fn parse_process_clock(bytes: &[u8]) -> Result<ProcessClock> {
    // Linux comm is an arbitrary byte sequence; only the kernel's numeric
    // fields and state after its final closing parenthesis must be UTF-8.
    let end = bytes
        .windows(2)
        .rposition(|pair| pair == b") ")
        .context("invalid process stat")?;
    let tail = std::str::from_utf8(&bytes[end + 2..])?;
    let fields: Vec<_> = tail.split_whitespace().collect();
    let state = fields.first().context("missing process state")?;
    ensure!(
        matches!(
            *state,
            "R" | "S" | "D" | "Z" | "T" | "t" | "X" | "x" | "K" | "W" | "P" | "I"
        ),
        "invalid native process state"
    );
    let start_time = fields
        .get(19)
        .context("missing process start time")?
        .parse()?;
    let session = fields.get(3).context("missing process session")?.parse()?;
    Ok(ProcessClock {
        terminal: matches!(*state, "Z" | "X" | "x"),
        start_time,
        session,
    })
}
fn effective_process_uid(status: &[u8]) -> Result<u32> {
    let mut records = status
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"Uid:"));
    let record = records.next().context("missing process UID record")?;
    ensure!(records.next().is_none(), "duplicate process UID records");
    let text = std::str::from_utf8(record).context("invalid process UID encoding")?;
    let fields: Vec<_> = text.split_ascii_whitespace().collect();
    ensure!(fields.len() == 4, "invalid process UID field count");
    let mut ids = [0u32; 4];
    for (id, field) in ids.iter_mut().zip(fields) {
        ensure!(
            field.len() <= 10 && field.bytes().all(|byte| byte.is_ascii_digit()),
            "invalid process UID field"
        );
        *id = field
            .parse()
            .context("process UID exceeds its numeric bound")?;
    }
    Ok(ids[1])
}
fn process_identity_sample(name: &str, pid: u32) -> Result<OwnedProcess> {
    let clock = match process_clock(pid) {
        Ok(clock) => clock,
        Err(error) if missing_process(&error) => return Err(ProcessEnded::Missing.into()),
        Err(error) => return Err(error),
    };
    if clock.terminal {
        return Err(ProcessEnded::Terminal(clock).into());
    }
    let status = read_regular(Path::new(&format!("/proc/{pid}/status")), 64 * 1024)?;
    let uid = effective_process_uid(&status)?;
    #[cfg(unix)]
    let network_namespace = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(format!("/proc/{pid}/ns/net"))?.ino()
    };
    #[cfg(not(unix))]
    let network_namespace = 0;
    let args = read_regular(Path::new(&format!("/proc/{pid}/cmdline")), 64 * 1024)?;
    ensure!(
        !args.is_empty(),
        "native user process has no observable arguments"
    );
    let boot_id = String::from_utf8(read_regular(
        Path::new("/proc/sys/kernel/random/boot_id"),
        128,
    )?)?;
    Ok(OwnedProcess {
        name: name.into(),
        pid,
        start_time: clock.start_time,
        executable: fs::read_link(format!("/proc/{pid}/exe"))?,
        arguments_sha256: crate::storage::digest(&args),
        boot_id,
        session: clock.session,
        network_namespace,
        uid,
    })
}
fn read_stable_process_identity(
    mut sample: impl FnMut() -> Result<OwnedProcess>,
) -> Result<OwnedProcess> {
    let mut last_error = anyhow::anyhow!("native process identity did not stabilize");
    // /proc files are independent observations. During exec, cmdline can be
    // temporarily empty or still describe the old image while exe already
    // describes the new one. Never persist such a mixed ownership receipt.
    for attempt in 0..4 {
        let observed = (|| -> Result<OwnedProcess> {
            let first = sample()?;
            let second = sample()?;
            ensure!(
                first == second,
                "native process identity changed during observation"
            );
            Ok(second)
        })();
        match observed {
            Ok(identity) => return Ok(identity),
            Err(error) if error.downcast_ref::<ProcessEnded>().is_some() => return Err(error),
            Err(error) => last_error = error,
        }
        if attempt != 3 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    Err(last_error.context("cannot acquire a consistent native process identity"))
}
fn process_identity(name: &str, pid: u32) -> Result<OwnedProcess> {
    read_stable_process_identity(|| process_identity_sample(name, pid))
}
fn still_owned(p: &OwnedProcess) -> bool {
    process_identity(&p.name, p.pid).is_ok_and(|n| {
        n.start_time == p.start_time
            && n.executable == p.executable
            && n.arguments_sha256 == p.arguments_sha256
            && n.boot_id == p.boot_id
            && n.session == p.session
            && n.network_namespace == p.network_namespace
            && n.uid == p.uid
    })
}
const START_BIRTH_MAGIC: &[u8; 8] = b"AEUTMB01";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartIntent {
    version: u32,
    token: String,
    name: String,
    executable: PathBuf,
    launcher: PathBuf,
    uid: u32,
    boot_id: String,
    network_namespace: u64,
    run_directory: PathBuf,
    policy_digest: String,
    arguments_digest: String,
}

#[derive(Debug, Clone, Copy)]
struct ProcessBirth {
    pid: u32,
    start_time: u64,
    session: u32,
}

fn start_intent_path(p: &UtmPaths) -> PathBuf {
    p.run.join("starting-service.json")
}

/// Presence of any interrupted-start object, including a dangling symlink or
/// unreadable entry, requires recovery before this runtime is healthy.
pub fn startup_recovery_pending(p: &UtmPaths) -> bool {
    !matches!(fs::symlink_metadata(start_intent_path(p)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// An interrupted or malformed reload cannot be considered acknowledged just
/// because Squid is still running. Recovery withdraws its exact owned service.
pub fn reload_recovery_pending(p: &UtmPaths) -> bool {
    proxy_reload::pending(p)
}

fn start_birth_path(p: &UtmPaths, token: &str) -> Result<PathBuf> {
    ensure!(crate::geo::valid_digest(token), "invalid UTM birth token");
    Ok(p.run.join(format!("birth-{token}.bin")))
}

fn private_control_file(path: &Path, writable: bool, create: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(writable).create(create);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "UTM private control object is not a regular file"
    );
    #[cfg(unix)]
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() }
            && metadata.nlink() == 1
            && metadata.mode() & 0o077 == 0,
        "UTM private control ownership or permissions are unsafe"
    );
    Ok(file)
}

fn read_private_control(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = private_control_file(path, false, false)?;
    ensure!(
        file.metadata()?.len() <= limit,
        "UTM private control exceeds its bound"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "UTM private control grew beyond its bound"
    );
    Ok(bytes)
}

// Only the high-frequency containment refresh may briefly wait for a concurrent
// lifecycle operation. Apply, stop and recovery retain their fail-fast locks.
// A failed acquisition must never bypass the lock or replace operation.lock.
const CONTAINMENT_LOCK_GRACE: Duration = Duration::from_millis(500);
const UTM_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

fn operation_lock(p: &UtmPaths) -> Result<File> {
    operation_lock_with_grace(p, Duration::ZERO)
}

fn operation_lock_with_grace(p: &UtmPaths, grace: Duration) -> Result<File> {
    let metadata = fs::symlink_metadata(&p.run)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "UTM runtime directory is not a real directory"
    );
    #[cfg(unix)]
    ensure!(
        metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0,
        "UTM runtime ownership or permissions are unsafe"
    );
    let file = private_control_file(&p.run.join("operation.lock"), true, true)?;
    let started = Instant::now();
    loop {
        match file.try_lock_exclusive() {
            Ok(()) => break,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && started.elapsed() < grace =>
            {
                // Retry only the kernel's normal lock-contention result.
                // The retry duration is bounded, and the file remains pinned.
                let remaining = grace.saturating_sub(started.elapsed());
                std::thread::sleep(UTM_LOCK_RETRY_INTERVAL.min(remaining));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                return Err(error).context("another UTM lifecycle operation is active");
            }
            Err(error) => {
                return Err(error).context("UTM lifecycle lock acquisition failed");
            }
        }
    }
    // The flock descriptor is inherited until exec. If the controller dies
    // before its forked child writes the birth record, recovery cannot acquire
    // this lock until that child has recorded its identity and execed or exited.
    Ok(file)
}

fn stat_birth_start(data: &[u8]) -> Option<u64> {
    let end = data.iter().rposition(|v| *v == b')')?;
    let field = data
        .get(end + 2..)?
        .split(|v| v.is_ascii_whitespace())
        .filter(|v| !v.is_empty())
        .nth(19)?;
    field.iter().try_fold(0u64, |n, v| {
        v.is_ascii_digit().then_some(())?;
        n.checked_mul(10)?.checked_add(u64::from(*v - b'0'))
    })
}

/// Fork child hook: only stack storage, byte parsing and async-signal-safe
/// libc calls. No native service executes without a durable birth identity.
fn write_start_birth(fd: i32, token: &[u8; 32]) -> std::io::Result<()> {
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
    let start_time = stat_birth_start(&stat[..count as usize])
        .filter(|v| *v > 0)
        .ok_or_else(error)?;
    let pid = unsafe { libc::getpid() };
    let session = unsafe { libc::getsid(0) };
    if pid <= 0 || session != pid {
        return Err(error());
    }
    let mut record = [0u8; 64];
    record[..8].copy_from_slice(START_BIRTH_MAGIC);
    record[8..40].copy_from_slice(token);
    record[40..48].copy_from_slice(&(pid as u64).to_le_bytes());
    record[48..56].copy_from_slice(&start_time.to_le_bytes());
    record[56..64].copy_from_slice(&(session as u64).to_le_bytes());
    let mut offset = 0;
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

fn read_start_birth(p: &UtmPaths, intent: &StartIntent) -> Result<Option<ProcessBirth>> {
    let bytes = read_private_control(&start_birth_path(p, &intent.token)?, 64)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    ensure!(
        bytes.len() == 64
            && &bytes[..8] == START_BIRTH_MAGIC
            && hex::encode(&bytes[8..40]) == intent.token,
        "incomplete or mismatched UTM birth receipt"
    );
    let pid = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let start_time = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
    let session = u64::from_le_bytes(bytes[56..64].try_into().unwrap());
    ensure!(
        pid > 0 && pid <= i32::MAX as u64 && session == pid && start_time > 0,
        "invalid UTM birth identity"
    );
    Ok(Some(ProcessBirth {
        pid: pid as u32,
        start_time,
        session: session as u32,
    }))
}

fn begin_start(s: &ServiceSpec, p: &UtmPaths, policy_digest: &str) -> Result<(StartIntent, File)> {
    ensure!(
        !startup_recovery_pending(p),
        "interrupted UTM startup requires recovery"
    );
    ensure!(
        crate::geo::valid_digest(policy_digest),
        "invalid startup policy digest"
    );
    let intent = StartIntent {
        version: 1,
        token: hex::encode(rand::random::<[u8; 32]>()),
        name: s.name.into(),
        executable: fs::canonicalize(&s.executable)?,
        launcher: fs::read_link("/proc/self/exe")?,
        uid: s.uid,
        boot_id: String::from_utf8(read_regular(
            Path::new("/proc/sys/kernel/random/boot_id"),
            128,
        )?)?,
        network_namespace: fs::metadata("/proc/self/ns/net")?.ino(),
        run_directory: p.run.clone(),
        policy_digest: policy_digest.into(),
        arguments_digest: crate::storage::digest(&serde_json::to_vec(&s.arguments)?),
    };
    let file = crate::storage::private_file(&start_birth_path(p, &intent.token)?, true)?;
    file.sync_all()?;
    File::open(&p.run)?.sync_all()?;
    crate::storage::atomic_json(&start_intent_path(p), &intent)?;
    Ok((intent, file))
}

fn validate_start_intent(p: &UtmPaths, intent: &StartIntent) -> Result<()> {
    let expected = service_spec(&intent.name, p)?;
    ensure!(
        intent.version == 1
            && intent.uid == expected.uid
            && intent.run_directory == p.run
            && intent.executable == fs::canonicalize(expected.executable)?
            && intent.launcher.is_absolute()
            && crate::geo::valid_digest(&intent.token)
            && crate::geo::valid_digest(&intent.policy_digest)
            && intent.arguments_digest
                == crate::storage::digest(&serde_json::to_vec(&expected.arguments)?)
            && intent.boot_id.as_bytes()
                == read_regular(Path::new("/proc/sys/kernel/random/boot_id"), 128)?.as_slice()
            && intent.network_namespace == fs::metadata("/proc/self/ns/net")?.ino(),
        "UTM startup intent does not match its closed service identity"
    );
    Ok(())
}

fn cleanup_born_start(intent: &StartIntent, birth: ProcessBirth) -> Result<()> {
    ensure!(
        intent.boot_id.as_bytes()
            == read_regular(Path::new("/proc/sys/kernel/random/boot_id"), 128)?.as_slice()
            && intent.network_namespace == fs::metadata("/proc/self/ns/net")?.ino(),
        "UTM startup receipt belongs to another boot or namespace"
    );
    let anchor = OwnedProcess {
        name: intent.name.clone(),
        pid: birth.pid,
        start_time: birth.start_time,
        executable: intent.executable.clone(),
        arguments_sha256: String::new(),
        boot_id: intent.boot_id.clone(),
        session: birth.session,
        network_namespace: intent.network_namespace,
        uid: intent.uid,
    };
    if let Ok(current) = process_identity(&intent.name, birth.pid) {
        ensure!(
            current.start_time == birth.start_time
                && current.session == birth.session
                && current.boot_id == intent.boot_id
                && current.network_namespace == intent.network_namespace
                && current.uid == intent.uid
                && (current.executable == intent.executable
                    || current.executable == intent.launcher),
            "UTM startup birth identity changed; refusing recovery adoption"
        );
        stop_owned(&current)
    } else {
        // A dead leader can still have private-session workers. The existing
        // terminal-state/start-time checks refuse a reused or unproven PID.
        stop_owned(&anchor)
    }
}

fn clear_start(p: &UtmPaths, intent: &StartIntent) -> Result<()> {
    // Remove the intent durably before the now redundant birth record. A
    // controller crash may leave an orphan file, never an intent missing proof.
    fs::remove_file(start_intent_path(p))?;
    File::open(&p.run)?.sync_all()?;
    fs::remove_file(start_birth_path(p, &intent.token)?)?;
    File::open(&p.run)?.sync_all()?;
    Ok(())
}

fn recover_start(p: &UtmPaths) -> Result<()> {
    if !startup_recovery_pending(p) {
        return Ok(());
    }
    let intent: StartIntent =
        serde_json::from_slice(&read_private_control(&start_intent_path(p), 64 * 1024)?)?;
    validate_start_intent(p, &intent)?;
    if let Some(birth) = read_start_birth(p, &intent)? {
        cleanup_born_start(&intent, birth)?;
    }
    clear_start(p, &intent)
}

#[derive(Debug, Clone)]
pub struct ServiceSpec {
    pub name: &'static str,
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub uid: u32,
    pub supplemental_groups: Vec<u32>,
}
/// The configured dependency set, shared by activation and health checks.
/// Disabled optional services do not become requirements merely because their
/// native executables are installed in the image.
pub fn enabled_service_names(c: &UtmConfig) -> Vec<&'static str> {
    let mut out = Vec::new();
    if !c.enabled {
        return out;
    }
    if c.redis.enabled {
        out.push("redis");
    }
    if c.antivirus.enabled {
        out.push("clamd");
        if c.antivirus.automatic_updates {
            out.push("freshclam");
        }
        out.push("icap");
    }
    out.push("squid");
    out
}

pub fn service_plan(c: &UtmConfig, p: &UtmPaths) -> Result<Vec<ServiceSpec>> {
    validate(c)?;
    enabled_service_names(c)
        .into_iter()
        .map(|name| service_spec(name, p))
        .collect()
}
fn service_spec(name: &str, p: &UtmPaths) -> Result<ServiceSpec> {
    Ok(match name {
        "redis" => ServiceSpec {
            name: "redis",
            executable: binary("redis-server")?,
            arguments: vec![config_path(&p.run.join("redis.conf"))?],
            uid: REDIS_UID,
            supplemental_groups: vec![],
        },
        "clamd" => ServiceSpec {
            name: "clamd",
            executable: binary("clamd")?,
            arguments: vec![format!(
                "--config-file={}",
                config_path(&p.run.join("clamd.conf"))?
            )],
            uid: SCANNER_UID,
            supplemental_groups: vec![],
        },
        "freshclam" => ServiceSpec {
            name: "freshclam",
            executable: binary("freshclam")?,
            arguments: vec![
                "--daemon".into(),
                format!(
                    "--config-file={}",
                    config_path(&p.run.join("freshclam.conf"))?
                ),
            ],
            uid: SCANNER_UID,
            supplemental_groups: vec![],
        },
        "icap" => ServiceSpec {
            name: "icap",
            executable: binary("aegis")?,
            arguments: vec![
                "utm-icap".into(),
                "--config".into(),
                config_path(&p.config())?,
                "--data-dir".into(),
                config_path(&p.data)?,
                "--run-dir".into(),
                config_path(&p.run)?,
            ],
            uid: BROKER_UID,
            supplemental_groups: vec![SCANNER_UID, REDIS_UID],
        },
        "squid" => ServiceSpec {
            name: "squid",
            executable: binary("squid")?,
            arguments: vec![
                "-N".into(),
                "-f".into(),
                config_path(&p.run.join("squid.conf"))?,
            ],
            uid: PROXY_UID,
            supplemental_groups: vec![BROKER_UID],
        },
        _ => bail!("unrecognized UTM startup service"),
    })
}
fn start_service(
    s: &ServiceSpec,
    p: &UtmPaths,
    policy_digest: &str,
) -> Result<(OwnedProcess, StartIntent)> {
    let (intent, birth_file) = begin_start(s, p, policy_digest)?;
    let expected = intent.executable.clone();
    let mut command = Command::new(&s.executable);
    command
        .args(&s.arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    #[cfg(unix)]
    {
        let uid = s.uid;
        let groups = s.supplemental_groups.clone();
        let birth_fd = birth_file.as_raw_fd();
        let token: [u8; 32] = hex::decode(&intent.token)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid internal UTM startup token"))?;
        unsafe {
            command.pre_exec(move || {
                if libc::geteuid() != 0 {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
                if libc::setsid() < 0
                    || libc::setgroups(groups.len(), groups.as_ptr()) != 0
                    || libc::setgid(uid) != 0
                    || libc::setuid(uid) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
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
                write_start_birth(birth_fd, &token)
            });
        }
    }
    let mut child = command.spawn()?;
    let pid = child.id();
    // The child already recorded its PID/start/session before exec. Parent
    // death anywhere after fork therefore leaves a durable recovery authority.
    let birth = match read_start_birth(p, &intent).and_then(|birth| {
        let birth = birth.context("native UTM child did not persist its birth")?;
        ensure!(birth.pid == pid, "native UTM birth PID differs from spawn");
        Ok(birth)
    }) {
        Ok(birth) => birth,
        Err(error) => {
            // The unreaped Child still identifies this exact process. Keep the
            // durable intent for recovery if its receipt could not be read.
            let _ = child.kill();
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return Err(error.context("cannot establish UTM startup ownership"));
        }
    };
    let start = Instant::now();
    let attempt = (|| -> Result<OwnedProcess> {
        loop {
            if let Some(status) = child.try_wait()? {
                bail!("{} exited during startup ({status})", s.name);
            }
            if let Ok(identity) = process_identity(s.name, pid) {
                if identity.executable == expected
                    && identity.uid == s.uid
                    && identity.start_time == birth.start_time
                    && identity.session == birth.session
                    && identity.boot_id == intent.boot_id
                    && identity.network_namespace == intent.network_namespace
                {
                    return Ok(identity);
                }
            }
            if start.elapsed() > Duration::from_secs(5) {
                bail!("cannot establish service process identity");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    match attempt {
        Ok(identity) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            Ok((identity, intent))
        }
        Err(error) => {
            let cleanup = cleanup_born_start(&intent, birth);
            // Cleanup uses pidfds and bounded waits. Reaping must not turn a
            // failed ownership check into an unbounded controller operation.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            match cleanup {
                Ok(()) => Err(error),
                Err(cleanup) => {
                    Err(error.context(format!("UTM startup cleanup incomplete: {cleanup}")))
                }
            }
        }
    }
}
fn ended_owned_process(p: &OwnedProcess) -> Result<bool> {
    let clock = match process_clock(p.pid) {
        Ok(clock) => clock,
        Err(error) if missing_process(&error) => return Ok(true),
        Err(error) => return Err(error.context("cannot observe owned native process state")),
    };
    ensure!(
        clock.start_time == p.start_time
            && clock.session == p.session
            && read_regular(Path::new("/proc/sys/kernel/random/boot_id"), 128)?
                == p.boot_id.as_bytes(),
        "native process birth or session changed; refusing ownership"
    );
    if clock.terminal {
        // Terminal birth evidence is sufficient to reap an already exited
        // direct child. It never authorizes a signal to an incomplete identity.
        unsafe {
            libc::waitpid(p.pid as i32, std::ptr::null_mut(), libc::WNOHANG);
        }
        return Ok(true);
    }
    Ok(false)
}
fn stop_process_only(p: &OwnedProcess) -> Result<()> {
    if ended_owned_process(p)? {
        return Ok(());
    }
    if !still_owned(p) {
        if ended_owned_process(p)? {
            return Ok(());
        }
        bail!("refusing to signal an unowned/reused {} PID", p.name);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p.pid, 0) } as i32;
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) && ended_owned_process(p)? {
                return Ok(());
            }
            return Err(error.into());
        }
        let handle = unsafe { File::from_raw_fd(fd) };
        if !still_owned(p) {
            if ended_owned_process(p)? {
                return Ok(());
            }
            bail!("service identity changed before signal");
        }
        for signal in [libc::SIGTERM, libc::SIGKILL] {
            if unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    handle.as_raw_fd(),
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
                fd: handle.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 5000) } > 0 {
                unsafe {
                    libc::waitpid(p.pid as i32, std::ptr::null_mut(), libc::WNOHANG);
                }
                return Ok(());
            }
        }
        bail!("owned service did not stop before deadline");
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!("owned service shutdown requires Linux pidfd");
    }
}
fn resolve_session_child(
    parent: &OwnedProcess,
    pid: u32,
    clock: ProcessClock,
    identity: Result<OwnedProcess>,
) -> Result<Option<OwnedProcess>> {
    match identity {
        Ok(child) => {
            // A recycled PID belongs to a new task, not the task observed in
            // this private session. A live task changing its own scope remains
            // an incomplete cleanup and must never be silently omitted.
            if child.start_time != clock.start_time {
                return Ok(None);
            }
            ensure!(
                child.session == parent.session
                    && child.network_namespace == parent.network_namespace
                    && child.boot_id == parent.boot_id
                    && child.uid == parent.uid,
                "UTM private-session helper changed its owned scope"
            );
            Ok(Some(child))
        }
        Err(error) => {
            match process_clock(pid) {
                Err(ended) if missing_process(&ended) => return Ok(None),
                Ok(now) if now.terminal || now.start_time != clock.start_time => return Ok(None),
                Err(observation) => {
                    return Err(observation.context("cannot recheck a UTM private-session helper"));
                }
                Ok(_) => {}
            }
            Err(error.context("a live UTM private-session helper lacks a consistent identity"))
        }
    }
}
fn session_children(p: &OwnedProcess) -> Result<Vec<OwnedProcess>> {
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
        let clock = match process_clock(pid) {
            Ok(clock) => clock,
            Err(error) if missing_process(&error) => continue,
            Err(error) => return Err(error.context("cannot inventory UTM process sessions")),
        };
        if pid == p.pid {
            ensure!(
                clock.start_time == p.start_time,
                "UTM private-session leader PID was reused"
            );
            continue;
        }
        if clock.terminal || clock.session != p.session || clock.start_time < p.start_time {
            continue;
        }
        if let Some(child) = resolve_session_child(p, pid, clock, process_identity(&p.name, pid))? {
            children.push(child);
        }
        if children.len() > 64 {
            bail!("UTM service exceeded its supervised child bound");
        }
    }
    Ok(children)
}
fn stop_owned(p: &OwnedProcess) -> Result<()> {
    if p.session != p.pid {
        bail!("UTM service is not the leader of its recorded private session");
    }
    stop_process_only(p)?;
    // Squid may spawn certificate helpers and cache workers. Killing only its
    // supervisor after a timeout must not leave those serving an old policy.
    // Session membership is established by setsid before exec, and every child
    // is rechecked through a pidfd using its own boot/start/UID/executable tuple.
    // Never use process-group signals or trust daemon-written PID files.
    for round in 0..=3 {
        let mut children = session_children(p)?;
        if children.is_empty() {
            // Directory enumeration is not an atomic process snapshot. Require
            // a second empty inventory, including after the last kill round.
            std::thread::sleep(Duration::from_millis(2));
            children = session_children(p)?;
            if children.is_empty() {
                return Ok(());
            }
        }
        ensure!(
            round < 3,
            "UTM helper session did not become empty within its shutdown bound"
        );
        for child in children.iter().rev() {
            stop_process_only(child)?;
        }
    }
    bail!("UTM helper session did not become empty within its shutdown bound")
}
fn journal(p: &UtmPaths) -> PathBuf {
    p.run.join("owned-processes.json")
}
fn rollback_started_processes(p: &UtmPaths, owned: &[OwnedProcess]) -> Result<()> {
    let mut errors = Vec::new();
    if let Err(error) = proxy_reload::stop_preflight(p, owned) {
        errors.push(error.to_string());
    }
    // The startup receipt remains authoritative through readiness, including
    // a native initializer that exits or rewrites its process title.
    if let Err(error) = recover_start(p) {
        errors.push(error.to_string());
    }
    // A failed journal rename can leave the newest service absent from disk.
    // The in-memory list is authoritative for this activation attempt.
    for process in owned.iter().rev() {
        if let Err(error) = stop_owned(process) {
            errors.push(error.to_string());
        }
    }
    if !errors.is_empty() {
        // Retain every captured identity for recovery if persistence recovers.
        let _ = crate::storage::atomic_json(&journal(p), &owned);
        bail!("UTM activation cleanup incomplete: {}", errors.join("; "));
    }
    proxy_reload::stopped(p)?;
    match fs::remove_file(journal(p)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
pub fn stop(p: &UtmPaths) -> Result<()> {
    crate::maintenance::require_appliance()?;
    match fs::symlink_metadata(&p.run) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let _lock = operation_lock(p)?;
    stop_locked(p)
}
fn stop_locked(p: &UtmPaths) -> Result<()> {
    let mut errors = Vec::new();
    // Recover the pre-exec child first, including any private-session helpers.
    // A corrupt intent does not skip withdrawal of other proven processes.
    if let Err(error) = recover_start(p) {
        errors.push(error.to_string());
    }
    let path = journal(p);
    let processes: Vec<OwnedProcess> = if path.exists() {
        serde_json::from_slice(&read_private_control(&path, 64 * 1024)?)?
    } else {
        Vec::new()
    };
    if processes.len() > 5 {
        bail!("invalid UTM process journal");
    }
    if let Err(error) = proxy_reload::stop_preflight(p, &processes) {
        errors.push(error.to_string());
    }
    for process in processes.iter().rev() {
        if let Err(e) = stop_owned(process) {
            errors.push(e.to_string());
        }
    }
    if !errors.is_empty() {
        bail!("UTM stop incomplete: {}", errors.join("; "));
    }
    proxy_reload::stopped(p)?;
    if path.exists() {
        fs::remove_file(path)?;
    }
    File::open(&p.run)?.sync_all()?;
    Ok(())
}
pub fn apply(c: &UtmConfig, p: &UtmPaths) -> Result<()> {
    crate::maintenance::require_appliance()?;
    prepare_paths(p)?;
    let _lock = operation_lock(p)?;
    if startup_recovery_pending(p) || reload_recovery_pending(p) {
        // A recovered controller must withdraw an interrupted candidate before
        // rewriting any files the still-running native candidate could read.
        stop_locked(p).context("interrupted UTM startup or reload recovery failed")?;
    }
    let compiled = write_compiled(c, p)?;
    native_preflight(c, p)?;
    let plan = service_plan(c, p)?;
    stop_locked(p)?;
    if !c.enabled {
        return Ok(());
    }
    if c.proxy.tls.enabled {
        initialize_certificate_cache(p)?;
    }
    if c.cache.enabled {
        run_native(
            &binary("squid")?,
            &[
                "-z".into(),
                "-N".into(),
                "-f".into(),
                config_path(&p.run.join("squid.conf"))?,
            ],
            20,
        )?;
    }
    // Native socket files are removed only after all journal-owned processes
    // have stopped. Never replace an unknown listening service.
    for socket in [p.clamd_socket(), p.redis_socket()] {
        if socket.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !fs::symlink_metadata(&socket)?.file_type().is_socket() {
                    bail!("UTM socket path contains an unexpected object");
                }
            }
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                bail!("UTM socket has an unknown active listener");
            }
            fs::remove_file(socket)?;
        }
    }
    let mut owned = Vec::new();
    let result = (|| -> Result<()> {
        for spec in plan {
            let (identity, intent) = start_service(&spec, p, &compiled.policy_digest)?;
            owned.push(identity);
            crate::storage::atomic_json(&journal(p), &owned)?;
            // Establish liveness before launching the dependent service. This is
            // readiness of each native endpoint, not merely a PID observation.
            let start = Instant::now();
            loop {
                if !still_owned(owned.last().unwrap()) {
                    bail!("{} failed during readiness", spec.name);
                }
                let ready = match spec.name {
                    "clamd" => std::os::unix::net::UnixStream::connect(p.clamd_socket()).is_ok(),
                    "redis" => std::os::unix::net::UnixStream::connect(p.redis_socket()).is_ok(),
                    "icap" => std::net::TcpStream::connect_timeout(
                        &format!("127.0.0.1:{ICAP_PORT}").parse()?,
                        Duration::from_millis(200),
                    )
                    .is_ok(),
                    "freshclam" => true,
                    "squid" => proxy_reload::listener_ready(c, owned.last().unwrap())?,
                    _ => false,
                };
                if ready {
                    break;
                }
                if start.elapsed()
                    > Duration::from_secs(if spec.name == "clamd" {
                        CLAMD_STARTUP_TIMEOUT_SECONDS
                    } else {
                        15
                    })
                {
                    bail!("{} endpoint readiness timed out", spec.name);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            // Full process identity and endpoint readiness are established.
            // Keep the pre-exec proof through initialization so a failed or
            // interrupted initializer can always be withdrawn by its birth.
            if spec.name == "squid" {
                proxy_reload::started(c, p, owned.last().unwrap())?;
            }
            clear_start(p, &intent)?;
        }
        crate::storage::atomic_json(
            &p.run.join("active.json"),
            &json!({"policy_digest":compiled.policy_digest,"started_at":crate::runtime::now()}),
        )?;
        Ok(())
    })();
    if let Err(error) = result {
        return match rollback_started_processes(p, &owned) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error.context(cleanup.to_string())),
        };
    }
    Ok(())
}
pub fn status(c: &UtmConfig, p: &UtmPaths, live: bool) -> Value {
    let processes = if live {
        read_regular(&journal(p), 64 * 1024)
            .ok()
            .and_then(|v| serde_json::from_slice::<Vec<OwnedProcess>>(&v).ok())
            .unwrap_or_default()
            .into_iter()
            .take(5)
            .map(|v| json!({"service":v.name,"pid":v.pid,"owned_running":still_owned(&v)}))
            .collect::<Vec<_>>()
    } else {
        vec![]
    };
    let proxy_readiness = if live && c.enabled {
        proxy_reload::observe(c, p).unwrap_or_else(
            |error| json!({"ready":false,"state":"unproven","reason":error.to_string()}),
        )
    } else {
        json!({"ready":false,"state":if c.enabled{"not_observed"}else{"disabled"}})
    };
    let update_enabled = c.enabled && c.antivirus.enabled && c.antivirus.automatic_updates;
    let updater_running = processes
        .iter()
        .any(|process| process["service"] == "freshclam" && process["owned_running"] == true);
    let update_state = if !live {
        "not_observed"
    } else if updater_running && !update_enabled {
        "unexpected_running"
    } else if !update_enabled {
        "disabled"
    } else if updater_running {
        "running"
    } else {
        "not_running"
    };
    json!({"enabled":c.enabled,"live_observation":live,"startup_recovery_pending":live && startup_recovery_pending(p),"reload_recovery_pending":live && reload_recovery_pending(p),"proxy_readiness":proxy_readiness,"service_journal":"durable_pre_exec_birth_then_owned_process","config":c,"services":processes,"tls":if live{ca_status(p)}else{json!({"available":false,"reason":"Lab mode does not inspect appliance certificates"})},"ca_generation":{"default_validity_days":c.proxy.tls.ca_default_validity_days,"applies_to":"next_explicit_inspection_ca_generation_when_request_omits_days","changes_current_ca":false,"caps_bumped_leaf_lifetime":false,"bumped_leaf_dates":"native Squid mimics the validated origin certificate; the inspection CA must remain valid"},"signatures":if live{signature_status(c,p)}else{json!({"available":false,"reason":"Lab mode does not inspect appliance signature databases"})},"automatic_signature_updates":{"configured":c.antivirus.automatic_updates,"enabled":update_enabled,"checks_per_day":c.antivirus.update_checks_per_day,"owned_running":if live{Some(updater_running)}else{None},"state":update_state,"manual_update_requires_this_switch":false},"http_cache_effective":c.enabled && c.cache.enabled && !c.antivirus.enabled,"readiness":{"clamd_cold_start_timeout_seconds":CLAMD_STARTUP_TIMEOUT_SECONDS,"other_service_timeout_seconds":15,"squid_reload_timeout_seconds":proxy_reload::RELOAD_TIMEOUT_SECONDS,"cold_start_requires_complete_signed_database_load":true},"archive_inspection":{"independent_bounds":true,"supported":["zip_stored","zip_deflate","gzip","posix_ustar"],"native_member_scans":true,"recognized_unsupported_formats":"block","universal_container_recognition":false},"scan_delivery":"complete_object_hold_then_verdict","proxy_mode":"explicit","tls_coverage":"managed_trusted_clients; exemptions are uninspected; unsupported/pinned/mTLS flows require policy outcome","redis_role":"disposable_versioned_verdict_metadata","native_qualified":false})
}

/// Rules for insertion before the baseline input-chain terminal deny. The
/// destination is the configured listener and the sources are explicit clients.
pub fn firewall_input_rules(c: &UtmConfig) -> Result<String> {
    validate(c)?;
    if !c.enabled {
        return Ok(String::new());
    }
    let address: IpAddr = c.proxy.listen_address.parse()?;
    let family = if address.is_ipv4() { "ip" } else { "ip6" };
    let mut rules = String::new();
    for network in &c.proxy.allowed_networks {
        let net: IpNet = network.parse()?;
        if net.addr().is_ipv4() != address.is_ipv4() {
            continue;
        }
        rules.push_str(&format!("    {family} saddr {network} {family} daddr {address} tcp dport {} counter accept comment \"AEGIS managed proxy\"\n",c.proxy.port));
    }
    Ok(rules)
}

/// Insert before established/related accept. Direct TCP web and UDP/443 are
/// denied only for explicitly configured proxy clients when enforcement is on.
pub fn firewall_forward_rules(c: &UtmConfig) -> Result<String> {
    validate(c)?;
    if !c.enabled || !c.proxy.enforce_proxy {
        return Ok(String::new());
    }
    let mut ports = BTreeSet::from([80u16, 443]);
    ports.extend(c.proxy.connect_ports.iter().copied());
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mut rules = String::new();
    for network in &c.proxy.allowed_networks {
        let net: IpNet = network.parse()?;
        let family = if net.addr().is_ipv4() { "ip" } else { "ip6" };
        rules.push_str(&format!("    {family} saddr {network} tcp dport {{ {ports} }} counter drop comment \"AEGIS require explicit web proxy\"\n    {family} saddr {network} udp dport 443 counter drop comment \"AEGIS prevent QUIC inspection bypass\"\n"));
    }
    Ok(rules)
}

/// Update proxy ACLs from authoritative active actions. Reload uses an owned
/// process identity and pidfd, never a PID file supplied by the untrusted proxy.
pub fn sync_actions(
    p: &UtmPaths,
    interfaces: &[crate::policy::Interface],
    actions: &[crate::policy::ActiveAction],
    at: u64,
    reload: bool,
) -> Result<()> {
    if reload {
        crate::maintenance::require_appliance()?;
    }
    if actions.len() > 1024 {
        bail!("too many proxy containment actions");
    }
    let mut clients = BTreeSet::new();
    let mut scoped_destinations = Vec::new();
    let mut content_constraints = Vec::new();
    let mut source_network_count = 0;
    for action in actions.iter().filter(|a| a.expires_at > at) {
        let target: IpAddr = action
            .proposal
            .target
            .parse()
            .context("proxy containment target is not a numeric IP")?;
        if target.is_unspecified() || target.is_multicast() {
            bail!("invalid proxy containment address");
        }
        match action.proposal.action.as_str() {
            "block_host" => {
                clients.insert(target.to_string());
                content_constraints.push(ContentConstraint {
                    host: true,
                    target,
                    source_networks: vec![],
                    expires_at: action.expires_at,
                });
            }
            "block_destination" => {
                let zone = &action.proposal.zone;
                if zone.is_empty() {
                    bail!("proxy destination containment requires an explicit zone");
                }
                let mut networks = BTreeSet::new();
                for iface in interfaces.iter().filter(|i| i.zone == *zone) {
                    for address in &iface.addresses {
                        let net: IpNet =
                            address.parse().context("invalid zone interface network")?;
                        networks.insert(net.trunc().to_string());
                    }
                }
                if networks.is_empty() {
                    bail!("proxy cannot prove source networks for the containment zone");
                }
                // IP-only proxy identity cannot disambiguate overlapping zone
                // networks. Refuse to broaden a zone-specific containment.
                for other in interfaces.iter().filter(|i| i.zone != *zone) {
                    for address in &other.addresses {
                        let other_net: IpNet = address.parse()?;
                        for network in &networks {
                            let selected: IpNet = network.parse()?;
                            if selected.contains(&other_net.network())
                                || other_net.contains(&selected.network())
                            {
                                bail!(
                                    "overlapping zones cannot be safely scoped by the explicit proxy"
                                );
                            }
                        }
                    }
                }
                source_network_count += networks.len();
                if source_network_count > 16_384 {
                    bail!("proxy containment source-network budget exceeded");
                }
                content_constraints.push(ContentConstraint {
                    host: false,
                    target,
                    source_networks: networks
                        .iter()
                        .map(|n| n.parse())
                        .collect::<std::result::Result<Vec<IpNet>, _>>()?,
                    expires_at: action.expires_at,
                });
                scoped_destinations.push((target, networks));
            }
            _ => {}
        }
    }
    checked_dir(&p.run, 0, 0, 0o751)?;
    // A short competing lifecycle operation must not spuriously reject a
    // containment expiry, but a long-held lock still fails closed.
    let _lock = operation_lock_with_grace(p, CONTAINMENT_LOCK_GRACE)?;
    ensure!(
        !reload_recovery_pending(p),
        "interrupted Squid reload requires owned service recovery"
    );
    let mut acl = String::from_utf8(proxy_reload::EMPTY_ACL.to_vec())?;
    if !clients.is_empty() {
        acl.push_str(&format!(
            "acl aegis_ai_blocked src {}\nhttp_access deny aegis_ai_blocked\n",
            clients.into_iter().collect::<Vec<_>>().join(" ")
        ));
    }
    scoped_destinations.sort();
    scoped_destinations.dedup();
    for (index, (target, networks)) in scoped_destinations.iter().enumerate() {
        acl.push_str(&format!("acl aegis_ai_zone_{index} src {}\nacl aegis_ai_dst_{index} dst {target}\nhttp_access deny aegis_ai_zone_{index} aegis_ai_dst_{index}\n",networks.iter().cloned().collect::<Vec<_>>().join(" ")));
    }
    // The broker snapshot precedes the ACL reload so newly added blocks already
    // govern held response bodies while Squid is reconfiguring. Removal merely
    // leaves the old ACL stricter until its reload completes.
    let content = serde_json::to_vec(&content_constraints)?;
    if reload {
        proxy_reload::synchronize(p, acl.as_bytes(), &content)?;
    } else {
        proxy_reload::write_changed(&p.run.join("ai-content-containment.json"), &content, 0o644)?;
        proxy_reload::write_changed(&p.run.join("ai-acls.conf"), acl.as_bytes(), 0o644)?;
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentConstraint {
    host: bool,
    target: IpAddr,
    source_networks: Vec<IpNet>,
    expires_at: u64,
}

/// Recheck the latest source-scoped AI policy after full-object scanning. The
/// destination is Squid's actual last upstream peer, not a client-supplied URL
/// hostname or a new DNS lookup that could refer to a different connection.
pub fn content_containment(
    p: &UtmPaths,
    source: Option<IpAddr>,
    destination: Option<IpAddr>,
    at: u64,
) -> Result<Option<&'static str>> {
    let constraints: Vec<ContentConstraint> = serde_json::from_slice(&read_shared_control(
        &p.run.join("ai-content-containment.json"),
        2 * 1024 * 1024,
    )?)?;
    if constraints.len() > 1024
        || constraints
            .iter()
            .map(|c| c.source_networks.len())
            .sum::<usize>()
            > 16_384
    {
        bail!("invalid content-containment snapshot bounds");
    }
    for constraint in constraints.iter().filter(|c| c.expires_at > at) {
        if constraint.target.is_unspecified()
            || constraint.target.is_multicast()
            || (constraint.host && !constraint.source_networks.is_empty())
            || (!constraint.host && constraint.source_networks.is_empty())
            || constraint.source_networks.iter().any(|network| {
                *network != network.trunc()
                    || network.prefix_len() == 0
                    || network.addr().is_multicast()
            })
        {
            bail!("invalid scoped content-containment identity");
        }
        let source =
            source.context("client identity unavailable for active content containment")?;
        if constraint.host {
            if constraint.target == source {
                return Ok(Some("active AI client containment"));
            }
        } else if constraint
            .source_networks
            .iter()
            .any(|n| n.contains(&source))
        {
            let destination = destination
                .context("origin identity unavailable for active scoped content containment")?;
            if constraint.target == destination {
                return Ok(Some("active AI destination containment in the client zone"));
            }
        }
    }
    Ok(None)
}

fn ensure_proxy_stopped(p: &UtmPaths) -> Result<()> {
    if journal(p).exists() {
        let processes: Vec<OwnedProcess> =
            serde_json::from_slice(&read_regular(&journal(p), 64 * 1024)?)?;
        if processes
            .iter()
            .any(|process| process.name == "squid" && still_owned(process))
        {
            bail!("stop the managed proxy before changing its inspection CA");
        }
    }
    Ok(())
}

fn initialize_certificate_cache(p: &UtmPaths) -> Result<()> {
    let directory = p.data.join("cert-db");
    if directory.join("index.txt").is_file() {
        return Ok(());
    }
    if directory.exists() {
        if fs::read_dir(&directory)?.next().is_some() {
            bail!("certificate database is incomplete; preserve it for recovery");
        }
        fs::remove_dir(&directory)?;
    }
    let helper = [
        "/usr/libexec/squid/security_file_certgen",
        "/usr/lib/squid/security_file_certgen",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
    .context("certificate generation helper unavailable")?;
    run_native(
        &helper,
        &[
            "-c".into(),
            "-s".into(),
            config_path(&directory)?,
            "-M".into(),
            "16MB".into(),
        ],
        15,
    )?;
    let mut paths = vec![directory];
    let mut seen = 0;
    while let Some(path) = paths.pop() {
        seen += 1;
        if seen > 8192 {
            bail!("certificate cache initialization exceeded bounds");
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("unexpected certificate cache symlink");
        }
        #[cfg(unix)]
        {
            let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            if unsafe { libc::chown(name.as_ptr(), PROXY_UID, PROXY_UID) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(if metadata.is_dir() { 0o700 } else { 0o600 }),
            )?;
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                paths.push(entry?.path());
            }
        }
    }
    Ok(())
}

fn signal_owned(p: &OwnedProcess, signal: i32) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        if !still_owned(p) {
            bail!("cannot signal unowned service process");
        }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p.pid, 0) } as i32;
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let handle = unsafe { File::from_raw_fd(fd) };
        if !still_owned(p) {
            bail!("service identity changed before signal");
        }
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                handle.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (p, signal);
        bail!("service signals require Linux pidfd");
    }
}

pub fn refresh_signatures(p: &UtmPaths) -> Result<()> {
    update_signatures(&UtmConfig::default(), p)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdaterWake {
    Requested,
    Busy,
}

/// FreshClam 1.4 installs SIGUSR1 only while idle, and restores the old
/// disposition during an update. Freeze the exact process before checking the
/// disposition, then queue the wake and resume through that same pidfd. Merely
/// reading SigCgt before an ordinary signal has a termination race.
#[cfg(target_os = "linux")]
fn wake_owned_updater(process: &OwnedProcess) -> Result<UpdaterWake> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    if !still_owned(process) {
        bail!("cannot wake an unowned signature updater");
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, process.pid, 0) } as i32;
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let send = |signal: libc::c_int| -> Result<()> {
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    };
    if !still_owned(process) {
        bail!("signature updater identity changed before its wake request");
    }
    send(libc::SIGSTOP)?;
    struct Resume<'a>(&'a OwnedFd, bool);
    impl Drop for Resume<'_> {
        fn drop(&mut self) {
            if self.1 {
                // Resume the captured process on every error/unwind path. The
                // pidfd cannot be redirected to a reused numeric PID.
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        self.0.as_raw_fd(),
                        libc::SIGCONT,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
            }
        }
    }
    let mut resume = Resume(&fd, true);
    let started = Instant::now();
    let disposition = loop {
        if !still_owned(process) {
            bail!("signature updater changed while preparing its wake request");
        }
        let status = String::from_utf8(read_regular(
            Path::new(&format!("/proc/{}/status", process.pid)),
            64 * 1024,
        )?)?;
        let stopped = status
            .lines()
            .find_map(|line| line.strip_prefix("State:"))
            .and_then(|value| value.split_whitespace().next())
            == Some("T");
        if stopped {
            let mask = |field: &str| -> Result<u64> {
                let value = status
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .context("signature updater signal disposition unavailable")?;
                Ok(u64::from_str_radix(value.trim(), 16)?)
            };
            break (mask("SigCgt:")?, mask("SigBlk:")?, mask("SigIgn:")?);
        }
        if started.elapsed() > Duration::from_secs(1) {
            bail!("signature updater did not reach a bounded signal-safe pause");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let bit = 1u64 << (libc::SIGUSR1 - 1);
    let result = if disposition.0 & bit != 0 && disposition.1 & bit == 0 && disposition.2 & bit == 0
    {
        send(libc::SIGUSR1)?;
        UpdaterWake::Requested
    } else {
        UpdaterWake::Busy
    };
    send(libc::SIGCONT)?;
    resume.1 = false;
    Ok(result)
}

#[cfg(not(target_os = "linux"))]
fn wake_owned_updater(_: &OwnedProcess) -> Result<UpdaterWake> {
    bail!("signature updater wake requires Linux pidfd")
}

#[cfg(all(test, target_os = "linux"))]
mod process_tests {
    use super::*;

    fn test_start_spec() -> ServiceSpec {
        ServiceSpec {
            name: "isolated-birth-test",
            executable: "/bin/sleep".into(),
            arguments: vec!["30".into()],
            uid: unsafe { libc::geteuid() },
            supplemental_groups: vec![],
        }
    }

    #[test]
    fn durable_birth_identifies_the_real_child_and_rejects_forgery() {
        let directory = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(directory.path());
        fs::create_dir(&paths.run).unwrap();
        let _lock = operation_lock(&paths).unwrap();
        let (intent, file) = begin_start(&test_start_spec(), &paths, &"a".repeat(64)).unwrap();
        let fd = file.as_raw_fd();
        let token: [u8; 32] = hex::decode(&intent.token).unwrap().try_into().unwrap();
        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                write_start_birth(fd, &token)
            });
        }
        let mut child = command.spawn().unwrap();
        let birth = read_start_birth(&paths, &intent).unwrap().unwrap();
        let identity = process_identity(&intent.name, child.id()).unwrap();
        struct Cleanup(OwnedProcess);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = stop_owned(&self.0);
            }
        }
        let _cleanup = Cleanup(identity.clone());
        assert_eq!(birth.pid, child.id());
        assert_eq!(birth.start_time, identity.start_time);
        assert_eq!(birth.session, child.id());
        assert!(startup_recovery_pending(&paths));
        let mut forged = birth;
        forged.start_time += 1;
        assert!(cleanup_born_start(&intent, forged).is_err());
        assert!(still_owned(&identity));
        let mut wrong_namespace = intent.clone();
        wrong_namespace.network_namespace += 1;
        assert!(cleanup_born_start(&wrong_namespace, birth).is_err());
        let name = start_birth_path(&paths, &intent.token).unwrap();
        let original = fs::read(&name).unwrap();
        let mut changed = original.clone();
        changed[8] ^= 1;
        fs::write(&name, changed).unwrap();
        assert!(read_start_birth(&paths, &intent).is_err());
        assert!(still_owned(&identity));
        fs::write(&name, original).unwrap();
        cleanup_born_start(&intent, birth).unwrap();
        // The exact-owned shutdown helper can already have reaped this child.
        // ECHILD is terminal here; every other wait failure remains an error.
        match child.wait() {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {}
            Err(error) => panic!("birth child wait failed: {error}"),
        }
        assert!(!still_owned(&identity));
        cleanup_born_start(&intent, birth).unwrap();
        clear_start(&paths, &intent).unwrap();
        assert!(!startup_recovery_pending(&paths));
        assert!(!name.exists());
    }

    #[test]
    fn failed_birth_write_prevents_native_exec_and_malformed_pending_degrades() {
        let directory = tempfile::tempdir().unwrap();
        let readonly = directory.path().join("readonly");
        fs::write(&readonly, []).unwrap();
        let file = File::open(&readonly).unwrap();
        let fd = file.as_raw_fd();
        let marker = directory.path().join("must-not-execute");
        let mut command = Command::new("/usr/bin/touch");
        command.arg(&marker);
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                write_start_birth(fd, &[3; 32])
            });
        }
        assert!(command.spawn().is_err());
        assert!(!marker.exists());
        let paths = UtmPaths::new(directory.path());
        fs::create_dir(&paths.run).unwrap();
        std::os::unix::fs::symlink(directory.path().join("missing"), start_intent_path(&paths))
            .unwrap();
        assert!(startup_recovery_pending(&paths));
        assert!(recover_start(&paths).is_err());
        assert!(begin_start(&test_start_spec(), &paths, &"a".repeat(64)).is_err());
        assert!(service_spec("arbitrary-program", &paths).is_err());
    }

    #[test]
    fn operation_lock_survives_parent_death_before_birth_write() {
        use std::os::fd::{FromRawFd, OwnedFd};
        const DIRECTORY: &str = "AEGIS_UTM_TEST_BIRTH_DIRECTORY";
        const CONTROL: &str = "AEGIS_UTM_TEST_BIRTH_CONTROL_FD";
        if let Ok(directory) = std::env::var(DIRECTORY) {
            // The selected test re-executes itself only as a disposable launcher.
            // A control pipe pauses its real fork child before the production
            // birth write, so the original test can kill this launcher.
            let paths = UtmPaths::new(Path::new(&directory));
            let _lock = operation_lock(&paths).unwrap();
            let (intent, file) = begin_start(&test_start_spec(), &paths, &"b".repeat(64)).unwrap();
            let ready =
                crate::storage::private_file(&Path::new(&directory).join("ready.bin"), true)
                    .unwrap();
            let ready_fd = ready.as_raw_fd();
            let birth_fd = file.as_raw_fd();
            let control: i32 = std::env::var(CONTROL).unwrap().parse().unwrap();
            assert_eq!(
                unsafe { libc::fcntl(control, libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
            let token: [u8; 32] = hex::decode(&intent.token).unwrap().try_into().unwrap();
            let mut command = Command::new("/bin/sleep");
            command
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                command.pre_exec(move || {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    write_start_birth(ready_fd, &token)?;
                    let mut byte = 0u8;
                    loop {
                        let n = libc::read(control, (&mut byte as *mut u8).cast(), 1);
                        if n == 1 {
                            break;
                        }
                        if n < 0
                            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                        {
                            continue;
                        }
                        return Err(std::io::Error::from_raw_os_error(libc::EPIPE));
                    }
                    write_start_birth(birth_fd, &token)
                });
            }
            let mut child = command.spawn().unwrap();
            let birth = read_start_birth(&paths, &intent).unwrap().unwrap();
            cleanup_born_start(&intent, birth).unwrap();
            child.wait().unwrap();
            return;
        }
        let directory = tempfile::Builder::new()
            .prefix("aegis-utm-birth-")
            .tempdir()
            .unwrap();
        let paths = UtmPaths::new(directory.path());
        fs::create_dir(&paths.run).unwrap();
        let mut pipe = [0; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let input = unsafe { File::from_raw_fd(pipe[0]) };
        let mut output = unsafe { File::from_raw_fd(pipe[1]) };
        let inherited = input.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "utm::process_tests::operation_lock_survives_parent_death_before_birth_write",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(DIRECTORY, directory.path())
            .env(CONTROL, inherited.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(inherited, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        struct Launcher {
            child: std::process::Child,
            descendant: Option<OwnedFd>,
        }
        impl Drop for Launcher {
            fn drop(&mut self) {
                if let Some(fd) = &self.descendant {
                    unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            fd.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0,
                        );
                    }
                }
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
        let mut launcher = Launcher {
            child: command.spawn().unwrap(),
            descendant: None,
        };
        let started = Instant::now();
        let ready = directory.path().join("ready.bin");
        while !fs::metadata(&ready).is_ok_and(|m| m.len() == 64) {
            assert!(
                launcher.child.try_wait().unwrap().is_none(),
                "birth launcher exited early"
            );
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "birth launcher did not reach its fork barrier"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let intent: StartIntent = serde_json::from_slice(
            &read_private_control(&start_intent_path(&paths), 65536).unwrap(),
        )
        .unwrap();
        let record = read_private_control(&ready, 64).unwrap();
        assert_eq!(&record[..8], START_BIRTH_MAGIC);
        assert_eq!(hex::encode(&record[8..40]), intent.token);
        let pid = u64::from_le_bytes(record[40..48].try_into().unwrap()) as u32;
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        assert!(fd >= 0);
        launcher.descendant = Some(unsafe { OwnedFd::from_raw_fd(fd) });
        assert!(read_start_birth(&paths, &intent).unwrap().is_none());
        launcher.child.kill().unwrap();
        launcher.child.wait().unwrap();
        let locked = operation_lock(&paths)
            .expect_err("recovery entered while the unrecorded fork child was still alive");
        assert!(locked
            .to_string()
            .contains("another UTM lifecycle operation"));
        output.write_all(b"1").unwrap();
        let started = Instant::now();
        let _recovery_lock = loop {
            if let Ok(lock) = operation_lock(&paths) {
                break lock;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "fork child did not release the lifecycle lock at exec"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        let birth = read_start_birth(&paths, &intent).unwrap().unwrap();
        assert_eq!(birth.pid, pid);
        cleanup_born_start(&intent, birth).unwrap();
        clear_start(&paths, &intent).unwrap();
        assert!(!startup_recovery_pending(&paths));
    }

    #[test]
    fn updater_wake_requires_owned_caught_unblocked_handler() {
        use std::os::fd::AsRawFd;
        fn byte(reader: &mut impl Read) -> u8 {
            let started = Instant::now();
            let mut byte = [0u8];
            loop {
                match reader.read(&mut byte) {
                    Ok(1) => return byte[0],
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    other => panic!("test signal response unavailable: {other:?}"),
                }
                assert!(started.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        for caught in [false, true] {
            let script = if caught {
                "trap 'printf W' USR1; printf R; while :; do read -r line || :; done"
            } else {
                "printf R; while :; do read -r line || :; done"
            };
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = command.spawn().unwrap();
            let identity = process_identity("updater-wake-test", child.id()).unwrap();
            struct Cleanup(OwnedProcess);
            impl Drop for Cleanup {
                fn drop(&mut self) {
                    let _ = stop_owned(&self.0);
                }
            }
            let _cleanup = Cleanup(identity.clone());
            let mut stdout = child.stdout.take().unwrap();
            let flags = unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
            assert_eq!(byte(&mut stdout), b'R');
            let mut forged = identity.clone();
            forged.start_time += 1;
            assert!(wake_owned_updater(&forged).is_err());
            assert!(still_owned(&identity));
            let outcome = wake_owned_updater(&identity).unwrap();
            if caught {
                assert_eq!(outcome, UpdaterWake::Requested);
                assert_eq!(byte(&mut stdout), b'W');
            } else {
                assert_eq!(outcome, UpdaterWake::Busy);
            }
            assert!(
                still_owned(&identity),
                "wake attempt killed the default-handler child"
            );
            let status = fs::read_to_string(format!("/proc/{}/status", identity.pid)).unwrap();
            assert!(
                !status.lines().any(|line| line.starts_with("State:")
                    && line.split_whitespace().nth(1) == Some("T")),
                "wake attempt left its target stopped"
            );
            stop_owned(&identity).unwrap();
            let _ = child.wait();
        }
    }

    #[test]
    fn failed_journal_write_withdraws_the_unpublished_service() {
        let root = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(root.path());
        fs::create_dir_all(&paths.run).unwrap();
        // A directory at the atomic replacement target forces a real journal
        // write failure without depending on free disk space or test UID.
        fs::create_dir(journal(&paths)).unwrap();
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
        let identity = process_identity("unpublished-test-service", child.id()).unwrap();
        struct Cleanup(OwnedProcess);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = stop_owned(&self.0);
            }
        }
        let _cleanup = Cleanup(identity.clone());
        let owned = [identity.clone()];
        assert!(crate::storage::atomic_json(&journal(&paths), &owned).is_err());
        // The malformed journal remains an explicit recovery error, but it
        // cannot prevent termination of the process absent from that journal.
        assert!(rollback_started_processes(&paths, &owned).is_err());
        assert!(!still_owned(&identity));
        let _ = child.wait();
    }

    #[test]
    fn squid_mime_support_rejects_missing_linked_writable_or_oversized_inputs() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("mime.conf");
        let uid = unsafe { libc::geteuid() };
        assert!(verify_squid_mime_file(&file, uid).is_err());
        fs::write(&file, b"bounded native support data\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        verify_squid_mime_file(&file, uid).unwrap();
        assert!(verify_squid_mime_file(&file, uid.wrapping_add(1)).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(verify_squid_mime_file(&file, uid).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let link = root.path().join("alias.conf");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(verify_squid_mime_file(&link, uid).is_err());
        assert!(verify_squid_mime_file(root.path(), uid).is_err());
        OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(MAX_SQUID_MIME_BYTES + 1)
            .unwrap();
        assert!(verify_squid_mime_file(&file, uid).is_err());
        fs::write(&file, b"").unwrap();
        assert!(verify_squid_mime_file(&file, uid).is_err());
    }

    #[test]
    fn log_rotation_uses_the_native_signal_independently_of_async_storage() {
        for release in ["6.13", "7.6"] {
            for flags in [
                "'--enable-async-io=8' '--with-openssl'",
                "'--disable-async-io'",
                "'--enable-async-io=no'",
                "'--with-openssl'",
            ] {
                let metadata =
                    format!("Squid Cache: Version {release}\nconfigure options: {flags}");
                assert_eq!(squid_rotation_signal(&metadata).unwrap(), libc::SIGUSR1);
            }
        }
        for metadata in [
            "Squid Cache: Version 8.0\nconfigure options: '--enable-async-io=8'",
            "Squid Cache: Version 6.130\nconfigure options: '--enable-async-io=8'",
            "unrecognized Squid Cache: Version 6.13\nconfigure options: '--with-openssl'",
            "Squid Cache: Version 6.13\nconfigure options: ",
            "Squid Cache: Version 6.13\nSquid Cache: Version 7.6\nconfigure options: '--with-openssl'",
            "Squid Cache: Version 6.13\nconfigure options: '--with-openssl'\nconfigure options: '--enable-async-io=8'",
        ] {
            assert!(squid_rotation_signal(metadata).is_err(), "{metadata}");
        }
    }

    #[test]
    fn log_rotation_accepts_the_exact_native_openssl_banner() {
        let native = include_str!("../tests/native-metadata/squid-6.13-san1-version.txt");
        assert_eq!(squid_rotation_signal(native).unwrap(), libc::SIGUSR1);
        assert_eq!(
            squid_rotation_signal(&native.replacen("Version 6.13", "Version 7.6", 1)).unwrap(),
            libc::SIGUSR1
        );
        for metadata in [
            native.replacen("Version 6.13", "Version 6.130", 1),
            native.replacen("This binary uses OpenSSL ", "unrecognized OpenSSL ", 1),
            native.replacen("OpenSSL 3.5.9 29 Sep 2026", "OpenSSL ", 1),
            native.replacen("OpenSSL 3.5.9 29 Sep 2026", "OpenSSL 3.5.9\tmetadata", 1),
            format!("{native}\nSquid Cache: Version 6.13\n"),
            format!("{native}\nconfigure options: '--with-openssl'\n"),
            format!("{native}\nunrecognized configure options: '--with-openssl'\n"),
            "Squid Cache: Version 6.13\nThis binary uses OpenSSL 3.5.9. configure options: ".into(),
        ] {
            assert!(squid_rotation_signal(&metadata).is_err(), "{metadata}");
        }
    }

    #[test]
    fn rotation_dispatch_reaches_the_owned_child_without_sending_quit() {
        use std::io::BufRead;
        use std::os::fd::AsRawFd;
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "trap 'printf \"ROTATED\\n\"' USR1; trap 'printf \"WRONG_SIGNAL\\n\"; exit 7' QUIT; printf 'READY\\n'; while :; do read -r line || :; done",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        struct Cleanup(std::process::Child);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                // The direct child remains unreaped until this guard waits;
                // its PID cannot be reused while this test owns the child.
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Cleanup(command.spawn().unwrap());
        let stdout = child.0.stdout.take().unwrap();
        let flags = unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let mut output = std::io::BufReader::new(stdout);
        let read_event = |reader: &mut std::io::BufReader<std::process::ChildStdout>| {
            let started = Instant::now();
            let mut line = String::new();
            loop {
                match reader.read_line(&mut line) {
                    Ok(0) => panic!("rotation child exited before its event"),
                    Ok(_) if line.ends_with('\n') => return line,
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("cannot read rotation child event: {error}"),
                }
                assert!(started.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        assert_eq!(read_event(&mut output), "READY\n");
        let identity = process_identity("rotation-regression-child", child.0.id()).unwrap();
        let signal = squid_rotation_signal(
            "Squid Cache: Version 6.13\nconfigure options: '--enable-async-io=8' '--with-openssl'",
        )
        .unwrap();
        signal_owned(&identity, signal).unwrap();
        assert_eq!(read_event(&mut output), "ROTATED\n");
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(still_owned(&identity));
    }

    #[test]
    fn process_clock_accepts_native_comm_bytes_but_rejects_malformed_state() {
        let mut fields = vec!["0"; 20];
        fields[0] = "S";
        fields[3] = "42";
        fields[19] = "123";
        let raw = |fields: &[&str]| {
            let mut bytes = b"99 (native-\xff) ".to_vec();
            bytes.extend_from_slice(fields.join(" ").as_bytes());
            bytes
        };
        let clock = parse_process_clock(&raw(&fields)).unwrap();
        assert!(!clock.terminal);
        assert_eq!(clock.start_time, 123);
        assert_eq!(clock.session, 42);
        for state in ["Z", "X", "x"] {
            fields[0] = state;
            assert!(parse_process_clock(&raw(&fields)).unwrap().terminal);
        }
        fields[0] = "unknown";
        assert!(parse_process_clock(&raw(&fields)).is_err());
        assert!(parse_process_clock(b"99 (truncated) S").is_err());
        assert_eq!(
            effective_process_uid(b"Name:\topaque-\xff\nUid:\t12\t34\t56\t78\n").unwrap(),
            34
        );
        for malformed in [
            b"Name:\tmissing\n".as_slice(),
            b"Uid: 1 2 3\n",
            b"Uid: 1 2 3 4 5\n",
            b"Uid: 1 2 3 4\nUid: 1 2 3 4\n",
            b"Uid: 1 +2 3 4\n",
            b"Uid: 1 4294967296 3 4\n",
            b"Uid: 1 \xff 3 4\n",
        ] {
            assert!(effective_process_uid(malformed).is_err());
        }
    }

    #[test]
    fn identity_acquisition_accepts_opaque_comm_and_retries_a_real_exec() {
        use std::io::BufRead;
        use std::os::fd::AsRawFd;
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "printf 'opaque-\\377' > /proc/self/comm; printf 'READY\\n'; read -r gate; exec sleep 30",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        struct Cleanup(std::process::Child);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                // This direct child remains unreaped, so its PID cannot be
                // recycled before the test's own cleanup completes.
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Cleanup(command.spawn().unwrap());
        let stdout = child.0.stdout.take().unwrap();
        let flags = unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let mut output = std::io::BufReader::new(stdout);
        let mut line = String::new();
        let started = Instant::now();
        loop {
            match output.read_line(&mut line) {
                Ok(0) => panic!("regression child exited before readiness"),
                Ok(_) if line.ends_with('\n') => break,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("regression readiness read failed: {error}"),
            }
            assert!(started.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(line, "READY\n");
        let pid = child.0.id();
        for field in ["stat", "status"] {
            let bytes =
                read_regular(Path::new(&format!("/proc/{pid}/{field}")), 64 * 1024).unwrap();
            assert!(bytes.contains(&0xff));
            assert!(std::str::from_utf8(&bytes).is_err());
        }
        let mut crossed_exec = false;
        let acquired = read_stable_process_identity(|| {
            let snapshot = process_identity_sample("exec-regression-child", pid)?;
            if !crossed_exec {
                crossed_exec = true;
                child.0.stdin.as_mut().unwrap().write_all(b"EXEC\n")?;
                let started = Instant::now();
                loop {
                    if fs::read_link(format!("/proc/{pid}/exe"))? != snapshot.executable {
                        break;
                    }
                    ensure!(
                        started.elapsed() < Duration::from_secs(2),
                        "regression child did not exec before its deadline"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            Ok(snapshot)
        })
        .unwrap();
        assert!(crossed_exec);
        assert_eq!(acquired.executable, fs::canonicalize("/bin/sleep").unwrap());
        assert_eq!(
            acquired.arguments_sha256,
            crate::storage::digest(b"sleep\x0030\x00")
        );
        assert_eq!(
            acquired,
            process_identity("exec-regression-child", pid).unwrap()
        );
        assert!(still_owned(&acquired));
    }

    #[test]
    fn shutdown_reaps_helpers_after_the_supervisor_has_exited() {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "sleep 30 & printf '%s\\n' \"$!\"; wait"])
            .stdout(Stdio::piped());
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut supervisor = command.spawn().unwrap();
        let identity = process_identity("isolated-test-child", supervisor.id()).unwrap();
        struct Cleanup(OwnedProcess);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = stop_owned(&self.0);
            }
        }
        let _cleanup = Cleanup(identity.clone());
        use std::io::BufRead;
        let helper_pid = std::io::BufReader::new(supervisor.stdout.take().unwrap())
            .lines()
            .next()
            .unwrap()
            .unwrap()
            .parse::<u32>()
            .unwrap();
        let start = Instant::now();
        let helper = loop {
            if let Ok(helper) = process_identity("isolated-test-helper", helper_pid) {
                if helper.executable != identity.executable {
                    break helper;
                }
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(identity.session, helper.session);
        assert_eq!(identity.network_namespace, helper.network_namespace);
        let clock = process_clock(helper_pid).unwrap();
        let unreadable = resolve_session_child(
            &identity,
            helper_pid,
            clock,
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
        );
        assert!(unreadable.is_err());
        assert!(still_owned(&helper));
        let mut wrong_scope = helper.clone();
        wrong_scope.uid = helper.uid.saturating_add(1);
        assert!(resolve_session_child(&identity, helper_pid, clock, Ok(wrong_scope)).is_err());
        supervisor.kill().unwrap();
        supervisor.wait().unwrap();
        assert!(still_owned(&helper));
        stop_owned(&identity).unwrap();
        assert!(!still_owned(&helper));
    }
}

/// Fetch and verify official ClamAV databases as the scanner account. The
/// caller should run this bounded operation as a background job; initial
/// database downloads can exceed a normal management request deadline.
pub fn update_signatures(c: &UtmConfig, p: &UtmPaths) -> Result<Value> {
    crate::maintenance::require_appliance()?;
    validate(c)?;
    prepare_paths(p)?;
    let guard = crate::storage::private_file(&p.data.join("signature-update.guard"), false)?;
    guard
        .try_lock_exclusive()
        .context("another AEGIS signature update is active")?;
    if journal(p).exists() {
        let owned: Vec<OwnedProcess> =
            serde_json::from_slice(&read_regular(&journal(p), 64 * 1024)?)?;
        if owned.len() > 5 {
            bail!("invalid UTM process journal");
        }
        if let Some(updater) = owned.iter().find(|process| process.name == "freshclam") {
            if updater.uid != SCANNER_UID || updater.executable != binary("freshclam")? {
                bail!("invalid owned signature updater identity");
            }
            if still_owned(updater) {
                let wake = wake_owned_updater(updater)?;
                let receipt = json!({
                    "state": if wake == UpdaterWake::Requested { "requested" } else { "busy" },
                    "completed": false,
                    "updated": false,
                    "requested": wake == UpdaterWake::Requested,
                    "requested_at": crate::runtime::now(),
                    "dispatch": "owned_freshclam_daemon",
                    "reason": if wake == UpdaterWake::Requested {
                        "The owned updater accepted a wake request; download completion has not been observed"
                    } else {
                        "The owned updater is not accepting wake requests; its scheduled update continues"
                    },
                    "signatures": signature_status(c, p),
                });
                crate::storage::atomic_json(&p.run.join("signature-update.json"), &receipt)?;
                return Ok(receipt);
            }
        }
    }
    let compiled = compile(c, p)?;
    // Suppress freshclam's unauthenticated socket notification and reload only
    // a clamd process whose boot/start/executable identity is owned by AEGIS.
    let update_config = compiled
        .freshclam
        .lines()
        .filter(|line| !line.starts_with("NotifyClamd "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let config = p.run.join("freshclam-update.conf");
    write_config(&config, update_config.as_bytes(), 0o644)?;
    run_native_identity(
        &binary("freshclam")?,
        &[
            format!("--config-file={}", config_path(&config)?),
            "--stdout".into(),
        ],
        120,
        Some(SCANNER_UID),
    )?;
    let mut databases = Vec::new();
    for name in [
        "main.cvd",
        "main.cld",
        "daily.cvd",
        "daily.cld",
        "bytecode.cvd",
        "bytecode.cld",
    ] {
        let path = p.data.join("signatures").join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file()
                    || meta.file_type().is_symlink()
                    || meta.len() == 0
                    || meta.len() > 1024 * 1024 * 1024
                {
                    bail!("invalid native signature database");
                }
                databases.push(json!({"name":name,"bytes":meta.len()}));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    if !databases
        .iter()
        .any(|v| v["name"] == "daily.cvd" || v["name"] == "daily.cld")
    {
        bail!("signature update did not leave a daily database");
    }
    let mut reload_requested = false;
    if journal(p).exists() {
        let processes: Vec<OwnedProcess> =
            serde_json::from_slice(&read_regular(&journal(p), 64 * 1024)?)?;
        if let Some(clamd) = processes.iter().find(|p| p.name == "clamd") {
            signal_owned(clamd, libc::SIGUSR2)?;
            reload_requested = true;
        }
    }
    let receipt = json!({"state":"completed","completed":true,"updated":true,"updated_at":crate::runtime::now(),"databases":databases,"reload_requested":reload_requested,"verification":"native freshclam update check; signed downloads are verified and clamd separately verifies loaded databases","clean_verdict_cache":"versioned metadata only; every mandatory object is freshly scanned"});
    crate::storage::atomic_json(&p.run.join("signature-update.json"), &receipt)?;
    Ok(receipt)
}

/// Header observation is explicitly on-disk metadata, not a claim that the
/// running engine has loaded or independently verified that generation.
pub fn signature_status(c: &UtmConfig, p: &UtmPaths) -> Value {
    for name in ["daily.cld", "daily.cvd"] {
        let path = p.data.join("signatures").join(name);
        let observed = (|| -> Result<Value> {
            let mut options = OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
            let mut file = options.open(&path)?;
            let meta = file.metadata()?;
            if !meta.is_file() || meta.len() < 512 || meta.len() > 1024 * 1024 * 1024 {
                bail!("invalid database file");
            }
            let mut header = [0u8; 512];
            file.read_exact(&mut header)?;
            let text = std::str::from_utf8(&header)?.trim_matches(['\0', ' ', '\n', '\r']);
            let fields = text.split(':').collect::<Vec<_>>();
            if fields.len() < 9 || fields[0] != "ClamAV-VDB" {
                bail!("invalid database header");
            }
            let generation = fields[2].parse::<u64>()?;
            let timestamp = fields[8].parse::<u64>()?;
            let now = crate::runtime::now();
            let state = if timestamp > now.saturating_add(300) {
                "future_timestamp"
            } else if now.saturating_sub(timestamp)
                > u64::from(c.antivirus.signature_max_age_hours) * 3600
            {
                "stale"
            } else {
                "fresh_on_disk"
            };
            Ok(
                json!({"available":true,"database":name,"bytes":meta.len(),"on_disk_generation":generation,"on_disk_timestamp":timestamp,"age_seconds":now.saturating_sub(timestamp),"state":state,"loaded_engine_generation_observed":false}),
            )
        })();
        match observed {
            Ok(value) => return value,
            Err(error) => {
                if path.exists() {
                    return json!({"available":false,"database":name,"reason":error.to_string()});
                }
            }
        }
    }
    json!({"available":false,"reason":"No daily antivirus database is present"})
}

#[cfg(all(test, unix))]
mod lifecycle_lock_contention_regressions {
    use super::*;

    #[test]
    fn containment_lock_waits_briefly_without_ever_bypassing_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(dir.path());
        fs::create_dir(&paths.run).unwrap();
        let owned = operation_lock(&paths).unwrap();
        // The safety-critical stop/apply lock remains fail-fast; even a
        // containment refresh must fail if its lock is still genuinely held.
        assert!(operation_lock(&paths).unwrap_err().to_string()
            .contains("another UTM lifecycle operation is active"));
        assert!(operation_lock_with_grace(&paths, Duration::from_millis(30))
            .unwrap_err().to_string()
            .contains("another UTM lifecycle operation is active"));

        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            // The descriptor remains alive until the controller explicitly
            // releases it; a second File cannot borrow its exclusive lock.
            release_receiver.recv().unwrap();
            drop(owned);
        });
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            release_sender.send(()).unwrap();
        });
        let next = operation_lock_with_grace(&paths, Duration::from_millis(500))
            .expect("a temporarily contended UTM lifecycle lock must become available");
        releaser.join().unwrap();
        owner.join().unwrap();
        // The winning request still owns the lock exclusively and must release
        // it on drop, with no inode replacement or stale descriptor retention.
        assert!(operation_lock(&paths).is_err());
        drop(next);
        operation_lock(&paths).unwrap();
    }

    #[test]
    fn a_symlinked_lock_is_rejected_without_a_retry_or_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(dir.path());
        fs::create_dir(&paths.run).unwrap();
        let destination = dir.path().join("untrusted-file");
        fs::write(&destination, b"must stay unchanged").unwrap();
        std::os::unix::fs::symlink(&destination, paths.run.join("operation.lock")).unwrap();
        assert!(operation_lock_with_grace(&paths, Duration::from_millis(100)).is_err());
        assert_eq!(fs::read(destination).unwrap(), b"must stay unchanged");
    }
}
