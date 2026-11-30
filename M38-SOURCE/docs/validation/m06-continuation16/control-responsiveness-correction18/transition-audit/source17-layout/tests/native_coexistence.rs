//! One bounded native cross-sensor response in a disposable appliance namespace.
//! All evidence is produced by real packets and the authenticated ICAP scanner.
//! Diagnostic HTTP markers are never installed into a production rule pack.
use aegis::{
    content_scan,
    control::{self, Operation},
    extensions, geo,
    policy::{Interface, Policy},
    qos, runtime, storage,
    utm::{self, UtmPaths},
};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ROUTER: &str = "192.168.50.1";
const SUSPECT: &str = "192.168.50.100";
const CONTROL: &str = "192.168.50.101";
const ORIGIN: &str = "192.0.2.2";
const GEO_DENIED: &str = "192.0.2.44";
const TLS_PORT: u16 = 18443;
const HTTP_PORT: u16 = 18080;
const PROXY_PORT: u16 = 13128;
const ACTION_SECONDS: u64 = 20;
const ALERT_SID: u64 = 9900601;
const IPS_SID: u64 = 9900602;
const CLEAN: &[u8] = b"AEGIS harmless coexistence download.\n";
const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const SOCKET: &str = "/run/aegis-control/control.sock";
const STATE: &str = "/var/lib/aegis/controller";

fn native(binary: &str, args: &[&str]) -> Result<Vec<u8>> {
    utm::run_native(
        Path::new(binary),
        &args.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
        20,
    )
}
fn ip(args: &[&str]) -> Result<Vec<u8>> {
    native("/usr/sbin/ip", args)
}
fn path(p: &Path) -> &str {
    p.to_str().expect("diagnostic paths are ASCII")
}
fn wall_millis() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
fn hash_file(p: &Path) -> Result<String> {
    let mut file = fs::File::open(p)?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}
fn owner(p: &Path, uid: u32) -> Result<()> {
    let name = std::ffi::CString::new(p.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe { libc::chown(name.as_ptr(), uid, uid) } == 0,
        "cannot assign native scanner ownership: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

/// Checks happen before mounts, links, rules, files or services are changed.
fn guard() -> Result<String> {
    ensure!(
        std::env::var("AEGIS_NATIVE_GUEST").as_deref() == Ok("1")
            && std::env::var("AEGIS_NATIVE_COEXISTENCE").as_deref() == Ok("1"),
        "explicit dedicated-guest coexistence acknowledgement required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(unsafe { libc::geteuid() } == 0, "guest root required");
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "the initial appliance network namespace is forbidden"
    );
    let expected = std::env::var("AEGIS_EXPECTED_CONTROLLER_SHA256")?;
    ensure!(
        geo::valid_digest(&expected),
        "exact controller digest required"
    );
    ensure!(
        hash_file(Path::new("/usr/bin/aegis"))? == expected,
        "shipped controller does not match the frozen qualification input"
    );
    let links: Vec<Value> = serde_json::from_slice(&ip(&["-j", "-d", "link", "show"])?)?;
    ensure!(
        links.iter().any(|v| v["ifname"] == "lo"),
        "missing loopback"
    );
    for link in &links {
        let name = link["ifname"].as_str().context("link name missing")?;
        let kind = match name {
            "lo" => None,
            "tunl0" => Some("ipip"),
            "sit0" => Some("sit"),
            "gre0" => Some("gre"),
            "gretap0" => Some("gretap"),
            "erspan0" => Some("erspan"),
            "ip6tnl0" => Some("ip6tnl"),
            "ip6gre0" => Some("ip6gre"),
            _ => bail!("unexpected child-namespace interface {name}"),
        };
        ensure!(
            !link["flags"]
                .as_array()
                .is_some_and(|v| v.iter().any(|f| f == "UP"))
                && !link["ifalias"].as_str().is_some_and(|v| !v.is_empty())
                && link.get("master").is_none()
                && kind.map_or(link["link_type"] == "loopback", |k| link["linkinfo"]
                    ["info_kind"]
                    == k),
            "configured or foreign child-namespace link {name}"
        );
    }
    let addresses: Vec<Value> = serde_json::from_slice(&ip(&["-j", "address", "show"])?)?;
    ensure!(
        addresses
            .iter()
            .all(|v| v["addr_info"].as_array().is_some_and(|a| a.is_empty())),
        "the child namespace already has addresses"
    );
    for family in ["-4", "-6"] {
        let routes: Vec<Value> =
            serde_json::from_slice(&ip(&[family, "-j", "route", "show", "table", "all"])?)?;
        ensure!(routes.is_empty(), "the child namespace already has routes");
    }
    let tables: Value =
        serde_json::from_slice(&native("/usr/sbin/nft", &["--json", "list", "tables"])?)?;
    ensure!(
        tables["nftables"]
            .as_array()
            .is_some_and(|v| v.iter().all(|r| r.get("table").is_none())),
        "the child namespace already has firewall tables"
    );
    Ok(expected)
}

fn isolate(work: &Path) -> Result<()> {
    ensure!(
        unsafe { libc::unshare(libc::CLONE_NEWNS) } == 0,
        "cannot create a private guest mount namespace: {}",
        std::io::Error::last_os_error()
    );
    let slash = std::ffi::CString::new("/")?;
    ensure!(
        unsafe {
            libc::mount(
                std::ptr::null(),
                slash.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        } == 0,
        "cannot privatize diagnostic guest mounts"
    );
    // The actual actuator and ICAP CLI use fixed appliance paths. Bind only
    // fresh private directories over them, preserving all initial-guest state.
    for (name, destination) in [("state", "/var/lib/aegis"), ("run", "/run")] {
        let source = work.join(name);
        fs::create_dir(&source)?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
        let from = std::ffi::CString::new(source.as_os_str().as_encoded_bytes())?;
        let to = std::ffi::CString::new(destination)?;
        ensure!(
            unsafe {
                libc::mount(
                    from.as_ptr(),
                    to.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            } == 0,
            "cannot isolate fixed appliance runtime directory {destination}"
        );
    }
    ensure!(
        fs::read_link("/proc/self/ns/mnt")? != fs::read_link("/proc/1/ns/mnt")?,
        "diagnostic mount isolation was lost"
    );
    Ok(())
}

struct Process {
    name: String,
    child: Child,
    log: PathBuf,
}
struct Fixture {
    work: PathBuf,
    namespaces: Vec<String>,
    processes: Vec<Process>,
    actuator: Option<usize>,
    passed: bool,
}
impl Fixture {
    fn spawn(
        &mut self,
        name: &str,
        binary: &str,
        args: &[&str],
        cwd: Option<&Path>,
    ) -> Result<usize> {
        let log = self.work.join(format!("{name}.log"));
        let output = storage::private_file(&log, true)?;
        let mut command = Command::new(binary);
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            // OpenSSL's HTTP server reads stdin; keep the pipe open throughout
            // its lifetime instead of allowing /dev/null to close a TLS stream.
            .stdin(Stdio::piped())
            .stdout(output.try_clone()?)
            .stderr(output);
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let zero = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().with_context(|| format!("start {name}"))?;
        self.processes.push(Process {
            name: name.into(),
            child,
            log,
        });
        Ok(self.processes.len() - 1)
    }
    fn alive(&mut self, index: usize) -> Result<()> {
        let p = &mut self.processes[index];
        ensure!(
            p.child.try_wait()?.is_none(),
            "{} exited before its required observation",
            p.name
        );
        Ok(())
    }
    fn stop(&mut self, index: usize) {
        let p = &mut self.processes[index];
        let _ = p.child.kill();
        let _ = p.child.wait();
    }
    fn diagnostics(&self) {
        for p in &self.processes {
            if let Ok(text) = tail(&p.log, 16384) {
                eprintln!("COEXISTENCE_LOG {} {}", p.name, text);
            }
        }
        for (binary, args) in [
            ("/usr/sbin/ip", vec!["-j", "-d", "address", "show"]),
            ("/usr/sbin/nft", vec!["--json", "list", "ruleset"]),
            (
                "/usr/sbin/tc",
                vec!["-s", "-j", "class", "show", "dev", "wan0"],
            ),
        ] {
            match native(binary, &args) {
                Ok(v) => eprintln!(
                    "COEXISTENCE_NATIVE {binary} {}",
                    String::from_utf8_lossy(&v)
                ),
                Err(e) => eprintln!("COEXISTENCE_NATIVE_ERROR {e:#}"),
            }
        }
        if let Ok(state) =
            storage::read_bounded(&Path::new(STATE).join("state.json"), storage::MAX_STATE)
        {
            if let Ok(v) = serde_json::from_slice::<Value>(&state) {
                eprintln!(
                    "COEXISTENCE_STATE {}",
                    json!({"evidence":v["evidence"],"proposals":v["proposals"],"active_actions":v["active_actions"],"adaptive_memory":v["adaptive_memory"]})
                );
            }
        }
        for log in [
            PathBuf::from("/run/aegis-utm/proxy/cache.log"),
            self.work.join("sensor/eve.json"),
            Path::new(STATE).join("audit.jsonl"),
        ] {
            if let Ok(text) = tail(&log, 16384) {
                eprintln!("COEXISTENCE_DETAIL {} {text}", log.display());
            }
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if !self.passed {
            self.diagnostics();
        }
        // Stop the actual scheduler before withdrawing its native services.
        if let Some(index) = self.actuator {
            self.stop(index);
        }
        if let Err(e) = utm::stop(&UtmPaths::appliance()) {
            eprintln!("COEXISTENCE_UTM_CLEANUP {e:#}");
        }
        let _ = qos::apply(
            Path::new(STATE),
            &qos::QosConfig::default(),
            &["wan0".into(), "lan0".into()],
        );
        let _ = aegis::advanced::stop_owned(Path::new("/var/lib/aegis/advanced"));
        for index in (0..self.processes.len()).rev() {
            self.stop(index);
        }
        for name in &self.namespaces {
            let _ = ip(&["netns", "delete", name]);
        }
    }
}
fn tail(file: &Path, limit: usize) -> Result<String> {
    let metadata = fs::symlink_metadata(file)?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "diagnostic log is not regular"
    );
    let mut file = fs::File::open(file)?;
    file.seek(SeekFrom::Start(metadata.len().saturating_sub(limit as u64)))?;
    let mut bytes = Vec::new();
    file.take(limit as u64).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn topology(f: &mut Fixture) -> Result<()> {
    ip(&["link", "set", "lo", "up"])?;
    ip(&["link", "add", "lan0", "type", "bridge"])?;
    ip(&["address", "add", "192.168.50.1/24", "dev", "lan0"])?;
    ip(&["link", "set", "lan0", "up"])?;
    for (namespace, port, address) in [("coex-a", "ca0", SUSPECT), ("coex-b", "cb0", CONTROL)] {
        ip(&["netns", "add", namespace])?;
        f.namespaces.push(namespace.into());
        ip(&[
            "link", "add", port, "type", "veth", "peer", "name", "client0", "netns", namespace,
        ])?;
        ip(&["link", "set", port, "master", "lan0"])?;
        ip(&["link", "set", port, "up"])?;
        ip(&["-n", namespace, "link", "set", "lo", "up"])?;
        ip(&["-n", namespace, "link", "set", "client0", "up"])?;
        ip(&[
            "-n",
            namespace,
            "address",
            "add",
            &format!("{address}/24"),
            "dev",
            "client0",
        ])?;
        ip(&["-n", namespace, "route", "add", "default", "via", ROUTER])?;
    }
    ip(&["netns", "add", "coex-origin"])?;
    f.namespaces.push("coex-origin".into());
    ip(&[
        "link",
        "add",
        "wan0",
        "type",
        "veth",
        "peer",
        "name",
        "remote0",
        "netns",
        "coex-origin",
    ])?;
    ip(&["address", "add", "192.0.2.1/24", "dev", "wan0"])?;
    ip(&["link", "set", "wan0", "up"])?;
    ip(&["-n", "coex-origin", "link", "set", "lo", "up"])?;
    ip(&["-n", "coex-origin", "link", "set", "remote0", "up"])?;
    for address in ["192.0.2.2/24", "192.0.2.44/32"] {
        ip(&[
            "-n",
            "coex-origin",
            "address",
            "add",
            address,
            "dev",
            "remote0",
        ])?;
    }
    ip(&[
        "-n",
        "coex-origin",
        "route",
        "add",
        "192.168.50.0/24",
        "via",
        "192.0.2.1",
    ])?;
    fs::write("/proc/sys/net/ipv4/ip_forward", "1\n")?;
    Ok(())
}

fn certificates(work: &Path, state: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
    utm::generate_ca(&extensions::utm_authority(state), 30)?;
    let authority = UtmPaths::new(&work.join("origin-authority"));
    utm::generate_ca(&authority, 30)?;
    let key = work.join("origin.key");
    let cert = work.join("origin.pem");
    let csr = work.join("origin.csr");
    let extensions = work.join("origin.cnf");
    fs::write(&extensions, format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{ORIGIN},IP:{GEO_DENIED}\n"))?;
    native(
        "/usr/bin/openssl",
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=AEGIS harmless coexistence origin",
            "-keyout",
            path(&key),
            "-out",
            path(&csr),
        ],
    )?;
    native(
        "/usr/bin/openssl",
        &[
            "x509",
            "-req",
            "-in",
            path(&csr),
            "-CA",
            path(&authority.ca_cert()),
            "-CAkey",
            path(&authority.ca_key()),
            "-set_serial",
            "601",
            "-days",
            "2",
            "-sha256",
            "-extfile",
            path(&extensions),
            "-out",
            path(&cert),
        ],
    )?;
    Ok((cert, key, authority.ca_cert()))
}

fn queues() -> qos::QosConfig {
    qos::QosConfig {
        enabled: true,
        links: vec![qos::QosLink {
            interface: "wan0".into(),
            direction: qos::Direction::Egress,
            bandwidth_kbit: 100_000,
            default_class: 2,
            classes: [2, 42]
                .into_iter()
                .map(|id| qos::QosClass {
                    id,
                    parent: None,
                    rate_kbit: 25_000,
                    ceil_kbit: 100_000,
                    priority: if id == 42 { 1 } else { 4 },
                    burst_bytes: 65536,
                    quantum: 1514,
                    fq_codel: Default::default(),
                    tx_queue: None,
                })
                .collect(),
        }],
        rules: vec![qos::QosRule {
            id: "proxy-origin".into(),
            enabled: true,
            interface: "wan0".into(),
            direction: qos::Direction::Egress,
            family: qos::Family::Ipv4,
            source: String::new(),
            destination: format!("{ORIGIN}/32"),
            protocol: qos::Protocol::Tcp,
            source_port: None,
            destination_port: Some(TLS_PORT),
            dscp_match: None,
            class_id: 42,
            set_dscp: None,
            set_priority: None,
            save_connection_mark: false,
        }],
        vlan_priority_maps: vec![],
    }
}
fn policy(state: &Path, origin_ca: &Path) -> Result<Policy> {
    let mut p = Policy::example();
    p.interfaces = vec![
        Interface {
            name: "lan0".into(),
            zone: "lan".into(),
            addresses: vec!["192.168.50.1/24".into()],
            dhcp_client: false,
        },
        Interface {
            name: "wan0".into(),
            zone: "wan".into(),
            addresses: vec!["192.0.2.1/24".into()],
            dhcp_client: false,
        },
    ];
    p.nat.clear();
    p.dhcp.clear();
    p.dns.enabled = false;
    p.dns.client_enabled = Some(false);
    p.ai.mode = "defend".into();
    p.ai.max_active_actions = 1;
    p.ai.max_duration_seconds = ACTION_SECONDS;
    p.ai.evidence_max_age_seconds = 120;
    p.ai.min_severity = 7;
    p.ai.required_evidence_count = 2;
    p.adaptive.cross_sensor_containment = true;
    p.adaptive.minimum_content_objects = 3;
    p.ips.enabled = true;
    p.ips.fail_open = false;
    p.ips.queue_num = 106;
    p.utm.enabled = true;
    p.utm.proxy.listen_address = ROUTER.into();
    p.utm.proxy.port = PROXY_PORT;
    p.utm.proxy.allowed_networks = vec!["192.168.50.0/24".into()];
    p.utm.proxy.connect_ports = vec![TLS_PORT];
    p.utm.proxy.enforce_proxy = false;
    p.utm.proxy.tls.enabled = true;
    p.utm.proxy.tls.upstream_ca_certificates_pem = vec![fs::read_to_string(origin_ca)?];
    p.utm.redis.enabled = true;
    p.utm.antivirus.automatic_updates = true;
    p.utm.antivirus.max_object_bytes = 16384;
    p.utm.antivirus.max_expanded_bytes = 65536;
    p.qos = queues();
    let number = u32::from(GEO_DENIED.parse::<std::net::Ipv4Addr>()?);
    let database = geo::import_csv(
        state,
        format!("\"{number}\",\"{number}\",\"ZZ\",\"Diagnostic Blocked Country\"\n").as_bytes(),
        Some(geo::GeoFamily::Ipv4),
    )?;
    p.geo = geo::GeoConfig {
        enabled: true,
        database_sha256: Some(database.sha256),
        ipv6_database_sha256: None,
        blocked_countries: vec!["ZZ".into()],
        unknown_action: geo::UnknownAction::Allow,
        scopes: vec![geo::GeoScope {
            id: "origin-egress".into(),
            enabled: true,
            chain: geo::GeoChain::Output,
            direction: geo::GeoDirection::Outbound,
            interfaces: vec!["wan0".into()],
        }],
    };
    p.validate().map_err(anyhow::Error::msg)?;
    Ok(p)
}

fn record_geo_output() -> Result<()> {
    let bytes = native(
        "/usr/sbin/nft",
        &["--json", "list", "chain", "inet", "aegis_geo", "output"],
    )?;
    ensure!(
        bytes.len() <= 16 * 1024,
        "coexistence Geo output readback exceeds diagnostic bound"
    );
    let observed: Value = serde_json::from_slice(&bytes)?;
    println!(
        "NATIVE_COEXISTENCE_GEO_OUTPUT {}",
        serde_json::to_string(&observed)?
    );
    Ok(())
}
fn counter(table: &str, comment: &str) -> Result<u64> {
    let v: Value = serde_json::from_slice(&native(
        "/usr/sbin/nft",
        &["--json", "list", "table", "inet", table],
    )?)?;
    let mut found = false;
    let mut total = 0;
    for item in v["nftables"]
        .as_array()
        .context("native rule inventory missing")?
    {
        let rule = &item["rule"];
        if rule["comment"] == comment {
            for expression in rule["expr"]
                .as_array()
                .context("native expressions missing")?
            {
                if let Some(packets) = expression["counter"]["packets"].as_u64() {
                    found = true;
                    total += packets;
                }
            }
        }
    }
    ensure!(found, "native counter {table}:{comment} missing");
    Ok(total)
}
fn queue_bytes() -> Result<u64> {
    let v: Vec<Value> = serde_json::from_slice(&native(
        "/usr/sbin/tc",
        &["-s", "-j", "class", "show", "dev", "wan0"],
    )?)?;
    let c = v
        .iter()
        .find(|v| v["classid"] == "ae61:2a" || v["handle"] == "ae61:2a")
        .context("native proxy HTB class42 missing")?;
    c["bytes"]
        .as_u64()
        .or_else(|| c["stats"]["bytes"].as_u64())
        .context("native HTB class byte count missing")
}
fn sensor_events(work: &Path) -> Result<Vec<Value>> {
    let bytes = storage::read_bounded(&work.join("sensor/eve.json"), 1024 * 1024)?;
    bytes
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).map_err(Into::into))
        .collect()
}

struct Reply {
    code: Option<i32>,
    status: u16,
    connect_status: u16,
    body: Vec<u8>,
    error: String,
}
fn request(
    work: &Path,
    namespace: &str,
    address: &str,
    route: &str,
    proxy: bool,
    direct_tls: bool,
    ca: &Path,
) -> Result<Reply> {
    let token = hex::encode(rand::random::<[u8; 8]>());
    let body = work.join(format!("curl-{token}.body"));
    let out = work.join(format!("curl-{token}.stdout"));
    let err = work.join(format!("curl-{token}.stderr"));
    let url = if proxy || direct_tls {
        format!("https://{address}:{TLS_PORT}/{route}")
    } else {
        format!("http://{address}:{HTTP_PORT}/{route}")
    };
    let mut command = Command::new("/usr/sbin/ip");
    command.args([
        "netns",
        "exec",
        namespace,
        "/usr/bin/curl",
        "--silent",
        "--show-error",
        "--http1.1",
        "--connect-timeout",
        "2",
        "--max-time",
        "3",
        "--max-filesize",
        "131072",
        "--output",
        path(&body),
        "--write-out",
        "%{http_code} %{http_connect}",
    ]);
    if proxy {
        command.args([
            "--noproxy",
            "",
            "--proxy",
            &format!("http://{ROUTER}:{PROXY_PORT}"),
            "--cacert",
            path(ca),
        ]);
    } else {
        command.args(["--noproxy", "*"]);
        if direct_tls {
            command.args(["--cacert", path(ca)]);
        }
    }
    command
        .arg(url)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(storage::private_file(&out, true)?)
        .stderr(storage::private_file(&err, true)?);
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(7);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("bounded curl child did not exit");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let raw = storage::read_bounded(&out, 128)?;
    let statuses = std::str::from_utf8(&raw)?
        .split_whitespace()
        .map(str::parse::<u16>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(statuses.len() == 2, "curl HTTP/CONNECT status pair missing");
    let bytes = if body.exists() {
        storage::read_bounded(&body, 131072)?
    } else {
        Vec::new()
    };
    Ok(Reply {
        code: status.code(),
        status: statuses[0],
        connect_status: statuses[1],
        body: bytes,
        error: String::from_utf8_lossy(&storage::read_bounded(&err, 8192)?).into_owned(),
    })
}
fn pending_proxy_acl(reply: &Reply) -> bool {
    // CONNECT denial precedes the origin HTTP response, so curl reports its
    // explicit proxy status separately. After a successful CONNECT, require
    // Squid's own access-denied error identifier; a broker/scanner403 is not
    // an acceptable reload-transient outcome.
    (reply.code == Some(56)
        && reply.status == 0
        && reply.connect_status == 403
        && reply.body.is_empty())
        || (reply.code == Some(0)
            && reply.status == 403
            && reply.connect_status == 200
            && reply
                .body
                .windows(b"ERR_ACCESS_DENIED".len())
                .any(|v| v == b"ERR_ACCESS_DENIED"))
}
#[test]
fn proxy_recovery_wait_does_not_accept_scanner_or_unrelated_transport_failures() {
    let mut reply = Reply {
        code: Some(56),
        status: 0,
        connect_status: 403,
        body: vec![],
        error: String::new(),
    };
    assert!(pending_proxy_acl(&reply));
    reply.connect_status = 200;
    assert!(!pending_proxy_acl(&reply));
    reply.code = Some(0);
    reply.status = 403;
    reply.body = b"AEGIS blocked this response because complete content inspection did not permit delivery. scanner unavailable".to_vec();
    assert!(!pending_proxy_acl(&reply));
    reply.body = b"<body id=ERR_ACCESS_DENIED>Access Denied.</body>".to_vec();
    assert!(pending_proxy_acl(&reply));
    reply.status = 200;
    assert!(!pending_proxy_acl(&reply));
}
fn clean(reply: &Reply) -> Result<()> {
    ensure!(
        reply.code == Some(0) && reply.status == 200 && reply.body == CLEAN,
        "clean control failed: process={:?} HTTP={} body={} error={}",
        reply.code,
        reply.status,
        String::from_utf8_lossy(&reply.body),
        reply.error
    );
    Ok(())
}
fn denied(reply: &Reply) -> Result<()> {
    ensure!(
        matches!(reply.code, Some(0 | 28 | 52 | 56))
            && (reply.status == 0 || reply.status >= 400)
            && reply.body != CLEAN,
        "negative packet outcome invalid: process={:?} HTTP={} error={}",
        reply.code,
        reply.status,
        reply.error
    );
    Ok(())
}
async fn snapshot(credential: &str) -> Result<runtime::Snapshot> {
    let response = control::Client {
        socket: SOCKET.into(),
        expected_uid: 0,
    }
    .request(control::ControlRequest {
        version: control::PROTOCOL_VERSION,
        credential: credential.into(),
        client_ip: "127.0.0.1".parse()?,
        operation: Operation::Snapshot,
        body: json!({}),
    })
    .await?;
    ensure!(response.status == 200, "actual actuator snapshot rejected");
    Ok(serde_json::from_value(response.body)?)
}
async fn wait_snapshot(
    credential: &str,
    seconds: u64,
    label: &str,
    predicate: impl Fn(&runtime::Snapshot) -> bool,
) -> Result<runtime::Snapshot> {
    let until = Instant::now() + Duration::from_secs(seconds);
    loop {
        let s = tokio::time::timeout(Duration::from_secs(3), snapshot(credential)).await??;
        if predicate(&s) {
            return Ok(s);
        }
        ensure!(Instant::now() < until, "deadline waiting for {label}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[test]
#[ignore = "exact final controller, complete signed CVDs, real Suricata and isolated disposable appliance namespace required"]
fn guest_adaptive_utm_geo_qos_ips_coexistence() -> Result<()> {
    let controller_digest = guard()?;
    let work = PathBuf::from(format!("/tmp/aegis-coexistence-{}", std::process::id()));
    ensure!(!work.exists(), "fresh diagnostic directory required");
    fs::create_dir(&work)?;
    fs::set_permissions(&work, fs::Permissions::from_mode(0o755))?;
    isolate(&work)?;
    let mut f = Fixture {
        work: work.clone(),
        namespaces: vec![],
        processes: vec![],
        actuator: None,
        passed: false,
    };
    topology(&mut f)?;
    let state = Path::new(STATE);
    storage::private_dir(state)?;
    let (cert, key, origin_ca) = certificates(&work, state)?;
    let p = policy(state, &origin_ca)?;
    storage::atomic_json(&state.join("policy.json"), &p)?;
    runtime::initialize(state)?;
    let credential = runtime::read_token(state)?;
    let paths = UtmPaths::appliance();
    utm::prepare_paths(&paths)?;
    let supplied = PathBuf::from(std::env::var("AEGIS_UTM_SIGNATURES")?);
    ensure!(
        supplied.is_absolute(),
        "absolute signed diagnostic signature input required"
    );
    let mut signatures = Vec::new();
    for name in ["daily.cvd", "main.cvd", "bytecode.cvd"] {
        let from = supplied.join(name);
        let metadata = fs::symlink_metadata(&from)?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 256 * 1024 * 1024,
            "invalid signed diagnostic CVD"
        );
        let digest = hash_file(&from)?;
        let to = paths.data.join("signatures").join(name);
        fs::copy(&from, &to)?;
        owner(&to, utm::SCANNER_UID)?;
        ensure!(hash_file(&to)? == digest, "CVD copy changed frozen input");
        signatures.push(json!({"name":name,"bytes":metadata.len(),"sha256":digest}));
    }
    let www = work.join("www");
    fs::create_dir(&www)?;
    for name in ["clean", "aegis-coexistence-alert", "aegis-coexistence-drop"] {
        fs::write(www.join(name), CLEAN)?;
    }
    fs::write(www.join("eicar"), EICAR)?;
    let mut origins = Vec::new();
    for (name, address) in [("origin", ORIGIN), ("geographic-origin", GEO_DENIED)] {
        origins.push(f.spawn(
            name,
            "/usr/sbin/ip",
            &[
                "netns",
                "exec",
                "coex-origin",
                "/usr/bin/openssl",
                "s_server",
                "-quiet",
                "-WWW",
                "-accept",
                &format!("{address}:{TLS_PORT}"),
                "-cert",
                path(&cert),
                "-key",
                path(&key),
            ],
            Some(&www),
        )?);
    }
    f.spawn(
        "http",
        "/usr/sbin/ip",
        &[
            "netns",
            "exec",
            "coex-origin",
            "/bin/busybox",
            "httpd",
            "-f",
            "-p",
            &HTTP_PORT.to_string(),
            "-h",
            path(&www),
        ],
        None,
    )?;
    let mut origin_ready = false;
    for _ in 0..4 {
        if clean(&request(
            &work, "coex-a", ORIGIN, "clean", false, true, &origin_ca,
        )?)
        .is_ok()
        {
            origin_ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    ensure!(
        origin_ready,
        "independent strict TLS origin control never became ready"
    );
    clean(&request(
        &work, "coex-b", GEO_DENIED, "clean", false, true, &origin_ca,
    )?)?;
    println!(
        "PASS two independent clients and both TLS origin SANs before product policy activation"
    );

    let sensor_dir = work.join("sensor");
    fs::create_dir(&sensor_dir)?;
    let rules = work.join("coexistence.rules");
    fs::write(&rules, format!("# Diagnostic-only harmless HTTP paths; no production rule installation.\nalert http any any -> any any (msg:\"AEGIS COEXISTENCE harmless alert\"; flow:established,to_server; http.uri; content:\"/aegis-coexistence-alert\"; priority:1; threshold:type limit,track by_src,count 1,seconds 120; sid:{ALERT_SID}; rev:1;)\ndrop http any any -> any any (msg:\"AEGIS COEXISTENCE harmless IPS drop\"; flow:established,to_server; http.uri; content:\"/aegis-coexistence-drop\"; priority:3; sid:{IPS_SID}; rev:1;)\n"))?;
    let sensor_config = work.join("suricata.yaml");
    let yaml = include_str!("../appliance/validation/suricata.yaml")
        .replace(
            "default-log-dir: /var/log/suricata",
            &format!("default-log-dir: {}", sensor_dir.display()),
        )
        .replace(
            "default-rule-path: /tests",
            &format!("default-rule-path: {}", work.display()),
        )
        .replace("  - selftest.rules", "  - coexistence.rules");
    fs::write(
        &sensor_config,
        format!("{yaml}\nunix-command:\n  enabled: no\n"),
    )?;
    native(
        "/usr/bin/suricata",
        &[
            "-T",
            "-c",
            path(&sensor_config),
            "-S",
            path(&rules),
            "-l",
            path(&sensor_dir),
        ],
    )?;
    let sensor = f.spawn(
        "suricata",
        "/usr/bin/suricata",
        &[
            "-c",
            path(&sensor_config),
            "-S",
            path(&rules),
            "-l",
            path(&sensor_dir),
            "-q",
            "106",
        ],
        None,
    )?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        f.alive(sensor)?;
        if fs::read_to_string("/proc/net/netfilter/nfnetlink_queue").is_ok_and(|v| {
            v.lines().filter(|l| !l.trim().is_empty()).count() == 1
                && v.split_whitespace().next() == Some("106")
        }) {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "actual Suricata NFQUEUE listener never became ready"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let eve = sensor_dir.join("eve.json");
    let actuator = f.spawn(
        "actuator",
        "/usr/bin/aegis",
        &[
            "actuator",
            "--apply",
            "--state-dir",
            STATE,
            "--socket",
            SOCKET,
            "--nft-binary",
            "/usr/sbin/nft",
            "--eve-file",
            path(&eve),
        ],
        None,
    )?;
    f.actuator = Some(actuator);
    let process_id = f.processes[actuator].child.id();
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    executor.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            f.alive(actuator)?;
            if control::actuator_ready(Path::new(SOCKET), process_id).await.is_ok() { break; }
            ensure!(Instant::now() < deadline, "live actuator/native cold-load readiness exceeded diagnostic bound");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let initial = snapshot(&credential).await?;
        ensure!(initial.evidence.is_empty() && initial.active_actions.is_empty() && initial.providers.is_empty(), "coexistence requires a fresh native evidence history and no provider");
        let inspection_ca = paths.ca_cert();
        let before_queues = queue_bytes()?;
        clean(&request(&work, "coex-a", ORIGIN, "clean", true, false, &inspection_ca)?)?;
        clean(&request(&work, "coex-b", ORIGIN, "clean", true, false, &inspection_ca)?)?;
        clean(&request(&work, "coex-b", ORIGIN, "clean", true, false, &inspection_ca)?)?;
        ensure!(content_scan::evidence_tail(&paths, 64)?.iter().any(|e| e["src_ip"] == CONTROL && e["dst_ip"] == ORIGIN && e["verdict"]["verdict"] == "clean" && e["verdict"]["cache_hit"] == true), "actual control-client fresh scan/Redis metadata hit absent");
        ensure!(queue_bytes()? > before_queues && counter("aegis_qos", "qos:proxy-origin")? > 0, "actual proxy traffic did not traverse HTB and classifier");
        record_geo_output()?;
        // One IPv4 database uses the unsuffixed compiler comment.
        let geo_before = counter("aegis_geo", "geo:origin-egress:blocked")?;
        denied(&request(&work, "coex-b", GEO_DENIED, "clean", true, false, &inspection_ca)?)?;
        ensure!(counter("aegis_geo", "geo:origin-egress:blocked")? > geo_before, "Geo country denial had no actual packet counter");
        clean(&request(&work, "coex-b", ORIGIN, "clean", false, false, &inspection_ca)?)?;
        denied(&request(&work, "coex-b", ORIGIN, "aegis-coexistence-drop", false, false, &inspection_ca)?)?;
        ensure!(sensor_events(&work)?.iter().any(|e| e["src_ip"] == CONTROL && e["alert"]["signature_id"] == IPS_SID && e["alert"]["action"] == "blocked"), "actual Suricata IPS drop event absent");
        println!("PASS simultaneous TLS/ClamAV/Redis, Geo output packet denial, HTB/FQ-CoDel classification and routed Suricata IPS controls");

        let malware = request(&work, "coex-a", ORIGIN, "eicar", true, false, &inspection_ca)?;
        ensure!(malware.code == Some(0) && malware.status >= 400 && !malware.body.windows(16).any(|v| v == &EICAR[..16]) && !malware.body.windows(EICAR.len()).any(|v| v == EICAR), "EICAR was not withheld by the real proxy/scanner");
        let av_only = wait_snapshot(&credential, 8, "actual scanner evidence ingestion", |s| s.evidence.iter().any(|e| e.source == "clamav" && e.src_ip == SUSPECT)).await?;
        ensure!(av_only.active_actions.is_empty(), "one content observation manufactured corroboration");
        let av = av_only.evidence.iter().find(|e| e.source == "clamav" && e.src_ip == SUSPECT).unwrap();
        let scan_rows = content_scan::evidence_tail(&paths, 64)?;
        let scan_event = scan_rows.iter().find(|e| e["src_ip"] == SUSPECT && e["dst_ip"] == ORIGIN && e["verdict"]["verdict"] == "malware" && e["malicious_bytes_released"] == false).context("authenticated real malware scan record absent")?;
        let scan_id = av.id.clone();
        let decoded_scan = aegis::adaptive::content_evidence(std::slice::from_ref(scan_event), runtime::now());
        ensure!(decoded_scan.len() == 1 && decoded_scan[0].id == scan_id, "actuator evidence is not derived from the observed native scan record");
        let class_before_action = queue_bytes()?;
        let classifier_before_action = counter("aegis_qos", "qos:proxy-origin")?;
        let triggered = Instant::now();
        // A valid fast response may interrupt the very HTTP transaction that
        // produced the alert. Earlier positive controls establish reachability;
        // the original allowed EVE record and subsequent action/counters prove
        // the trigger. Do not require its full response to outrun containment.
        let trigger_reply = request(&work, "coex-a", ORIGIN, "aegis-coexistence-alert", false, false, &inspection_ca)?;
        ensure!((trigger_reply.code == Some(0) && trigger_reply.status == 200 && trigger_reply.body == CLEAN)
            || (matches!(trigger_reply.code, Some(28 | 52 | 56)) && matches!(trigger_reply.status, 0 | 200)),
            "trigger returned an unrelated failure: process={:?} HTTP={} error={}", trigger_reply.code, trigger_reply.status, trigger_reply.error);
        let active = wait_snapshot(&credential, 12, "production cross-sensor adaptive action", |s| !s.active_actions.is_empty()).await?;
        let decision_millis = triggered.elapsed().as_millis();
        ensure!(queue_bytes()? >= class_before_action && counter("aegis_qos", "qos:proxy-origin")? >= classifier_before_action, "the hot adaptive transition reset existing native queue counters");
        ensure!(active.active_actions.len() == 1, "adaptive response exceeded one-action budget");
        let action = &active.active_actions[0];
        ensure!(action.proposal.id.starts_with("adaptive-") && action.proposal.action == "block_host" && action.proposal.target == SUSPECT && action.proposal.zone == "lan" && action.proposal.duration_seconds == ACTION_SECONDS && action.expires_at == action.created_at + ACTION_SECONDS, "automatic action identity, scope or duration differs from expected bounded response");
        ensure!(action.proposal.evidence_ids.len() == 2 && action.proposal.evidence_ids.contains(&scan_id), "adaptive response did not bind exact actual scan evidence");
        let cited = active.evidence.iter().filter(|e| action.proposal.evidence_ids.contains(&e.id)).collect::<Vec<_>>();
        ensure!(cited.iter().all(|e| e.src_ip == SUSPECT) && cited.iter().any(|e| e.source == "suricata" && e.summary.contains(&format!("signature {ALERT_SID}:"))) && cited.iter().any(|e| e.source == "clamav"), "adaptive action did not cite the two independent native sensors");
        let wire_event = sensor_events(&work)?.into_iter().find(|e| e["src_ip"] == SUSPECT && e["dest_ip"] == ORIGIN && e["alert"]["signature_id"] == ALERT_SID).context("actual alert packet/EVE event missing")?;
        ensure!(wire_event["alert"]["action"] == "allowed", "diagnostic alert was itself a drop");
        let native_eve = storage::read_bounded(&eve, 1024 * 1024)?;
        let source_ids = native_eve.split(|b| *b == b'\n').filter(|line| !line.is_empty()).map(aegis::telemetry::parse_eve).collect::<Result<Vec<_>>>()?;
        ensure!(cited.iter().filter(|e| e.source == "suricata").all(|e| source_ids.iter().flatten().any(|raw| raw.id == e.id && raw.src_ip == SUSPECT)), "actuator packet evidence does not match actual Suricata EVE bytes");
        ensure!(active.proposals.iter().any(|record| record.proposal.id == action.proposal.id && record.status == "active" && record.provider_id.is_none()), "action did not pass the production local proposal broker");
        let set: Value = serde_json::from_slice(&native("/usr/sbin/nft", &["--json", "list", "set", "inet", "aegis", "ai_block_host_lan_4"])?)?;
        fs::write(work.join("active-native-set.json"), serde_json::to_vec_pretty(&set)?)?;
        let set_text = serde_json::to_string(&set)?;
        ensure!(set_text.contains(SUSPECT) && set_text.contains("timeout") && !set_text.contains(CONTROL), "native timed set broadened or omitted the suspect target");
        let routing_before = counter("aegis", "autonomous:containment")?;
        let proxy_before = counter("aegis", "autonomous:proxy-containment")?;
        denied(&request(&work, "coex-a", ORIGIN, "clean", false, false, &inspection_ca)?)?;
        denied(&request(&work, "coex-a", ORIGIN, "clean", true, false, &inspection_ca)?)?;
        ensure!(counter("aegis", "autonomous:containment")? > routing_before && counter("aegis", "autonomous:proxy-containment")? > proxy_before, "actual routed/proxy attempts did not reach adaptive packet enforcement");
        let class_active = queue_bytes()?;
        clean(&request(&work, "coex-b", ORIGIN, "clean", true, false, &inspection_ca)?)?;
        clean(&request(&work, "coex-b", ORIGIN, "clean", false, false, &inspection_ca)?)?;
        let geo_active = counter("aegis_geo", "geo:origin-egress:blocked")?;
        denied(&request(&work, "coex-b", GEO_DENIED, "clean", true, false, &inspection_ca)?)?;
        ensure!(counter("aegis_geo", "geo:origin-egress:blocked")? > geo_active && queue_bytes()? > class_active, "adaptive action replaced Geo or bypassed the actual queue");
        ensure!(qos::healthy(&p.qos, &extensions::interfaces(&p))?, "adaptive transition damaged native queue ownership");
        f.alive(sensor)?;
        for index in &origins { f.alive(*index)?; }
        ensure!(runtime::now() < action.expires_at, "coexistence controls did not finish while containment was active");
        let live_status = utm::status(&p.utm, &paths, true);
        for name in ["squid", "clamd", "freshclam", "icap", "redis"] {
            ensure!(live_status["services"].as_array().is_some_and(|v| v.iter().any(|s| s["service"] == name && s["owned_running"] == true)), "coexistence lost live native {name}");
        }
        println!("PASS actual Suricata+ClamAV evidence -> adaptive decision -> scoped kernel/proxy packet denial; benign client, Geo and queues remain active");
        let action_id = action.proposal.id.clone();
        let expired = wait_snapshot(&credential, ACTION_SECONDS + 8, "real wall-clock action expiry", |s| s.active_actions.is_empty() && s.proposals.iter().any(|r| r.proposal.id == action_id && r.status == "expired")).await?;
        ensure!(runtime::now() >= action.expires_at && expired.policy == p, "expiry changed policy or used a synthetic clock");
        let expired_table: Value = serde_json::from_slice(&native("/usr/sbin/nft", &["--json", "list", "table", "inet", "aegis"])?)?;
        ensure!(expired_table["nftables"].as_array().is_some_and(|items| items.iter().all(|v| v["set"]["name"] != "ai_block_host_lan_4")), "expired native containment set remains installed");
        let kernel_expiry_observed_at = wall_millis()?;
        fs::write(work.join("expired-native-table.json"), serde_json::to_vec_pretty(&expired_table)?)?;
        clean(&request(&work, "coex-a", ORIGIN, "clean", false, false, &inspection_ca)?)?;
        let routed_recovered_at = wall_millis()?;
        let scans_before_recovery = content_scan::evidence_tail(&paths, 64)?;
        // The broker removes the authoritative snapshot before signaling the
        // owned Squid process. Its asynchronous SIGHUP may briefly retain the
        // previous restrictive ACL; require observed restoration within 8s.
        let restored_by = Instant::now() + Duration::from_secs(8);
        loop {
            let reply = request(&work, "coex-a", ORIGIN, "clean", true, false, &inspection_ca)?;
            if clean(&reply).is_ok() { break; }
            ensure!(pending_proxy_acl(&reply) && Instant::now() < restored_by,
                "expired proxy containment did not reconcile: process={:?} HTTP={} CONNECT={} error={}", reply.code, reply.status, reply.connect_status, reply.error);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let proxy_recovered_at = wall_millis()?;
        let recovered_scan = content_scan::evidence_tail(&paths, 64)?.into_iter().find(|row| row["src_ip"] == SUSPECT
            && row["dst_ip"] == ORIGIN && row["verdict"]["verdict"] == "clean"
            && row["timestamp"].as_u64().is_some_and(|at| at >= action.expires_at)
            && row["verdict"]["object_sha256"] == storage::digest(CLEAN)
            && row["verdict"]["cache_hit"] == true
            && !scans_before_recovery.contains(row)).context("no new successful native scan after expiry despite a Redis metadata hit")?;
        ensure!(utm::content_containment(&paths, Some(SUSPECT.parse()?), Some(ORIGIN.parse()?), runtime::now())?.is_none(), "expired content action remains authoritative");
        ensure!(!fs::read_to_string(paths.run.join("ai-acls.conf"))?.contains(SUSPECT), "expired Squid containment was not reconciled");
        ensure!(qos::healthy(&p.qos, &extensions::interfaces(&p))?, "native queue state lost after expiry");
        ensure!(queue_bytes()? > class_active && counter("aegis_qos", "qos:proxy-origin")? >= classifier_before_action, "expiry rebuilt or bypassed the existing native queue");
        ensure!(expired.active_actions.is_empty(), "expired native observations were reapplied");
        for item in &signatures {
            ensure!(hash_file(&supplied.join(item["name"].as_str().unwrap()))? == item["sha256"].as_str().unwrap(), "original signed diagnostic input changed");
        }
        fs::write(work.join("qualification.json"), serde_json::to_vec_pretty(&json!({
            "passed":true,"controller_sha256":controller_digest,"action":action,"source_evidence":cited,"suricata_packet_event":wire_event,"native_scan_event":scan_event,
            "trigger_to_observed_action_millis":decision_millis,"trigger_reply":{"exit_code":trigger_reply.code,"http_status":trigger_reply.status,"received_bytes":trigger_reply.body.len()},"signature_inputs":signatures,
            "real_wall_clock_expiry":true,"production_reader_and_local_broker":true,"actual_routed_and_proxy_packet_denial":true,
            "recovery":{"scheduled_expiry_unix_ms":action.expires_at*1000,"kernel_set_absence_observed_unix_ms":kernel_expiry_observed_at,
                "routed_clean_observed_unix_ms":routed_recovered_at,"proxy_fresh_scan_delivery_observed_unix_ms":proxy_recovered_at,
                "kernel_observation_after_expiry_ms":kernel_expiry_observed_at.saturating_sub(action.expires_at*1000),
                "proxy_delivery_after_expiry_ms":proxy_recovered_at.saturating_sub(action.expires_at*1000),
                "actuator_running_during_expiry":true,"native_scan_record":recovered_scan},
            "benign_client_control":true,"geo_output_packets":true,"htb_fq_codel_bytes":true,
            "scope":"one IPv4 diagnostic cross-sensor incident; explicit proxy object AV and routed packet IPS are separate paths",
            "suricata_decrypted_proxy_http":false,"external_model_quality":false,"automatic_code_generation":false,"disk_persistence":false
        }))?)?;
        println!("PASS bounded action expiry: native set absent at {kernel_expiry_observed_at}ms, routed delivery at {routed_recovered_at}ms, fresh scanned proxy delivery at {proxy_recovered_at}ms; asynchronous ACL reconciliation observed separately");
        Ok::<_, anyhow::Error>(())
    })?;
    f.passed = true;
    println!(
        "NATIVE_COEXISTENCE_GATE {}",
        json!({"passed":true,"receipt":work.join("qualification.json"),"controller_sha256":controller_digest,"native_sources":["suricata","clamav"],"action":"block_host","duration_seconds":ACTION_SECONDS,"scope":"disposable private mount/network namespace; no model-quality or decrypted-Suricata claim"})
    );
    Ok(())
}
