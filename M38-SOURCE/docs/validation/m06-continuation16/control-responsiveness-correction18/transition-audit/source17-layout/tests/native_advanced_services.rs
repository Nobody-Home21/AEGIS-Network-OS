//! Explicit guest-only interoperability gates. Native network cases may not run
//! in the initial network namespace or without the dedicated appliance marker.
//! Pure wire-parser tests below perform no native/network operation.
use aegis::{
    advanced::*,
    policy::{Interface, Policy},
};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const PRODUCT_ROOT: &str = "/var/lib/aegis/advanced";
fn run(binary: &str, args: &[&str]) -> Result<Vec<u8>> {
    // Test diagnostics contain only fixture inputs. Unlike the production
    // utility runner, retain bounded stderr so packaging/protocol failures can
    // be distinguished without weakening a native assertion.
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("VTYSH_HISTFILE", "/dev/null");
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("launch bounded diagnostic {binary} {args:?}"))?;
    let mut bytes = Vec::new();
    let mut errors = Vec::new();
    let result = (|| -> Result<()> {
        let mut output = child.stdout.take().context("diagnostic stdout absent")?;
        let mut diagnostics = child.stderr.take().context("diagnostic stderr absent")?;
        for fd in [output.as_raw_fd(), diagnostics.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        fn drain(source: &mut dyn Read, bytes: &mut Vec<u8>) -> Result<()> {
            let mut buffer = [0u8; 4096];
            loop {
                match source.read(&mut buffer) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        ensure!(
                            bytes.len() + n <= 64 * 1024,
                            "diagnostic output exceeded 64KiB"
                        );
                        bytes.extend_from_slice(&buffer[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let started = Instant::now();
        loop {
            drain(&mut output, &mut bytes)?;
            drain(&mut diagnostics, &mut errors)?;
            if let Some(status) = child.try_wait()? {
                drain(&mut output, &mut bytes)?;
                drain(&mut diagnostics, &mut errors)?;
                ensure!(status.success(), "command rejected operation ({status})");
                ensure!(
                    !String::from_utf8_lossy(&errors).contains("FATAL:"),
                    "command reported fatal error"
                );
                return Ok(());
            }
            ensure!(
                started.elapsed() < Duration::from_secs(20),
                "command exceeded 20s deadline"
            );
            thread::sleep(Duration::from_millis(10));
        }
    })();
    if !matches!(child.try_wait(), Ok(Some(_))) {
        // The child created this session before exec; terminate its commands as
        // well as the leader if a diagnostic times out or exceeds its bound.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    let tail = |data: &[u8]| {
        String::from_utf8_lossy(&data[data.len().saturating_sub(8192)..]).into_owned()
    };
    if let Err(error) = result {
        bail!(
            "bounded diagnostic {binary} {args:?}: {error:#}\nstdout: {}\nstderr: {}",
            tail(&bytes),
            tail(&errors)
        );
    }
    if !errors.is_empty() {
        eprintln!("DIAGNOSTIC_STDERR {binary} {args:?}: {}", tail(&errors));
    }
    Ok(bytes)
}
fn ip(args: &[&str]) -> Result<Vec<u8>> {
    run("/usr/sbin/ip", args)
}
fn peer_ip(ns: &str, args: &[&str]) -> Result<Vec<u8>> {
    let mut a = vec!["netns", "exec", ns, "/usr/sbin/ip"];
    a.extend_from_slice(args);
    ip(&a)
}
fn enter(ns: &str) -> Result<()> {
    let f = fs::File::open(format!("/run/netns/{ns}"))?;
    ensure!(
        unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) } == 0,
        "setns: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}
fn wait_for(label: &str, seconds: u64, mut predicate: impl FnMut() -> Result<bool>) -> Result<()> {
    let start = Instant::now();
    loop {
        if predicate()? {
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(seconds) {
            bail!("deadline waiting for {label}")
        }
        thread::sleep(Duration::from_millis(250));
    }
}
fn guarded_mounts(work: &Path) -> Result<()> {
    ensure!(
        std::env::var("AEGIS_NATIVE_SERVICES_GUEST").as_deref() == Ok("1"),
        "explicit guest opt-in required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::metadata("/proc/self/ns/net")?.ino() != fs::metadata("/proc/1/ns/net")?.ino(),
        "refusing initial network namespace"
    );
    let links: Vec<Value> = serde_json::from_slice(&ip(&["-j", "link", "show"])?)?;
    let defaults = [
        "lo", "tunl0", "sit0", "gre0", "gretap0", "erspan0", "ip6tnl0", "ip6gre0",
    ];
    ensure!(
        links
            .iter()
            .all(|v| defaults.contains(&v["ifname"].as_str().unwrap_or(""))
                && !v["flags"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "UP"))),
        "guest gate requires pristine child network namespace"
    );
    ensure!(
        unsafe { libc::unshare(libc::CLONE_NEWNS) } == 0,
        "private mount namespace unavailable: {}",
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
        "cannot privatize guest mounts"
    );
    for (source, target) in [
        (work.join("product"), PathBuf::from(PRODUCT_ROOT)),
        (work.join("dhcpcd-run"), PathBuf::from("/run/dhcpcd")),
    ] {
        fs::create_dir_all(&source)?;
        fs::create_dir_all(&target)?;
        let a = std::ffi::CString::new(source.as_os_str().as_encoded_bytes())?;
        let b = std::ffi::CString::new(target.as_os_str().as_encoded_bytes())?;
        ensure!(
            unsafe {
                libc::mount(
                    a.as_ptr(),
                    b.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            } == 0,
            "cannot isolate diagnostic service state"
        );
    }
    let source = work.join("audit.jsonl");
    fs::write(&source, "")?;
    let target = Path::new("/var/lib/aegis/controller/audit.jsonl");
    fs::create_dir_all(target.parent().unwrap())?;
    if !target.exists() {
        fs::write(target, "")?;
    }
    let a = std::ffi::CString::new(source.as_os_str().as_encoded_bytes())?;
    let b = std::ffi::CString::new(target.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe {
            libc::mount(
                a.as_ptr(),
                b.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } == 0,
        "cannot isolate diagnostic audit source"
    );
    Ok(())
}
struct PeerProcess {
    child: Child,
    log: PathBuf,
}
struct Fixture {
    work: PathBuf,
    namespaces: Vec<String>,
    processes: Vec<PeerProcess>,
    passed: bool,
}
fn log_tail(path: &Path, limit: usize) -> Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_file(), "diagnostic log is not an ordinary file");
    let mut file = fs::File::open(path)?;
    file.seek(SeekFrom::Start(metadata.len().saturating_sub(limit as u64)))?;
    let mut bytes = Vec::new();
    file.take(limit as u64).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
fn product_log_diagnostics() {
    let Ok(entries) = fs::read_dir(Path::new(PRODUCT_ROOT).join("generations")) else {
        return;
    };
    let mut generations = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            entry.file_type().is_ok_and(|kind| kind.is_dir())
                && name.len() == 22
                && name.starts_with("g-")
                && name[2..].bytes().all(|b| b.is_ascii_hexdigit())
        })
        .take(16)
        .collect::<Vec<_>>();
    generations.sort_by_key(|entry| entry.metadata().ok().and_then(|m| m.modified().ok()));
    let mut remaining = 64 * 1024;
    for generation in generations.into_iter().rev().take(4) {
        let Ok(entries) = fs::read_dir(generation.path().join("logs")) else {
            continue;
        };
        for entry in entries.filter_map(|entry| entry.ok()).take(32) {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !(name.ends_with(".stdout.log") || name.ends_with(".stderr.log"))
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                || remaining == 0
            {
                continue;
            }
            if let Ok(log) = log_tail(&entry.path(), remaining.min(8000)) {
                remaining = remaining.saturating_sub(log.len());
                println!("PRODUCT_SERVICE_LOG {}\n{log}", entry.path().display());
            }
        }
    }
}
impl Fixture {
    fn spawn(
        &mut self,
        ns: Option<&str>,
        binary: &str,
        args: &[&str],
        libs: Option<&Path>,
    ) -> Result<usize> {
        let log = self.work.join(format!("peer-{}.log", self.processes.len()));
        let out = fs::File::create(&log)?;
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600))?;
        let mut command = if let Some(ns) = ns {
            let mut c = Command::new("/usr/sbin/ip");
            c.args(["netns", "exec", ns, binary]);
            c
        } else {
            Command::new(binary)
        };
        command
            .args(args)
            // OpenSSL's interactive s_server selects stdin even with -ign_eof.
            // In the exact 3.5.9 sv_body, quiet EOF reaches a zero-length
            // SSL_write and can close the accepted connection. Retain a pipe
            // in Child for these diagnostic TLS peers until explicit stop.
            .stdin(
                if binary == "/usr/bin/openssl"
                    && args
                        .first()
                        .is_some_and(|argument| matches!(*argument, "s_server" | "s_client"))
                {
                    Stdio::piped()
                } else {
                    Stdio::null()
                },
            )
            .stdout(Stdio::from(out.try_clone()?))
            .stderr(Stdio::from(out));
        if let Some(libs) = libs {
            command.env("LD_LIBRARY_PATH", libs);
        }
        if Path::new(binary)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| matches!(name, "kea-dhcp4" | "kea-dhcp6"))
        {
            let state = self.work.join("kea-state");
            fs::create_dir_all(&state)?;
            fs::set_permissions(&state, fs::Permissions::from_mode(0o750))?;
            for variable in ["KEA_PIDFILE_DIR", "KEA_LOCKFILE_DIR", "KEA_DHCP_DATA_DIR"] {
                command.env(variable, &state);
            }
        }
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        let index = self.processes.len();
        self.processes.push(PeerProcess { child, log });
        thread::sleep(Duration::from_millis(200));
        ensure!(
            self.processes[index].child.try_wait()?.is_none(),
            "fixture {binary} exited: {}",
            fs::read_to_string(&self.processes[index].log).unwrap_or_default()
        );
        Ok(index)
    }
    fn stop(&mut self, index: usize) -> Result<()> {
        let p = &mut self.processes[index];
        if p.child.try_wait()?.is_none() {
            unsafe {
                libc::kill(-(p.child.id() as i32), libc::SIGTERM);
            }
            let start = Instant::now();
            while p.child.try_wait()?.is_none() && start.elapsed() < Duration::from_secs(2) {
                thread::sleep(Duration::from_millis(25));
            }
            if p.child.try_wait()?.is_none() {
                unsafe {
                    libc::kill(-(p.child.id() as i32), libc::SIGKILL);
                }
                let _ = p.child.wait();
            }
        }
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if !self.passed {
            product_log_diagnostics();
        }
        let _ = stop_owned(Path::new(PRODUCT_ROOT));
        for i in (0..self.processes.len()).rev() {
            let _ = self.stop(i);
        }
        if !self.passed {
            for p in &self.processes {
                if let Ok(s) = log_tail(&p.log, 8000) {
                    println!("FIXTURE_LOG {}\n{}", p.log.display(), s);
                }
            }
        }
        for ns in &self.namespaces {
            let _ = ip(&["netns", "delete", ns]);
        }
    }
}
fn veth(
    name: &str,
    peer: &str,
    ns: &str,
    local4: &str,
    remote4: &str,
    local6: &str,
    remote6: &str,
) -> Result<()> {
    ip(&["link", "add", name, "type", "veth", "peer", "name", peer])?;
    ip(&["link", "set", peer, "netns", ns])?;
    ip(&["address", "add", local4, "dev", name])?;
    ip(&["-6", "address", "add", local6, "dev", name, "nodad"])?;
    ip(&["link", "set", name, "up"])?;
    peer_ip(ns, &["address", "add", remote4, "dev", peer])?;
    peer_ip(ns, &["-6", "address", "add", remote6, "dev", peer, "nodad"])?;
    peer_ip(ns, &["link", "set", peer, "up"])?;
    Ok(())
}
fn nft_input(namespace: Option<&str>, text: &str) -> Result<()> {
    let mut file = tempfile::Builder::new()
        .prefix("ae-as-nft-")
        .tempfile_in("/run")?;
    file.write_all(text.as_bytes())?;
    file.flush()?;
    let path = file
        .path()
        .to_str()
        .context("nft fixture path is not UTF-8")?;
    for check in [true, false] {
        let mut args = Vec::new();
        if let Some(ns) = namespace {
            args.extend(["netns", "exec", ns, "/usr/sbin/nft"]);
        }
        if check {
            args.push("--check");
        }
        args.extend(["--file", path]);
        run(
            if namespace.is_some() {
                "/usr/sbin/ip"
            } else {
                "/usr/sbin/nft"
            },
            &args,
        )?;
    }
    Ok(())
}
fn apply_service_firewall(c: &AdvancedConfig, p: &Policy) -> Result<()> {
    let mut p = p.clone();
    p.advanced = c.clone();
    let text = aegis::policy::compile_nft(&p, &[], 0).map_err(anyhow::Error::msg)?;
    nft_input(None, &text)
}
fn generation_for(c: &AdvancedConfig, p: &Policy) -> Result<PathBuf> {
    let s = status(c, p, Path::new(PRODUCT_ROOT), true)?;
    let digest = s["applied_fingerprint"]
        .as_str()
        .context("missing applied generation")?;
    Ok(Path::new(PRODUCT_ROOT)
        .join("generations")
        .join(format!("g-{}", &digest[..20])))
}
fn write_json(path: &Path, value: &Value) -> Result<()> {
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}
fn service_owner(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    let p = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe { libc::chown(p.as_ptr(), ROUTING_UID, ROUTING_UID) } == 0,
        "fixture chown failed"
    );
    Ok(())
}

fn peer_tls_material(f: &Fixture) -> Result<PathBuf> {
    let dir = f.work.join("nts");
    if dir.exists() {
        ensure!(
            ["ca.pem", "ca.key", "server.pem", "server.key"]
                .iter()
                .all(|name| dir.join(name).is_file()),
            "incomplete private diagnostic TLS material"
        );
        return Ok(dir);
    }
    fs::create_dir_all(&dir)?;
    let ca = dir.join("ca.pem");
    let ca_key = dir.join("ca.key");
    let key = dir.join("server.key");
    let csr = dir.join("server.csr");
    let cert = dir.join("server.pem");
    let ext = dir.join("server.ext");
    run(
        "/usr/bin/openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=AEGIS diagnostic NTS CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca.to_str().unwrap(),
        ],
    )?;
    run(
        "/usr/bin/openssl",
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=192.0.2.2",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
        ],
    )?;
    fs::write(&ext,"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:192.0.2.2\n")?;
    run(
        "/usr/bin/openssl",
        &[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
        ],
    )?;
    for path in [&key, &ca_key] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(dir)
}

fn test_nts(f: &mut Fixture, server: &str, p: &Policy) -> Result<()> {
    let dir = peer_tls_material(f)?;
    let ca = dir.join("ca.pem");
    let key = dir.join("server.key");
    let cert = dir.join("server.pem");
    let config = dir.join("server.conf");
    fs::write(&config,format!("local stratum 8\nallow 192.0.2.0/24\nbindaddress 192.0.2.2\nntsport 4460\nntsservercert {}\nntsserverkey {}\ncmdport 0\nbindcmdaddress {}\npidfile {}\n",cert.display(),key.display(),dir.join("server.sock").display(),dir.join("server.pid").display()))?;
    let peer = f.spawn(
        Some(server),
        "/usr/sbin/chronyd",
        &["-n", "-x", "-u", "root", "-f", config.to_str().unwrap()],
        None,
    )?;
    let mut c = AdvancedConfig::default();
    c.time.enabled = true;
    c.time.max_step_seconds = 0;
    c.time.servers.push(TimeServer {
        host: "192.0.2.2".into(),
        nts: true,
        use_custom_trust: true,
    });
    c.time
        .trusted_ca_certificates_pem
        .push(fs::read_to_string(&ca)?);
    apply_service_firewall(&c, p)?;
    apply(&c, p, Path::new(PRODUCT_ROOT))?;
    let generation = generation_for(&c, p)?;
    let socket = generation.join("time/state/chrony.sock");
    wait_for("NTS authenticated samples and selected source", 45, || {
        let a = run(
            "/usr/bin/chronyc",
            &["-h", socket.to_str().unwrap(), "-c", "authdata"],
        )?;
        let sources = run(
            "/usr/bin/chronyc",
            &["-h", socket.to_str().unwrap(), "-c", "sources"],
        )?;
        Ok(String::from_utf8_lossy(&a).contains("NTS")
            && String::from_utf8_lossy(&sources)
                .lines()
                .any(|line| line.contains(",*,192.0.2.2,") || line.contains("^,*,192.0.2.2,")))
    })?;
    let before = status(&c, p, Path::new(PRODUCT_ROOT), true)?;
    apply(&c, p, Path::new(PRODUCT_ROOT))?;
    let after = status(&c, p, Path::new(PRODUCT_ROOT), true)?;
    ensure!(
        before["services"] == after["services"],
        "idempotent NTS apply changed process identity"
    );
    println!("PASS NTS-KE certificate verification, authenticated NTP samples, selected source and process idempotence");
    stop_owned(Path::new(PRODUCT_ROOT))?;
    f.stop(peer)?;
    Ok(())
}

fn test_routing(f: &mut Fixture, server: &str, p: &Policy) -> Result<()> {
    let dir = f.work.join("frr");
    fs::create_dir_all(&dir)?;
    service_owner(&dir, 0o750)?;
    peer_ip(server, &["link", "add", "advertise0", "type", "dummy"])?;
    peer_ip(
        server,
        &["address", "add", "203.0.113.1/24", "dev", "advertise0"],
    )?;
    peer_ip(
        server,
        &["address", "add", "198.18.2.1/24", "dev", "advertise0"],
    )?;
    peer_ip(server, &["link", "set", "advertise0", "up"])?;
    let header = "frr defaults traditional\nhostname AEGIS_DIAGNOSTIC\nlog stdout\n";
    let zebra = dir.join("zebra.conf");
    fs::write(&zebra, header)?;
    let bgp = dir.join("bgpd.conf");
    fs::write(&bgp,format!("{header}router bgp 65002\n bgp router-id 192.0.2.2\n no bgp ebgp-requires-policy\n neighbor 192.0.2.1 remote-as 65001\n address-family ipv4 unicast\n  network 203.0.113.0/24\n exit-address-family\nexit\n"))?;
    let ospf = dir.join("ospfd.conf");
    fs::write(&ospf,format!("{header}interface pospf\n ip ospf area 0.0.0.0\nexit\ninterface advertise0\n ip ospf area 0.0.0.0\n ip ospf passive\nexit\nrouter ospf\n ospf router-id 192.0.2.2\nexit\n"))?;
    let mut peers = Vec::new();
    for (name, config) in [("zebra", zebra), ("bgpd", bgp), ("ospfd", ospf)] {
        service_owner(&config, 0o640)?;
        let binary = format!("/usr/lib/frr/{name}");
        let pid = dir.join(format!("{name}.pid"));
        let socket = dir.join("zserv.api");
        peers.push(f.spawn(
            Some(server),
            &binary,
            &[
                "-u",
                "aegis-routing",
                "-g",
                "aegis-routing",
                "-f",
                config.to_str().unwrap(),
                "-i",
                pid.to_str().unwrap(),
                "-z",
                socket.to_str().unwrap(),
                "--vty_socket",
                dir.to_str().unwrap(),
                "-P",
                "0",
            ],
            None,
        )?);
    }
    let mut c = AdvancedConfig::default();
    c.routing = DynamicRouting {
        enabled: true,
        router_id: "192.0.2.1".into(),
        local_as: 65001,
        bgp: vec![BgpPeer {
            address: "192.0.2.2".into(),
            remote_as: 65002,
            import_prefixes: vec!["203.0.113.0/24".into()],
            export_prefixes: vec!["192.168.50.0/24".into()],
            maximum_prefix: 8,
            multihop: 0,
        }],
        originate: vec!["192.168.50.0/24".into()],
        ospf: vec![
            OspfInterface {
                interface: "ospf0".into(),
                area: "0.0.0.0".into(),
                cost: 10,
                passive: false,
                ipv6: false,
            },
            OspfInterface {
                interface: "lan0".into(),
                area: "0.0.0.0".into(),
                cost: 10,
                passive: true,
                ipv6: false,
            },
        ],
    };
    apply_service_firewall(&c, p)?;
    apply(&c, p, Path::new(PRODUCT_ROOT))?;
    wait_for("bidirectional BGP route exchange", 60, || {
        Ok(
            String::from_utf8_lossy(&ip(&["route", "show", "203.0.113.0/24"])?)
                .contains("proto bgp")
                && String::from_utf8_lossy(&peer_ip(
                    server,
                    &["route", "show", "192.168.50.0/24"],
                )?)
                .contains("via 192.0.2.1"),
        )
    })?;
    wait_for("OSPF adjacency and learned route", 90, || {
        Ok(
            String::from_utf8_lossy(&ip(&["route", "show", "198.18.2.0/24"])?)
                .contains("proto ospf"),
        )
    })?;
    let generation = generation_for(&c, p)?;
    let summary = run(
        "/usr/bin/vtysh",
        &[
            "--vty_socket",
            generation.join("routing/state").to_str().unwrap(),
            "-d",
            "bgpd",
            "-c",
            "show bgp ipv4 unicast summary json",
        ],
    )?;
    let summary: Value = serde_json::from_slice(&summary)?;
    ensure!(
        summary.to_string().contains("Established"),
        "BGP session not established"
    );
    println!("PASS FRR BGP bidirectional prefix exchange and OSPF learned kernel route");
    stop_owned(Path::new(PRODUCT_ROOT))?;
    for peer in peers.into_iter().rev() {
        f.stop(peer)?;
    }
    Ok(())
}

fn dhcp_options(packet: &[u8], offset: usize) -> Result<BTreeMap<u8, Vec<u8>>> {
    let mut result = BTreeMap::new();
    let mut i = offset;
    while i < packet.len() {
        let kind = packet[i];
        i += 1;
        if kind == 255 {
            break;
        }
        if kind == 0 {
            continue;
        }
        ensure!(i < packet.len(), "truncated DHCP option");
        let n = packet[i] as usize;
        i += 1;
        ensure!(i + n <= packet.len(), "truncated DHCP value");
        result.insert(kind, packet[i..i + n].to_vec());
        i += n;
    }
    Ok(result)
}
fn dhcp4_exchange(ns: &str) -> Result<Ipv4Addr> {
    let ns = ns.to_string();
    thread::spawn(move || -> Result<Ipv4Addr> {
        enter(&ns)?;
        let socket = UdpSocket::bind("0.0.0.0:68")?;
        socket.set_broadcast(true)?;
        socket.set_read_timeout(Some(Duration::from_millis(750)))?;
        bind_device(socket.as_raw_fd(), "plan")?;
        let links: Value =
            serde_json::from_slice(&ip(&["-j", "link", "show", "dev", "plan"])?)?;
        let hardware: Vec<u8> = links[0]["address"]
            .as_str()
            .context("DHCP client interface MAC absent")?
            .split(':')
            .map(|part| u8::from_str_radix(part, 16))
            .collect::<std::result::Result<_, _>>()?;
        ensure!(hardware.len() == 6, "DHCP client MAC is not Ethernet");
        let mut request = vec![0u8; 240];
        request[0] = 1;
        request[1] = 1;
        request[2] = 6;
        request[4..8].copy_from_slice(&0x4ae61b01u32.to_be_bytes());
        request[10] = 0x80;
        request[28..34].copy_from_slice(&hardware);
        request[236..240].copy_from_slice(&[99, 130, 83, 99]);
        request.extend_from_slice(&[53, 1, 1, 55, 3, 1, 3, 6, 255]);
        request.resize(300, 0);
        let receive = |request: &[u8], expected: u8, stage: &str| -> Result<Vec<u8>> {
            let started = Instant::now();
            let mut retries = 0;
            let mut examined = 0;
            let mut next_send = Instant::now();
            let mut buffer = [0u8; 2048];
            while started.elapsed() < Duration::from_secs(12) && examined < 64 {
                if Instant::now() >= next_send && retries < 8 {
                    socket.send_to(request, "255.255.255.255:67")?;
                    retries += 1;
                    next_send = Instant::now() + Duration::from_secs(1);
                    eprintln!("DIAGNOSTIC_DHCP4 stage={stage} request_attempt={retries}");
                }
                let n = match socket.recv(&mut buffer) {
                    Ok(n) => n,
                    Err(error)
                        if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
                    Err(error) => return Err(error).with_context(|| format!("DHCP4 {stage} receive")),
                };
                examined += 1;
                if n < 240
                    || buffer[0] != 2
                    || buffer[4..8] != request[4..8]
                    || buffer[28..34] != request[28..34]
                    || buffer[236..240] != [99, 130, 83, 99]
                {
                    continue;
                }
                let options = dhcp_options(&buffer[..n], 240)?;
                ensure!(options.get(&53) != Some(&vec![6]), "DHCP4 {stage} received correlated NAK");
                if options.get(&53) == Some(&vec![expected]) {
                    return Ok(buffer[..n].to_vec());
                }
                // Retransmission may leave a duplicate offer in the socket
                // while selecting a lease. It is not a correlated ACK.
            }
            bail!("DHCP4 {stage} timed out after {}ms, {retries} requests and {examined} received packets", started.elapsed().as_millis())
        };
        let buffer = receive(&request, 2, "discover-offer")?;
        let options = dhcp_options(&buffer, 240)?;
        let address = Ipv4Addr::new(buffer[16], buffer[17], buffer[18], buffer[19]);
        let server = options.get(&54).context("offer lacks server identity")?;
        ensure!(server.len() == 4, "bad server identifier");
        request.truncate(240);
        request.extend_from_slice(&[53, 1, 3, 50, 4]);
        request.extend_from_slice(&address.octets());
        request.extend_from_slice(&[54, 4]);
        request.extend_from_slice(server);
        request.push(255);
        request.resize(300, 0);
        let buffer = receive(&request, 5, "request-ack")?;
        let ack = dhcp_options(&buffer, 240)?;
        ensure!(
            buffer[16..20] == address.octets() && ack.get(&54) == Some(server),
            "DHCP ACK changed offered address or server identity"
        );
        ensure!(
            ack.get(&3) == Some(&vec![192, 168, 50, 1]),
            "relay client router option mismatch"
        );
        Ok(address)
    })
    .join()
    .map_err(|_| anyhow::anyhow!("DHCP client thread failed"))?
}
fn bind_device(fd: i32, name: &str) -> Result<()> {
    let name = std::ffi::CString::new(name)?;
    ensure!(
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as u32,
            )
        } == 0,
        "cannot bind fixture socket device"
    );
    Ok(())
}
fn v6_option(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}
fn v6_options(packet: &[u8]) -> Result<BTreeMap<u16, Vec<u8>>> {
    let mut result = BTreeMap::new();
    let mut i = 0;
    while i < packet.len() {
        ensure!(i + 4 <= packet.len(), "truncated DHCPv6 option");
        let kind = u16::from_be_bytes([packet[i], packet[i + 1]]);
        let n = u16::from_be_bytes([packet[i + 2], packet[i + 3]]) as usize;
        i += 4;
        ensure!(i + n <= packet.len(), "truncated DHCPv6 value");
        result.insert(kind, packet[i..i + n].to_vec());
        i += n;
    }
    Ok(result)
}
fn dhcp6_exchange(ns: &str) -> Result<Ipv6Addr> {
    let ns = ns.to_string();
    thread::spawn(move || -> Result<Ipv6Addr> {
        enter(&ns)?;
        let socket = UdpSocket::bind("[::]:546")?;
        socket.set_read_timeout(Some(Duration::from_secs(8)))?;
        bind_device(socket.as_raw_fd(), "plan")?;
        let iface = std::ffi::CString::new("plan")?;
        let index = unsafe { libc::if_nametoindex(iface.as_ptr()) };
        let destination = SocketAddrV6::new("ff02::1:2".parse()?, 547, 0, index);
        let id = [0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 3];
        let mut ia = vec![0u8; 12];
        ia[..4].copy_from_slice(&77u32.to_be_bytes());
        let mut solicit = vec![1, 0xae, 0x61, 0x06];
        v6_option(&mut solicit, 1, &id);
        v6_option(&mut solicit, 3, &ia);
        v6_option(&mut solicit, 6, &23u16.to_be_bytes());
        v6_option(&mut solicit, 8, &[0, 0]);
        socket.send_to(&solicit, destination)?;
        let mut data = [0u8; 4096];
        let n = socket.recv(&mut data)?;
        ensure!(
            n > 4 && data[0] == 2 && data[1..4] == solicit[1..4],
            "expected correlated DHCPv6 advertise"
        );
        let advertised = v6_options(&data[4..n])?;
        let server = advertised
            .get(&2)
            .context("missing DHCPv6 server identity")?;
        let offered = advertised.get(&3).context("missing offered IA_NA")?;
        let mut request = vec![3, 0xae, 0x61, 0x07];
        v6_option(&mut request, 1, &id);
        v6_option(&mut request, 2, server);
        v6_option(&mut request, 3, offered);
        socket.send_to(&request, destination)?;
        let n = socket.recv(&mut data)?;
        ensure!(
            n > 4 && data[0] == 7 && data[1..4] == request[1..4],
            "expected correlated DHCPv6 reply"
        );
        let options = v6_options(&data[4..n])?;
        let ia = options.get(&3).context("missing assigned IA_NA")?;
        ensure!(ia.len() >= 12, "short IA_NA");
        let nested = v6_options(&ia[12..])?;
        let address = nested.get(&5).context("missing assigned IPv6 address")?;
        ensure!(address.len() >= 24, "short IAADDR");
        Ok(Ipv6Addr::from(<[u8; 16]>::try_from(&address[..16])?))
    })
    .join()
    .map_err(|_| anyhow::anyhow!("DHCPv6 client thread failed"))?
}

// RFC 8415 sections 16.10/18.3.6 and RFC 3646 section 3. This is a
// bounded diagnostic response checker, not a production DHCP client.
fn validate_information_reply(
    packet: &[u8],
    transaction: &[u8; 3],
    client_id: &[u8],
    expected_dns: &[Ipv6Addr],
) -> Result<()> {
    ensure!(
        packet.len() >= 4 && packet.len() <= 4096,
        "invalid information reply size"
    );
    ensure!(
        packet[0] == 7 && packet[1..4] == *transaction,
        "uncorrelated information reply"
    );
    let options = v6_options(&packet[4..])?;
    let mut unique = BTreeSet::new();
    let mut offset = 4;
    while offset < packet.len() {
        let kind = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let size = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        if matches!(kind, 1 | 2 | 13 | 23) {
            ensure!(
                unique.insert(kind),
                "duplicate information reply identity or option"
            );
        }
        offset += 4 + size;
    }
    ensure!(
        options.get(&1).map(Vec::as_slice) == Some(client_id),
        "information reply client identity differs"
    );
    ensure!(
        options.get(&2).is_some_and(|value| value.len() >= 4),
        "information reply has no server identity"
    );
    ensure!(
        ![3, 4, 25].iter().any(|kind| options.contains_key(kind)),
        "information reply unexpectedly contains an address or prefix IA"
    );
    if let Some(status) = options.get(&13) {
        ensure!(
            status.len() >= 2 && status[..2] == [0, 0],
            "information reply has non-success status"
        );
    }
    if expected_dns.is_empty() {
        ensure!(
            !options.contains_key(&23),
            "information reply unexpectedly advertises a DNS server"
        );
    } else {
        let expected: Vec<u8> = expected_dns
            .iter()
            .flat_map(|address| address.octets())
            .collect();
        ensure!(
            options.get(&23).map(Vec::as_slice) == Some(expected.as_slice()),
            "information reply DNS option differs from configured IPv6 servers"
        );
    }
    Ok(())
}

fn dhcp6_information(ns: &str, dns_servers: &[String]) -> Result<()> {
    let ns = ns.to_string();
    let expected_dns = dns_servers
        .iter()
        .map(|value| value.parse())
        .collect::<std::result::Result<Vec<Ipv6Addr>, _>>()?;
    thread::spawn(move || -> Result<()> {
        enter(&ns)?;
        let socket = UdpSocket::bind("[::]:546")?;
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        bind_device(socket.as_raw_fd(), "plan")?;
        let interface = std::ffi::CString::new("plan")?;
        let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
        ensure!(index != 0, "information client interface is absent");
        let destination = SocketAddrV6::new("ff02::1:2".parse()?, 547, 0, index);
        let transaction = rand::random::<[u8; 3]>();
        let client_id = [0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 0x19];
        // One isolated diagnostic client, with the standard initial-delay range
        // and exponentially increasing retransmission intervals. Stop after
        // four requests / twelve seconds instead of an unbounded client loop.
        thread::sleep(Duration::from_millis(u64::from(rand::random::<u16>()) % 1001));
        let started = Instant::now();
        let deadline = started + Duration::from_secs(12);
        let mut next_send = started;
        let mut interval_ms = 1000u64;
        let mut attempts = 0;
        let mut received = 0;
        while Instant::now() < deadline {
            let now = Instant::now();
            if now >= next_send && attempts < 4 {
                let mut request = vec![11];
                request.extend_from_slice(&transaction);
                v6_option(&mut request, 1, &client_id);
                v6_option(&mut request, 6, &23u16.to_be_bytes());
                let elapsed = (started.elapsed().as_millis() / 10).min(u128::from(u16::MAX)) as u16;
                v6_option(&mut request, 8, &elapsed.to_be_bytes());
                socket.send_to(&request, destination)?;
                attempts += 1;
                let jitter = 900 + u64::from(rand::random::<u16>()) % 201;
                next_send = now + Duration::from_millis(interval_ms * jitter / 1000);
                interval_ms *= 2;
            }
            // One sentinel byte makes an oversized UDP datagram fail validation
            // even when recv_from truncates its remaining payload.
            let mut packet = [0u8; 4097];
            let (size, source) = match socket.recv_from(&mut packet) {
                Ok(value) => value,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
                Err(error) => return Err(error.into()),
            };
            received += 1;
            ensure!(received <= 64, "information reply observation bound exceeded");
            if source.port() != 547 || !source.is_ipv6() || size < 4 || packet[1..4] != transaction {
                continue;
            }
            validate_information_reply(&packet[..size], &transaction, &client_id, &expected_dns)?;
            if expected_dns.is_empty() {
                println!("PASS actual stateless DHCPv6 INFORMATION-REQUEST/REPLY with DNS option absent, exact client identity, server identifier present and no IA; attempts={attempts}");
            } else {
                println!("PASS actual stateless DHCPv6 INFORMATION-REQUEST/REPLY with exact DNS option/client identity, server identifier present and no IA; attempts={attempts}");
            }
            return Ok(());
        }
        bail!("deadline waiting for correlated stateless DHCPv6 information reply after {attempts} requests")
    }).join().map_err(|_| anyhow::anyhow!("DHCPv6 information client thread failed"))?
}

#[test]
fn information_reply_validation_requires_identity_dns_and_no_address_allocation() {
    // Pure bounded wire-parser controls. This test opens no socket or namespace.
    let transaction = [0xae, 0x61, 0x19];
    let client = [0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 0x19];
    let server = [0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 0x20];
    let dns: Ipv6Addr = "2001:db8:50::1".parse().unwrap();
    let reply = |with_server: bool, dns_bytes: &[u8]| {
        let mut packet = vec![7];
        packet.extend_from_slice(&transaction);
        v6_option(&mut packet, 1, &client);
        if with_server {
            v6_option(&mut packet, 2, &server);
        }
        v6_option(&mut packet, 23, dns_bytes);
        packet
    };
    let valid = reply(true, &dns.octets());
    assert!(validate_information_reply(&valid, &transaction, &client, &[dns]).is_ok());
    let rejected = |packet: &[u8]| {
        assert!(validate_information_reply(packet, &transaction, &client, &[dns]).is_err())
    };
    let mut wrong_transaction = valid.clone();
    wrong_transaction[3] ^= 1;
    rejected(&wrong_transaction);
    let mut advertise = valid.clone();
    advertise[0] = 2;
    rejected(&advertise);
    let mut wrong_client = valid.clone();
    wrong_client[8] ^= 1;
    rejected(&wrong_client);
    rejected(&reply(false, &dns.octets()));
    rejected(&reply(true, &dns.octets()[..15]));
    rejected(&reply(
        true,
        &"2001:db8:50::2".parse::<Ipv6Addr>().unwrap().octets(),
    ));
    rejected(&valid[..valid.len() - 1]);
    let mut oversized = vec![0u8; 4097];
    oversized[..valid.len()].copy_from_slice(&valid);
    rejected(&oversized);
    for kind in [3, 4, 25] {
        let mut packet = valid.clone();
        v6_option(&mut packet, kind, &[0; 12]);
        rejected(&packet);
    }
    for (kind, value) in [
        (1, client.to_vec()),
        (2, server.to_vec()),
        (23, dns.octets().to_vec()),
        (13, vec![0, 2]),
    ] {
        let mut packet = valid.clone();
        v6_option(&mut packet, kind, &value);
        rejected(&packet);
    }
    let mut no_dns = vec![7];
    no_dns.extend_from_slice(&transaction);
    v6_option(&mut no_dns, 1, &client);
    v6_option(&mut no_dns, 2, &server);
    assert!(validate_information_reply(&no_dns, &transaction, &client, &[]).is_ok());
    assert!(validate_information_reply(&valid, &transaction, &client, &[]).is_err());
    rejected(&no_dns);
    v6_option(&mut no_dns, 23, &[]);
    assert!(validate_information_reply(&no_dns, &transaction, &client, &[]).is_err());
}

// The following observers are diagnostic-only and run in the existing isolated
// DHCP client namespace. They do not configure the client or query an upstream.
const IPV6_DEFAULT_DNS_NAME: &str = "aegis-ipv6-dns-default.home.arpa";
const IPV6_DEFAULT_DNS_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 93);

fn default_dns_query(transaction: u16) -> Vec<u8> {
    let mut query = transaction.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in IPV6_DEFAULT_DNS_NAME.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

fn validate_default_dns_response(packet: &[u8], query: &[u8]) -> Result<()> {
    // This intentionally accepts only the one local A record requested by this
    // fixture, with either its literal owner or the ordinary question pointer.
    ensure!(
        packet.len() >= 12 && packet.len() <= 512 && query.len() >= 17,
        "invalid local DNS reply size"
    );
    ensure!(
        packet[..2] == query[..2]
            && packet[2] & 0x80 != 0
            && packet[2] & 0x78 == 0
            && packet[2] & 0x02 == 0
            && packet[3] & 0x0f == 0,
        "uncorrelated, truncated or failed local DNS reply"
    );
    ensure!(
        packet[4..12] == [0, 1, 0, 1, 0, 0, 0, 0],
        "local DNS reply did not contain exactly one question and answer"
    );
    ensure!(
        packet.get(12..query.len()) == Some(&query[12..]),
        "local DNS reply question differs"
    );
    let mut cursor = query.len();
    if packet.get(cursor..cursor + 2) == Some(&[0xc0, 0x0c]) {
        cursor += 2;
    } else {
        let name = &query[12..query.len() - 4];
        ensure!(
            packet.get(cursor..cursor + name.len()) == Some(name),
            "local DNS reply owner differs"
        );
        cursor += name.len();
    }
    let record = packet
        .get(cursor..cursor + 10)
        .context("truncated local DNS answer")?;
    ensure!(
        record[..4] == [0, 1, 0, 1] && record[8..10] == [0, 4],
        "local DNS answer is not one IPv4 IN record"
    );
    cursor += 10;
    ensure!(
        packet.get(cursor..) == Some(IPV6_DEFAULT_DNS_A.octets().as_slice()),
        "local DNS answer address or final length differs"
    );
    Ok(())
}

fn query_advertised_dns(namespace: &str, server: Ipv6Addr) -> Result<()> {
    ensure!(
        server.is_unicast_link_local(),
        "advertised resolver is not link-local"
    );
    let namespace = namespace.to_owned();
    thread::spawn(move || -> Result<()> {
        enter(&namespace)?;
        let socket = UdpSocket::bind("[::]:0")?;
        bind_device(socket.as_raw_fd(), "plan")?;
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        let interface = std::ffi::CString::new("plan")?;
        let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
        ensure!(index != 0, "DNS client interface is absent");
        // Connected UDP requires every accepted response to come from this
        // observed link-local address and port, within the client link scope.
        socket.connect(SocketAddrV6::new(server, 53, 0, index))?;
        let query = default_dns_query(rand::random());
        let start = Instant::now();
        let mut next_send = start;
        let mut sent = 0;
        while start.elapsed() < Duration::from_secs(6) {
            if Instant::now() >= next_send && sent < 3 {
                socket.send(&query)?;
                sent += 1;
                next_send = Instant::now() + Duration::from_secs(2);
            }
            let mut reply = [0u8; 513];
            let count = match socket.recv(&mut reply) {
                Ok(count) => count,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
                Err(error) => return Err(error.into()),
            };
            validate_default_dns_response(&reply[..count], &query)?;
            println!("PASS actual local DNS answer over advertised resolver [{server}%plan]:53 attempts={sent} address={IPV6_DEFAULT_DNS_A}");
            return Ok(());
        }
        bail!("deadline querying the actual advertised link-local resolver")
    }).join().map_err(|_| anyhow::anyhow!("advertised DNS client thread failed"))?
}

fn advertised_recursive_dns(ra: &[u8]) -> Result<Vec<Ipv6Addr>> {
    ensure!(
        ra.len() >= 16 && ra.len() <= 4096 && ra[0] == 134 && ra[1] == 0,
        "invalid router advertisement size or type"
    );
    let mut servers = Vec::new();
    let mut offset = 16;
    while offset < ra.len() {
        ensure!(offset + 2 <= ra.len(), "truncated RA DNS option header");
        let length = usize::from(ra[offset + 1]) * 8;
        ensure!(
            length != 0 && offset + length <= ra.len(),
            "invalid RA DNS option length"
        );
        if ra[offset] == 25 {
            ensure!(
                length >= 24 && (length - 8) % 16 == 0,
                "invalid RA recursive DNS option shape"
            );
            let lifetime = u32::from_be_bytes(ra[offset + 4..offset + 8].try_into()?);
            ensure!(lifetime != 0, "RA recursive DNS server was withdrawn");
            for bytes in ra[offset + 8..offset + length].chunks_exact(16) {
                servers.push(Ipv6Addr::from(<[u8; 16]>::try_from(bytes)?));
                ensure!(
                    servers.len() <= 16,
                    "RA recursive DNS server bound exceeded"
                );
            }
        }
        offset += length;
    }
    Ok(servers)
}

fn router_advertisement_dns(
    namespace: &str,
    router: Ipv6Addr,
    expected: &[Ipv6Addr],
) -> Result<()> {
    let namespace = namespace.to_owned();
    let expected = expected.to_vec();
    thread::spawn(move || -> Result<()> {
        enter(&namespace)?;
        let (socket, index) = icmp6_socket("plan")?;
        let timeout = libc::timeval { tv_sec: 0, tv_usec: 250_000 };
        ensure!(unsafe { libc::setsockopt(socket.0, libc::SOL_SOCKET, libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(), std::mem::size_of_val(&timeout) as u32) } == 0,
            "cannot bound RA DNS observation");
        let start = Instant::now();
        let mut next_send = start;
        let mut sent = 0;
        let mut received = 0;
        while start.elapsed() < Duration::from_secs(8) {
            if Instant::now() >= next_send && sent < 4 {
                raw_send(socket.0, index, "ff02::2".parse()?, &[133, 0, 0, 0, 0, 0, 0, 0])?;
                sent += 1;
                next_send = Instant::now() + Duration::from_secs(2);
            }
            let mut packet = [0u8; 4097];
            let mut source: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            let mut source_length = std::mem::size_of_val(&source) as libc::socklen_t;
            let count = unsafe { libc::recvfrom(socket.0, packet.as_mut_ptr().cast(), packet.len(), 0,
                (&mut source as *mut libc::sockaddr_in6).cast(), &mut source_length) };
            if count < 0 {
                let error = std::io::Error::last_os_error();
                if matches!(error.kind(), std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) { continue; }
                return Err(error.into());
            }
            received += 1;
            ensure!(received <= 128, "RA DNS observation packet bound exceeded");
            let count = count as usize;
            if count == 0 || packet[0] != 134 { continue; }
            ensure!(source_length as usize == std::mem::size_of_val(&source)
                && source.sin6_family == libc::AF_INET6 as u16
                && Ipv6Addr::from(source.sin6_addr.s6_addr) == router,
                "RA DNS observation came from a different router");
            let observed = advertised_recursive_dns(&packet[..count])?;
            ensure!(observed == expected, "RA recursive DNS servers differ: observed={observed:?} expected={expected:?}");
            ensure!(packet[5] & 0xc0 == 0x40,
                    "stateless DHCPv6/RA service stopped while testing DNS selection");
            ensure!(advertised_prefixes(&packet[..count])?.iter().any(|(prefix, autonomous)|
                prefix.segments()[..4] == [0x2001, 0xdb8, 0x50, 0] && *autonomous),
                "RA DNS observation lacks the actual autonomous fixture prefix");
            println!("PASS actual source-bound RA with live stateless prefix and exact RDNSS={observed:?} solicitations={sent}");
            return Ok(());
        }
        bail!("deadline waiting for router advertisement DNS observation")
    }).join().map_err(|_| anyhow::anyhow!("RA DNS observer thread failed"))?
}

fn fixture_lan_link_local() -> Result<Ipv6Addr> {
    let mut selected = None;
    wait_for(
        "non-tentative LAN link-local address for DNS advertisement",
        10,
        || {
            let rows: Value =
                serde_json::from_slice(&ip(&["-j", "-6", "address", "show", "dev", "lan0"])?)?;
            let addresses = rows[0]["addr_info"]
                .as_array()
                .context("LAN addresses unavailable")?;
            let usable = addresses
                .iter()
                .filter(|a| {
                    a["scope"] == "link"
                        && a["tentative"] != true
                        && a["dadfailed"] != true
                        && !a["flags"].as_array().is_some_and(|flags| {
                            flags
                                .iter()
                                .any(|flag| flag == "tentative" || flag == "dadfailed")
                        })
                })
                .filter_map(|a| a["local"].as_str()?.parse::<Ipv6Addr>().ok())
                .filter(Ipv6Addr::is_unicast_link_local)
                .collect::<Vec<_>>();
            ensure!(
                usable.len() <= 1,
                "ambiguous fixture LAN link-local identity"
            );
            selected = usable.first().copied();
            Ok(selected.is_some())
        },
    )?;
    selected.context("fixture LAN link-local address is unavailable")
}

fn test_ipv6_dns_defaults(f: &mut Fixture, client: &str, base: &Policy) -> Result<()> {
    let mut p = base.clone();
    p.dhcpv4_enabled = Some(false);
    p.dhcp.clear();
    p.dhcp_reservations.clear();
    p.advanced.dhcp_relay.clear();
    ensure!(
        p.advanced.ipv6.len() == 1,
        "DNS default fixture expects one IPv6 LAN"
    );
    p.advanced.ipv6[0].mode = RaMode::Stateless;
    p.advanced.ipv6[0].dns_servers.clear();
    p.advanced.dhcpv6_enabled = Some(true);
    p.advanced.router_advertisements_enabled = Some(true);
    p.dns.client_enabled = Some(false);
    p.dns.listen_mode = "manual".into();
    p.dns.dnssec = false;
    p.dns.local_records = vec![aegis::policy::DnsRecord {
        name: IPV6_DEFAULT_DNS_NAME.into(),
        address: IPV6_DEFAULT_DNS_A.to_string(),
    }];
    let router = fixture_lan_link_local()?;
    for (stage, enabled, listed) in [
        ("default-on", true, true),
        ("default-dns-off", false, true),
        ("default-interface-unlisted", true, false),
    ] {
        p.dns.enabled = enabled;
        p.dns.listen_interfaces = vec![if listed { "lan0" } else { "ospf0" }.into()];
        let instances = start_dnsmasq(f, &p, &format!("families-dns-{stage}"))?;
        ensure!(
            instances.core.is_some() == enabled && instances.ipv6.is_some(),
            "DNS default stage selected incorrect separate native engines"
        );
        if let Some(core) = instances.core {
            ensure!(
                f.processes[core].child.id() != f.processes[instances.ipv6.unwrap()].child.id(),
                "DNS and DHCPv6 unexpectedly share a process"
            );
        }
        wait_for(
            "independent DNS/DHCPv6 listeners for advertised resolver",
            5,
            || {
                let core = instances
                    .core
                    .map(|index| owned_udp_ports(f, index))
                    .transpose()?
                    .unwrap_or_default();
                let ipv6 = owned_udp_ports(f, instances.ipv6.unwrap())?;
                ensure!(
                    !core.iter().any(|(_, port)| matches!(*port, 67 | 547))
                        && !ipv6.iter().any(|(_, port)| matches!(*port, 53 | 67)),
                    "DNS default test opened a cross-family listener"
                );
                Ok(core.iter().any(|(_, port)| *port == 53) == enabled && ipv6.contains(&(6, 547)))
            },
        )?;
        let expected = if enabled && listed {
            vec![router]
        } else {
            Vec::new()
        };
        let text = expected.iter().map(ToString::to_string).collect::<Vec<_>>();
        dhcp6_information(client, &text)
            .with_context(|| format!("DHCPv6 DNS default stage {stage}"))?;
        router_advertisement_dns(client, router, &expected)
            .with_context(|| format!("RA DNS default stage {stage}"))?;
        if enabled && listed {
            query_advertised_dns(client, router)?;
        }
        stop_dnsmasq(f, &instances)?;
        println!("PASS actual IPv6 empty-DNS stage={stage} core_dns={enabled} interface_listed={listed} DHCPv6=1 RA=1 advertised_dns={expected:?}");
    }
    println!("PASS empty IPv6 DNS inherits only the enabled/listed LAN resolver; DHCPv6 option23, RA RDNSS and actual link-local local DNS answer verified");
    Ok(())
}

#[test]
fn recursive_dns_options_require_complete_live_router_advertisements() {
    let server: Ipv6Addr = "fe80::ae61".parse().unwrap();
    let mut ra = vec![0u8; 16];
    ra[0] = 134;
    assert!(advertised_recursive_dns(&ra).unwrap().is_empty());
    let mut valid = ra.clone();
    valid.extend_from_slice(&[25, 3, 0, 0, 0, 0, 0, 30]);
    valid.extend_from_slice(&server.octets());
    assert_eq!(advertised_recursive_dns(&valid).unwrap(), [server]);
    let mut wrong_type = valid.clone();
    wrong_type[0] = 133;
    let mut wrong_code = valid.clone();
    wrong_code[1] = 1;
    let mut zero_length = valid.clone();
    zero_length[17] = 0;
    let mut short_option = ra.clone();
    short_option.extend_from_slice(&[25, 1, 0, 0, 0, 0, 0, 30]);
    let mut even_shape = valid.clone();
    even_shape[17] = 4;
    even_shape.extend_from_slice(&[0; 8]);
    let mut withdrawn = valid.clone();
    withdrawn[20..24].fill(0);
    let mut truncated_header = valid.clone();
    truncated_header.push(1);
    let mut oversized = valid.clone();
    oversized.resize(4097, 0);
    for invalid in [
        &wrong_type,
        &wrong_code,
        &zero_length,
        &short_option,
        &even_shape,
        &withdrawn,
        &truncated_header,
        &oversized,
        &valid[..valid.len() - 1].to_vec(),
    ] {
        assert!(advertised_recursive_dns(invalid).is_err());
    }
    let mut duplicate = valid.clone();
    duplicate.extend_from_slice(&valid[16..]);
    assert_ne!(advertised_recursive_dns(&duplicate).unwrap(), [server]);
    let mut wrong_address = valid;
    *wrong_address.last_mut().unwrap() ^= 1;
    assert_ne!(advertised_recursive_dns(&wrong_address).unwrap(), [server]);
}

#[test]
fn advertised_local_dns_reply_requires_question_owner_and_exact_answer() {
    let query = default_dns_query(0xae61);
    let mut valid = query.clone();
    valid[2] = 0x85;
    valid[3] = 0x80;
    valid[7] = 1;
    valid.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
    valid.extend_from_slice(&IPV6_DEFAULT_DNS_A.octets());
    assert!(validate_default_dns_response(&valid, &query).is_ok());
    let mut literal = valid[..query.len()].to_vec();
    literal.extend_from_slice(&query[12..query.len() - 4]);
    literal.extend_from_slice(&valid[query.len() + 2..]);
    assert!(validate_default_dns_response(&literal, &query).is_ok());
    let mut cases = Vec::new();
    for index in [0, 12, query.len() + 1, query.len() + 5, valid.len() - 1] {
        let mut packet = valid.clone();
        packet[index] ^= 1;
        cases.push(packet);
    }
    let mut truncated = valid.clone();
    truncated[2] |= 2;
    cases.push(truncated);
    let mut error = valid.clone();
    error[3] |= 3;
    cases.push(error);
    let mut extra_answer = valid.clone();
    extra_answer[7] = 2;
    cases.push(extra_answer);
    cases.push(valid[..valid.len() - 1].to_vec());
    let mut extra_byte = valid.clone();
    extra_byte.push(0);
    cases.push(extra_byte);
    let mut oversized = valid;
    oversized.resize(513, 0);
    cases.push(oversized);
    for invalid in cases {
        assert!(validate_default_dns_response(&invalid, &query).is_err());
    }
}

struct RawSocket(i32);
impl Drop for RawSocket {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}
fn icmp6_socket(interface: &str) -> Result<(RawSocket, u32)> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMPV6,
        )
    };
    ensure!(fd >= 0, "raw ICMPv6 unavailable");
    let socket = RawSocket(fd);
    bind_device(fd, interface)?;
    let name = std::ffi::CString::new(interface)?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(index > 0, "fixture interface missing");
    let hops = 255i32;
    ensure!(
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_HOPS,
                (&hops as *const i32).cast(),
                4,
            )
        } == 0,
        "cannot set ICMPv6 hop limit"
    );
    let timeout = libc::timeval {
        tv_sec: 8,
        tv_usec: 0,
    };
    ensure!(
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of_val(&timeout) as u32,
            )
        } == 0,
        "cannot set ICMPv6 timeout"
    );
    Ok((socket, index))
}
fn raw_send(fd: i32, index: u32, destination: Ipv6Addr, bytes: &[u8]) -> Result<()> {
    let address = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as u16,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: destination.octets(),
        },
        sin6_scope_id: index,
    };
    ensure!(
        unsafe {
            libc::sendto(
                fd,
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
                (&address as *const libc::sockaddr_in6).cast(),
                std::mem::size_of_val(&address) as u32,
            )
        } == bytes.len() as isize,
        "ICMPv6 send: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}
fn router_advertisement(ns: &str) -> Result<Vec<u8>> {
    let ns = ns.to_string();
    thread::spawn(move || -> Result<Vec<u8>> {
        enter(&ns)?;
        let (socket, index) = icmp6_socket("plan")?;
        raw_send(
            socket.0,
            index,
            "ff02::2".parse()?,
            &[133, 0, 0, 0, 0, 0, 0, 0],
        )?;
        let start = Instant::now();
        loop {
            let mut b = [0u8; 4096];
            let n = unsafe { libc::recv(socket.0, b.as_mut_ptr().cast(), b.len(), 0) };
            ensure!(n >= 0, "RA receive: {}", std::io::Error::last_os_error());
            if n >= 16 && b[0] == 134 {
                return Ok(b[..n as usize].to_vec());
            }
            ensure!(
                start.elapsed() < Duration::from_secs(8),
                "no router advertisement"
            );
        }
    })
    .join()
    .map_err(|_| anyhow::anyhow!("RA client thread failed"))?
}
fn advertised_prefixes(ra: &[u8]) -> Result<Vec<(Ipv6Addr, bool)>> {
    let mut result = Vec::new();
    let mut i = 16;
    while i < ra.len() {
        ensure!(i + 2 <= ra.len(), "truncated RA option");
        let n = ra[i + 1] as usize * 8;
        ensure!(n > 0 && i + n <= ra.len(), "bad RA option length");
        if ra[i] == 3 && n == 32 && ra[i + 2] == 64 {
            result.push((
                Ipv6Addr::from(<[u8; 16]>::try_from(&ra[i + 16..i + 32])?),
                ra[i + 3] & 0x40 != 0,
            ));
        }
        i += n;
    }
    Ok(result)
}
#[derive(Debug, Default)]
struct DnsmasqServices {
    core: Option<usize>,
    ipv6: Option<usize>,
}

fn start_dnsmasq_instance(f: &mut Fixture, text: &str, name: &str) -> Result<usize> {
    let config = f.work.join(format!("{name}.conf"));
    fs::write(&config, text)?;
    let lease = f.work.join(format!("{name}.leases"));
    let pid = f.work.join(format!("{name}.pid"));
    // dnsmasq's optional long arguments must be attached to the option;
    // a separate path is parsed as a stray positional argument.
    let config_arg = format!("--conf-file={}", config.display());
    let lease_arg = format!("--dhcp-leasefile={}", lease.display());
    let pid_arg = format!("--pid-file={}", pid.display());
    let process = f.spawn(
        None,
        "/usr/sbin/dnsmasq",
        &[
            "--keep-in-foreground",
            "--user=root",
            &config_arg,
            &lease_arg,
            &pid_arg,
            "--log-facility=-",
            "--log-dhcp",
        ],
        None,
    )?;
    wait_for("diagnostic dnsmasq startup", 10, || {
        ensure!(
            f.processes[process].child.try_wait()?.is_none(),
            "diagnostic dnsmasq exited before readiness"
        );
        Ok(fs::read_to_string(&f.processes[process].log)?.contains("started, version"))
    })?;
    Ok(process)
}

fn start_dnsmasq(f: &mut Fixture, p: &Policy, name: &str) -> Result<DnsmasqServices> {
    let core = aegis::policy::compile_dnsmasq(p).map_err(anyhow::Error::msg)?;
    let ipv6 = aegis::policy::compile_dhcpv6(p).map_err(anyhow::Error::msg)?;
    apply_service_firewall(&p.advanced, p)?;
    let mut processes = DnsmasqServices::default();
    if aegis::extensions::dnsmasq_required(p) {
        processes.core = Some(start_dnsmasq_instance(f, &core, &format!("{name}-core"))?);
    }
    if aegis::extensions::dhcpv6_required(p) {
        processes.ipv6 = Some(start_dnsmasq_instance(f, &ipv6, &format!("{name}-ipv6"))?);
    }
    Ok(processes)
}

fn stop_dnsmasq(f: &mut Fixture, processes: &DnsmasqServices) -> Result<()> {
    for index in [processes.core, processes.ipv6].into_iter().flatten() {
        f.stop(index)?;
    }
    Ok(())
}

fn udp_socket_inventory() -> Result<Vec<(u8, u16, u64)>> {
    let mut sockets = Vec::new();
    for (family, path) in [(4, "/proc/net/udp"), (6, "/proc/net/udp6")] {
        let text = fs::read_to_string(path)?;
        ensure!(
            text.len() <= 65536,
            "UDP diagnostic inventory exceeds its bound"
        );
        for line in text.lines().skip(1).filter(|line| !line.trim().is_empty()) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            ensure!(fields.len() >= 10, "malformed UDP diagnostic row");
            let (_, port) = fields[1].rsplit_once(':').context("UDP port absent")?;
            sockets.push((family, u16::from_str_radix(port, 16)?, fields[9].parse()?));
        }
    }
    Ok(sockets)
}

fn owned_udp_ports(f: &mut Fixture, process: usize) -> Result<BTreeSet<(u8, u16)>> {
    let child = &mut f.processes[process].child;
    ensure!(
        child.try_wait()?.is_none(),
        "selected dnsmasq instance exited"
    );
    let mut inodes = BTreeSet::<u64>::new();
    for entry in fs::read_dir(format!("/proc/{}/fd", child.id()))? {
        let target = match fs::read_link(entry?.path()) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if let Some(inode) = target
            .to_str()
            .and_then(|target| target.strip_prefix("socket:["))
            .and_then(|target| target.strip_suffix(']'))
        {
            inodes.insert(inode.parse()?);
        }
    }
    Ok(udp_socket_inventory()?
        .into_iter()
        .filter(|(_, _, inode)| inodes.contains(inode))
        .map(|(family, port, _)| (family, port))
        .collect())
}

fn require_family_listeners(
    f: &mut Fixture,
    instances: &DnsmasqServices,
    v4: bool,
    v6: bool,
    ra: bool,
) -> Result<()> {
    ensure!(
        instances.core.is_some() == v4,
        "IPv4 instance selection mismatch"
    );
    ensure!(
        instances.ipv6.is_some() == (v6 || ra),
        "IPv6 instance selection mismatch"
    );
    if let (Some(core), Some(ipv6)) = (instances.core, instances.ipv6) {
        ensure!(
            f.processes[core].child.id() != f.processes[ipv6].child.id(),
            "DHCP families unexpectedly share one native process"
        );
    }
    wait_for("separate family UDP listeners", 5, || {
        let core = instances
            .core
            .map(|index| owned_udp_ports(f, index))
            .transpose()?
            .unwrap_or_default();
        let ipv6 = instances
            .ipv6
            .map(|index| owned_udp_ports(f, index))
            .transpose()?
            .unwrap_or_default();
        ensure!(
            !core.iter().any(|(_, port)| *port == 547),
            "core instance opened DHCPv6"
        );
        ensure!(
            !ipv6.iter().any(|(_, port)| matches!(*port, 53 | 67)),
            "IPv6 instance opened DNS or DHCPv4"
        );
        if !v6 {
            ensure!(
                !ipv6.iter().any(|(_, port)| *port == 547),
                "RA-only instance opened UDP547"
            );
        }
        Ok(core.iter().any(|(_, port)| *port == 67) == v4
            && ipv6.iter().any(|(_, port)| *port == 547) == v6)
    })?;
    let sockets = udp_socket_inventory()?;
    for (port, enabled) in [(67, v4), (547, v6)] {
        ensure!(
            sockets.iter().any(|(_, observed, _)| *observed == port) == enabled,
            "namespace UDP{port} inventory differs from enabled service"
        );
    }
    println!("PASS family listeners dhcpv4={v4} dhcpv6={v6} ra={ra} separate_owned_processes=1");
    Ok(())
}

fn require_no_dhcp_offer(namespace: &str, ipv6: bool) -> Result<()> {
    let namespace = namespace.to_owned();
    thread::spawn(move || -> Result<()> {
        enter(&namespace)?;
        let socket = UdpSocket::bind(if ipv6 { "[::]:546" } else { "0.0.0.0:68" })?;
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        bind_device(socket.as_raw_fd(), "plan")?;
        let (request, destination) = if ipv6 {
            let name = std::ffi::CString::new("plan")?;
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            ensure!(index > 0, "IPv6 negative-control interface absent");
            let mut request = vec![1, 0xae, 0x61, 0x7f];
            v6_option(&mut request, 1, &[0, 3, 0, 1, 2, 0xae, 0x61, 1, 2, 3]);
            let mut ia = [0u8; 12];
            ia[..4].copy_from_slice(&77u32.to_be_bytes());
            v6_option(&mut request, 3, &ia);
            v6_option(&mut request, 8, &[0, 0]);
            (
                request,
                std::net::SocketAddr::V6(SocketAddrV6::new("ff02::1:2".parse()?, 547, 0, index)),
            )
        } else {
            socket.set_broadcast(true)?;
            let links: Value =
                serde_json::from_slice(&ip(&["-j", "link", "show", "dev", "plan"])?)?;
            let hardware = links[0]["address"]
                .as_str()
                .context("DHCP4 control MAC absent")?
                .split(':')
                .map(|part| u8::from_str_radix(part, 16))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            ensure!(hardware.len() == 6, "DHCP4 control MAC is not Ethernet");
            let mut request = vec![0u8; 240];
            request[..3].copy_from_slice(&[1, 1, 6]);
            request[4..8].copy_from_slice(&0x4ae61b7fu32.to_be_bytes());
            request[10] = 0x80;
            request[28..34].copy_from_slice(&hardware);
            request[236..240].copy_from_slice(&[99, 130, 83, 99]);
            request.extend_from_slice(&[53, 1, 1, 255]);
            request.resize(300, 0);
            (request, "255.255.255.255:67".parse()?)
        };
        let start = Instant::now();
        let mut next_send = start;
        let mut sent = 0;
        let mut received = 0;
        let mut data = [0u8; 4096];
        while start.elapsed() < Duration::from_secs(3) {
            if Instant::now() >= next_send {
                ensure!(
                    socket.send_to(&request, destination)? == request.len(),
                    "truncated DHCP probe"
                );
                sent += 1;
                next_send = Instant::now() + Duration::from_millis(500);
            }
            let n = match socket.recv(&mut data) {
                Ok(n) => n,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(error) => return Err(error.into()),
            };
            received += 1;
            ensure!(
                received <= 64,
                "negative DHCP control exceeded packet bound"
            );
            let correlated = if ipv6 {
                n >= 4 && matches!(data[0], 2 | 7) && data[1..4] == request[1..4]
            } else {
                n >= 240
                    && data[0] == 2
                    && data[4..8] == request[4..8]
                    && data[28..34] == request[28..34]
                    && data[236..240] == [99, 130, 83, 99]
            };
            ensure!(
                !correlated,
                "disabled DHCP family answered a correlated request"
            );
        }
        ensure!(
            sent >= 3,
            "negative DHCP control sent insufficient requests"
        );
        println!(
            "PASS disabled DHCP{} actual_requests={sent} correlated_answers=0",
            if ipv6 { 6 } else { 4 }
        );
        Ok(())
    })
    .join()
    .map_err(|_| anyhow::anyhow!("negative DHCP client thread failed"))?
}

fn require_no_router_advertisement(namespace: &str) -> Result<()> {
    let namespace = namespace.to_owned();
    thread::spawn(move || -> Result<()> {
        enter(&namespace)?;
        let (socket, index) = icmp6_socket("plan")?;
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 250000,
        };
        ensure!(
            unsafe {
                libc::setsockopt(
                    socket.0,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&timeout as *const libc::timeval).cast(),
                    std::mem::size_of_val(&timeout) as u32,
                )
            } == 0,
            "RA negative-control receive bound failed"
        );
        let start = Instant::now();
        let mut next_send = start;
        let mut sent = 0;
        let mut received = 0;
        while start.elapsed() < Duration::from_secs(3) {
            if Instant::now() >= next_send {
                raw_send(
                    socket.0,
                    index,
                    "ff02::2".parse()?,
                    &[133, 0, 0, 0, 0, 0, 0, 0],
                )?;
                sent += 1;
                next_send = Instant::now() + Duration::from_millis(500);
            }
            let mut data = [0u8; 4096];
            let n = unsafe { libc::recv(socket.0, data.as_mut_ptr().cast(), data.len(), 0) };
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    continue;
                }
                return Err(error.into());
            }
            received += 1;
            ensure!(received <= 128, "RA negative control exceeded packet bound");
            ensure!(
                n < 16 || data[0] != 134,
                "disabled RA service answered router solicitation"
            );
        }
        ensure!(
            sent >= 3,
            "negative RA control sent insufficient solicitations"
        );
        println!("PASS disabled RA actual_solicitations={sent} advertisements=0");
        Ok(())
    })
    .join()
    .map_err(|_| anyhow::anyhow!("negative RA thread failed"))?
}

fn test_dhcp_family_switches(f: &mut Fixture, client: &str, base: &Policy) -> Result<()> {
    let mut p = base.clone();
    p.dns.enabled = false;
    p.dns.client_enabled = Some(false);
    p.advanced.dhcp_relay.clear();
    p.dhcp = vec![aegis::policy::DhcpPool {
        interface: "lan0".into(),
        start: "192.168.50.100".into(),
        end: "192.168.50.120".into(),
        lease_seconds: 120,
        gateway: "192.168.50.1".into(),
        dns_servers: vec!["192.168.50.1".into()],
        domain_name: None,
        ntp_servers: vec![],
        classless_routes: vec![],
    }];
    p.advanced.ipv6[0].mode = RaMode::Stateful;
    p.dhcpv4_enabled = Some(true);
    p.advanced.dhcpv6_enabled = Some(true);
    p.advanced.router_advertisements_enabled = Some(true);
    let retained = (
        p.dhcp.clone(),
        p.dhcp_reservations.clone(),
        p.advanced.ipv6.clone(),
    );
    let positive4 = |client: &str| -> Result<()> {
        let address = dhcp4_exchange(client)?;
        ensure!(
            (u32::from(Ipv4Addr::new(192, 168, 50, 100))
                ..=u32::from(Ipv4Addr::new(192, 168, 50, 120)))
                .contains(&u32::from(address)),
            "retained IPv4 pool changed"
        );
        Ok(())
    };
    let positive6 = |client: &str| -> Result<()> {
        ensure!(
            dhcp6_exchange(client)?.segments()[..4] == [0x2001, 0xdb8, 0x50, 0],
            "retained IPv6 prefix changed"
        );
        Ok(())
    };
    let both = start_dnsmasq(f, &p, "families-both")?;
    require_family_listeners(f, &both, true, true, true)?;
    positive4(client)?;
    positive6(client)?;
    stop_dnsmasq(f, &both)?;

    p.dhcpv4_enabled = Some(false);
    let v6 = start_dnsmasq(f, &p, "families-v4-disabled")?;
    require_family_listeners(f, &v6, false, true, true)?;
    require_no_dhcp_offer(client, false)?;
    positive6(client)?;
    stop_dnsmasq(f, &v6)?;

    p.dhcpv4_enabled = Some(true);
    p.advanced.dhcpv6_enabled = Some(false);
    p.advanced.router_advertisements_enabled = Some(false);
    let v4 = start_dnsmasq(f, &p, "families-v6-disabled")?;
    require_family_listeners(f, &v4, true, false, false)?;
    positive4(client)?;
    require_no_dhcp_offer(client, true)?;
    require_no_router_advertisement(client)?;
    stop_dnsmasq(f, &v4)?;

    p.dhcpv4_enabled = Some(false);
    p.advanced.dhcpv6_enabled = Some(true);
    let without_ra = start_dnsmasq(f, &p, "families-dhcpv6-without-ra")?;
    require_family_listeners(f, &without_ra, false, true, false)?;
    positive6(client)?;
    require_no_router_advertisement(client)?;
    stop_dnsmasq(f, &without_ra)?;

    p.advanced.ipv6[0].mode = RaMode::Stateless;
    let information_only = start_dnsmasq(f, &p, "families-stateless-without-ra")?;
    require_family_listeners(f, &information_only, false, true, false)?;
    dhcp6_information(client, &p.advanced.ipv6[0].dns_servers)
        .context("stateless DHCPv6 information without router advertisements")?;
    require_no_router_advertisement(client)?;
    stop_dnsmasq(f, &information_only)?;
    p.advanced.ipv6[0].mode = RaMode::Stateful;

    p.advanced.dhcpv6_enabled = Some(false);
    p.advanced.router_advertisements_enabled = Some(true);
    let ra_only = start_dnsmasq(f, &p, "families-ra-only")?;
    require_family_listeners(f, &ra_only, false, false, true)?;
    let ra = router_advertisement(client)?;
    ensure!(
        ra[5] & 0xc0 == 0,
        "RA-only mode advertised an enabled DHCPv6 server"
    );
    ensure!(
        advertised_prefixes(&ra)?
            .iter()
            .any(
                |(prefix, autonomous)| prefix.segments()[..4] == [0x2001, 0xdb8, 0x50, 0]
                    && *autonomous
            ),
        "RA-only prefix missing"
    );
    require_no_dhcp_offer(client, true)?;
    stop_dnsmasq(f, &ra_only)?;

    p.advanced.router_advertisements_enabled = Some(false);
    let disabled = start_dnsmasq(f, &p, "families-disabled")?;
    require_family_listeners(f, &disabled, false, false, false)?;
    require_no_router_advertisement(client)?;
    ensure!(
        retained
            == (
                p.dhcp.clone(),
                p.dhcp_reservations.clone(),
                p.advanced.ipv6.clone()
            ),
        "disable switches discarded configured pools or IPv6 rows"
    );

    p.dhcpv4_enabled = Some(true);
    p.advanced.dhcpv6_enabled = Some(true);
    p.advanced.router_advertisements_enabled = Some(true);
    let restored = start_dnsmasq(f, &p, "families-restored")?;
    require_family_listeners(f, &restored, true, true, true)?;
    positive4(client)?;
    positive6(client)?;
    ensure!(
        router_advertisement(client)?[5] & 0x80 != 0,
        "stateful RA did not resume"
    );
    ensure!(
        retained
            == (
                p.dhcp.clone(),
                p.dhcp_reservations.clone(),
                p.advanced.ipv6.clone()
            ),
        "re-enable changed retained configuration"
    );
    stop_dnsmasq(f, &restored)?;
    println!("PASS independent DHCPv4/DHCPv6/RA switches, retained configuration, separate socket ownership and resumed native leases");
    Ok(())
}

fn test_dhcp_and_ra(
    f: &mut Fixture,
    server: &str,
    client: &str,
    p: &Policy,
    kea: &Path,
) -> Result<()> {
    let conf = f.work.join("kea4.json");
    write_json(
        &conf,
        &json!({"Dhcp4":{"interfaces-config":{"interfaces":["pwan"]},"lease-database":{"type":"memfile","persist":false},"valid-lifetime":300,"subnet4":[{"id":1,"subnet":"192.168.50.0/24","pools":[{"pool":"192.168.50.100-192.168.50.120"}],"relay":{"ip-addresses":["192.168.50.1"]},"option-data":[{"name":"routers","data":"192.168.50.1"}]}],"loggers":[{"name":"kea-dhcp4","output-options":[{"output":"stdout"}],"severity":"INFO"}]}}),
    )?;
    let binary = kea.join("usr/sbin/kea-dhcp4");
    let libs = kea.join("usr/lib/x86_64-linux-gnu");
    let peer = f.spawn(
        Some(server),
        binary.to_str().unwrap(),
        &["-c", conf.to_str().unwrap()],
        Some(&libs),
    )?;
    wait_for("diagnostic Kea DHCP4 ready", 10, || {
        ensure!(
            f.processes[peer].child.try_wait()?.is_none(),
            "diagnostic Kea DHCP4 exited before readiness"
        );
        Ok(fs::read_to_string(&f.processes[peer].log)?.contains("DHCP4_STARTED"))
    })?;
    let mut p = p.clone();
    p.dhcp.clear();
    p.dns.enabled = false;
    p.dns.client_enabled = Some(false);
    p.advanced.dhcpv6_enabled = Some(true);
    p.advanced.router_advertisements_enabled = Some(true);
    p.advanced.dhcp_relay.push(DhcpRelay {
        interface: "lan0".into(),
        local_address: "192.168.50.1".into(),
        servers: vec!["192.0.2.2".into()],
        server_interface: "wan0".into(),
        enabled: true,
    });
    p.advanced.ipv6.push(Ipv6Lan {
        interface: "lan0".into(),
        mode: RaMode::Stateful,
        lease_seconds: 120,
        ra_interval: 4,
        router_lifetime: 30,
        dns_servers: vec!["2001:db8:50::1".into()],
        enabled: true,
    });
    let mut dns = start_dnsmasq(f, &p, "relay-stateful")?;
    let address = dhcp4_exchange(client).context("DHCP4 relay DORA exchange")?;
    ensure!(
        u32::from(address) >= u32::from(Ipv4Addr::new(192, 168, 50, 100))
            && u32::from(address) <= u32::from(Ipv4Addr::new(192, 168, 50, 120)),
        "relayed lease outside selected subnet"
    );
    let ra = router_advertisement(client).context("stateful DHCPv6 router advertisement")?;
    ensure!(ra[5] & 0x80 != 0, "stateful RA must set managed flag");
    let address6 = dhcp6_exchange(client).context("stateful DHCPv6 address exchange")?;
    ensure!(
        address6.segments()[..4] == [0x2001, 0xdb8, 0x50, 0],
        "DHCPv6 lease outside selected /64"
    );
    for (mode, other) in [(RaMode::Slaac, false), (RaMode::Stateless, true)] {
        stop_dnsmasq(f, &dns)?;
        p.advanced.ipv6[0].mode = mode;
        dns = start_dnsmasq(f, &p, if other { "stateless" } else { "slaac" })?;
        let ra = router_advertisement(client).context("SLAAC/stateless router advertisement")?;
        ensure!(
            ra[5] & 0x80 == 0,
            "SLAAC/stateless RA must not advertise stateful address service"
        );
        ensure!(
            (ra[5] & 0x40 != 0) == other,
            "stateless information flag mismatch"
        );
        ensure!(
            advertised_prefixes(&ra)?
                .iter()
                .any(
                    |(prefix, autonomous)| prefix.segments()[..4] == [0x2001, 0xdb8, 0x50, 0]
                        && *autonomous
                ),
            "SLAAC prefix missing autonomous bit"
        );
    }
    stop_dnsmasq(f, &dns)?;
    f.stop(peer)?;
    println!(
        "PASS real DHCP relay DORA, stateful DHCPv6 lease and SLAAC/stateless RA flags/prefixes"
    );
    test_dhcp_family_switches(f, client, &p)?;
    test_ipv6_dns_defaults(f, client, &p)?;
    Ok(())
}

fn observe_dhcp6(
    interface: &str,
    running: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<Result<Vec<String>>>> {
    // A passive packet socket observes the real IPv6 source before any local
    // UDP/firewall rejection. It neither receives on the client UDP socket nor
    // changes a packet or verdict. Only 32 DHCPv6 metadata records are retained.
    let protocol = 0x86ddu16.to_be();
    let socket = RawSocket(unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            protocol as i32,
        )
    });
    ensure!(
        socket.0 >= 0,
        "PD observation socket: {}",
        std::io::Error::last_os_error()
    );
    let interface = std::ffi::CString::new(interface)?;
    let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
    ensure!(index != 0, "PD observation interface unavailable");
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = protocol;
    address.sll_ifindex = index as i32;
    ensure!(
        unsafe {
            libc::bind(
                socket.0,
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&address) as u32,
            )
        } == 0,
        "PD observation bind: {}",
        std::io::Error::last_os_error()
    );
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 250_000,
    };
    ensure!(
        unsafe {
            libc::setsockopt(
                socket.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of_val(&timeout) as u32,
            )
        } == 0,
        "PD observation timeout: {}",
        std::io::Error::last_os_error()
    );
    Ok(thread::spawn(move || {
        // Move the complete owning guard, not only its copyable fd field.
        // Disjoint closure capture would otherwise close the fd in the caller.
        let socket = socket;
        let mut records = Vec::new();
        let mut buffer = [0u8; 2048];
        while running.load(Ordering::Relaxed) {
            let mut peer: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut length = std::mem::size_of_val(&peer) as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    socket.0,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                    (&mut peer as *mut libc::sockaddr_ll).cast(),
                    &mut length,
                )
            };
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) {
                    continue;
                }
                return Err(error.into());
            }
            let n = n as usize;
            if records.len() >= 32 || n < 52 || buffer[0] >> 4 != 6 || buffer[6] != 17 {
                continue;
            }
            let source_port = u16::from_be_bytes([buffer[40], buffer[41]]);
            let destination_port = u16::from_be_bytes([buffer[42], buffer[43]]);
            if !matches!((source_port, destination_port), (546, 547) | (547, 546)) {
                continue;
            }
            let source = Ipv6Addr::from(<[u8; 16]>::try_from(&buffer[8..24]).unwrap());
            let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&buffer[24..40]).unwrap());
            records.push(format!("direction={} source={source} destination={destination} source_port={source_port} destination_port={destination_port} type={} transaction={:02x}{:02x}{:02x} frame_bytes={n} udp_bytes={} checksum={:02x}{:02x}",
                if peer.sll_pkttype == libc::PACKET_OUTGOING { "outgoing" } else { "ingress" }, buffer[48], buffer[49], buffer[50], buffer[51], u16::from_be_bytes([buffer[44], buffer[45]]), buffer[46], buffer[47]));
        }
        Ok(records)
    }))
}

fn test_pd(f: &mut Fixture, server: &str, client: &str, p: &Policy, kea: &Path) -> Result<()> {
    let conf = f.work.join("kea6.json");
    // Kea2.6.3 IPv6 subnet selection is distinct from its socket interface
    // list. Bind this direct, link-local client subnet explicitly to pwan.
    // https://kea.readthedocs.io/en/kea-2.6.3/arm/dhcp6-srv.html#ipv6-subnet-selection
    write_json(
        &conf,
        &json!({"Dhcp6":{"interfaces-config":{"interfaces":["pwan"]},"lease-database":{"type":"memfile","persist":false},"preferred-lifetime":300,"valid-lifetime":600,"renew-timer":100,"rebind-timer":200,"subnet6":[{"id":1,"subnet":"2001:db8:2::/64","interface":"pwan","pools":[{"pool":"2001:db8:2::100-2001:db8:2::200"}],"pd-pools":[{"prefix":"2001:db8:100::","prefix-len":56,"delegated-len":60}]}],"loggers":[{"name":"kea-dhcp6","output-options":[{"output":"stdout"}],"severity":"INFO"}]}}),
    )?;
    let mut router_link_local = None;
    wait_for(
        "DHCP6/RA peer non-tentative link-local address before socket startup",
        10,
        || {
            let addresses: Value = serde_json::from_slice(&peer_ip(
                server,
                &["-j", "-6", "address", "show", "dev", "pwan"],
            )?)?;
            router_link_local = addresses[0]["addr_info"]
                .as_array()
                .context("RA peer addresses unavailable")?
                .iter()
                .filter(|a| {
                    a["scope"] == "link"
                        && a["tentative"] != true
                        && a["dadfailed"] != true
                        && !a["flags"].as_array().is_some_and(|flags| {
                            flags
                                .iter()
                                .any(|flag| flag == "tentative" || flag == "dadfailed")
                        })
                })
                .filter_map(|a| a["local"].as_str()?.parse::<Ipv6Addr>().ok())
                .find(Ipv6Addr::is_unicast_link_local);
            Ok(router_link_local.is_some())
        },
    )?;
    let local = router_link_local.context("RA peer has no usable link-local address")?;
    println!("PD_PEER_SELECTION interface=pwan source={local} local_subnet=2001:db8:2::/64 delegated_pool=2001:db8:100::/56 delegated_length=60");
    let binary = kea.join("usr/sbin/kea-dhcp6");
    let libs = kea.join("usr/lib/x86_64-linux-gnu");
    let peer = f.spawn(
        Some(server),
        binary.to_str().unwrap(),
        &["-c", conf.to_str().unwrap()],
        Some(&libs),
    )?;
    wait_for("diagnostic Kea DHCP6 owned UDP socket ready", 10, || {
        ensure!(
            f.processes[peer].child.try_wait()?.is_none(),
            "diagnostic Kea DHCP6 exited before readiness"
        );
        let log = fs::read_to_string(&f.processes[peer].log)?;
        ensure!(
            !log.contains("DHCP6_OPEN_SOCKET_FAIL") && !log.contains("NO_SOCKETS_OPEN"),
            "diagnostic Kea DHCP6 could not bind its ready interface"
        );
        if !log.contains("DHCP6_STARTED") {
            return Ok(false);
        }
        let pid = f.processes[peer].child.id();
        let sockets = fs::read_dir(format!("/proc/{pid}/fd"))?
            .filter_map(|entry| entry.ok())
            .take(128)
            .filter_map(|entry| fs::read_link(entry.path()).ok())
            .map(|target| target.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let table = fs::read_to_string(format!("/proc/{pid}/net/udp6"))?;
        Ok(table.lines().skip(1).take(128).any(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            fields.len() > 9
                && fields[1].ends_with(":0223")
                && sockets.contains(&format!("socket:[{}]", fields[9]))
        }))
    })?;
    let running = Arc::new(AtomicBool::new(true));
    let running_peer = running.clone();
    let ns = server.to_string();
    let (ready_sender, ready_receiver) = std::sync::mpsc::sync_channel(1);
    let router = thread::spawn(move || -> Result<()> {
        let setup = (|| -> Result<(RawSocket, u32)> {
            enter(&ns)?;
            let (socket, index) = icmp6_socket("pwan")?;
            let address = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as u16,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: local.octets(),
                },
                sin6_scope_id: index,
            };
            ensure!(
                unsafe {
                    libc::bind(
                        socket.0,
                        (&address as *const libc::sockaddr_in6).cast(),
                        std::mem::size_of_val(&address) as u32,
                    )
                } == 0,
                "cannot bind ready RA link-local source {local}: {}",
                std::io::Error::last_os_error()
            );
            Ok((socket, index))
        })();
        let (socket, index) = match setup {
            Ok(value) => value,
            Err(error) => {
                let _ = ready_sender.send(Err(format!("{error:#}")));
                return Err(error);
            }
        };
        let mut ra = vec![134, 0, 0, 0, 64, 0xc0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
        ra.extend_from_slice(&[3, 4, 64, 0xc0, 0, 0, 2, 88, 0, 0, 1, 44, 0, 0, 0, 0]);
        ra.extend_from_slice(&"2001:db8:2::".parse::<Ipv6Addr>()?.octets());
        if let Err(error) = raw_send(socket.0, index, "ff02::1".parse()?, &ra) {
            let _ = ready_sender.send(Err(format!("{error:#}")));
            return Err(error);
        }
        let _ = ready_sender.send(Ok(()));
        while running_peer.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(500));
            raw_send(socket.0, index, "ff02::1".parse()?, &ra)?;
        }
        Ok(())
    });
    let ready = ready_receiver
        .recv_timeout(Duration::from_secs(15))
        .context("RA peer startup did not report readiness")
        .and_then(|result| result.map_err(anyhow::Error::msg));
    if let Err(error) = ready {
        running.store(false, Ordering::Relaxed);
        let _ = router.join();
        f.stop(peer)?;
        return Err(error).context("diagnostic RA peer startup");
    }
    let observer = observe_dhcp6("wan0", running.clone());
    let mut p = p.clone();
    p.dhcp.clear();
    p.dns.enabled = false;
    p.dns.client_enabled = Some(false);
    p.advanced.dhcpv6_enabled = Some(true);
    p.advanced.router_advertisements_enabled = Some(true);
    p.advanced.prefix_delegation.push(PrefixDelegation {
        uplink: "wan0".into(),
        iaid: 42,
        downstream: vec![DelegatedPrefix {
            interface: "lan0".into(),
            subnet_id: 3,
            prefix_length: 64,
        }],
        enabled: true,
    });
    p.advanced.ipv6.push(Ipv6Lan {
        interface: "lan0".into(),
        mode: RaMode::Slaac,
        lease_seconds: 600,
        ra_interval: 4,
        router_lifetime: 30,
        dns_servers: vec![],
        enabled: true,
    });
    let result = (|| -> Result<()> {
        apply_service_firewall(&p.advanced, &p)?;
        apply(&p.advanced, &p, Path::new(PRODUCT_ROOT))?;
        wait_for("DHCPv6 delegated downstream /64", 45, || {
            let addresses: Value =
                serde_json::from_slice(&ip(&["-j", "-6", "address", "show", "dev", "lan0"])?)?;
            Ok(addresses[0]["addr_info"].as_array().is_some_and(|a| {
                a.iter().any(|a| {
                    a["prefixlen"] == 64
                        && a["local"]
                            .as_str()
                            .is_some_and(|s| s.starts_with("2001:db8:100:3:"))
                })
            }))
        })?;
        let dns = start_dnsmasq(f, &p, "delegated-ra")?;
        let ra = router_advertisement(client)?;
        ensure!(
            advertised_prefixes(&ra)?
                .iter()
                .any(
                    |(prefix, autonomous)| prefix.segments()[..4] == [0x2001, 0xdb8, 0x100, 3]
                        && *autonomous
                ),
            "delegated /64 did not reach downstream RA"
        );
        stop_dnsmasq(f, &dns)?;
        ensure!(
            fs::read_dir(Path::new(PRODUCT_ROOT).join("dhcpcd-state"))?
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().contains("lease6")),
            "persistent DHCPv6 lease was not written"
        );
        stop_owned(Path::new(PRODUCT_ROOT))?;
        apply(&p.advanced, &p, Path::new(PRODUCT_ROOT))?;
        wait_for(
            "delegation reacquisition using persistent client identity",
            45,
            || {
                Ok(
                    String::from_utf8_lossy(&ip(&["-6", "address", "show", "dev", "lan0"])?)
                        .contains("2001:db8:100:3:"),
                )
            },
        )?;
        stop_owned(Path::new(PRODUCT_ROOT))?;
        Ok(())
    })();
    if result.is_err() {
        product_log_diagnostics();
        for path in ["/proc/net/snmp6", "/proc/net/udp6"] {
            println!(
                "PD_KERNEL_COUNTERS {path} {:?}",
                log_tail(Path::new(path), 8000)
            );
        }
        for args in [
            vec!["-j", "-6", "address", "show"],
            vec!["-j", "-6", "route", "show", "table", "all"],
            vec!["-j", "-6", "neigh", "show"],
        ] {
            match ip(&args) {
                Ok(output) => println!(
                    "PD_NETWORK {args:?} {}",
                    String::from_utf8_lossy(&output[..output.len().min(8000)])
                ),
                Err(error) => println!("PD_NETWORK {args:?} ERROR: {error:#}"),
            }
        }
        match run(
            "/usr/sbin/nft",
            &["list", "chain", "inet", "aegis", "input"],
        ) {
            Ok(output) => println!(
                "PD_INPUT_RULES {}",
                String::from_utf8_lossy(&output[..output.len().min(16000)])
            ),
            Err(error) => println!("PD_INPUT_RULES ERROR: {error:#}"),
        }
    }
    running.store(false, Ordering::Relaxed);
    match observer {
        Ok(observer) => match observer.join() {
            Ok(Ok(records)) => {
                for record in records {
                    println!("PD_DHCP6_WIRE {record}");
                }
            }
            other => println!("PD_DHCP6_WIRE_OBSERVATION_ERROR {other:?}"),
        },
        Err(error) => println!("PD_DHCP6_WIRE_OBSERVATION_UNAVAILABLE: {error:#}"),
    }
    router
        .join()
        .map_err(|_| anyhow::anyhow!("RA peer thread failed"))??;
    f.stop(peer)?;
    result?;
    println!(
        "PASS DHCPv6 IA_PD allocation, downstream /64 RA, durable lease and restart reacquisition"
    );
    Ok(())
}

fn has_vip(namespace: Option<&str>) -> Result<bool> {
    let args = [
        "-j",
        "address",
        "show",
        "dev",
        if namespace.is_some() { "pwan" } else { "wan0" },
    ];
    let bytes = if let Some(ns) = namespace {
        peer_ip(ns, &args)?
    } else {
        ip(&args)?
    };
    let addresses: Value = serde_json::from_slice(&bytes)?;
    Ok(addresses[0]["addr_info"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v["local"] == "192.0.2.254")))
}

fn test_ha(f: &mut Fixture, server: &str, p: &Policy) -> Result<()> {
    let dir = f.work.join("ha");
    fs::create_dir_all(&dir)?;
    // A selected HA case must not depend on the routing case having created
    // its advertised-prefix dummy address in this peer namespace.
    peer_ip(server, &["address", "add", "203.0.113.9/32", "dev", "lo"])?;
    let mut c = AdvancedConfig::default();
    c.ha = HaConfig {
        enabled: true,
        interface: "wan0".into(),
        router_id: 61,
        priority: 120,
        local_address: "192.0.2.1".into(),
        peer_address: "192.0.2.2".into(),
        virtual_addresses: vec!["192.0.2.254/24".into()],
        state_sync: true,
        sync_interface: "sync0".into(),
        sync_local: "198.51.101.1".into(),
        sync_peer: "198.51.101.2".into(),
    };
    let mut peer = c.clone();
    peer.ha.interface = "pwan".into();
    peer.ha.local_address = "192.0.2.2".into();
    peer.ha.peer_address = "192.0.2.1".into();
    peer.ha.sync_interface = "psync".into();
    peer.ha.sync_local = "198.51.101.2".into();
    peer.ha.sync_peer = "198.51.101.1".into();
    let mut peer_policy = p.clone();
    peer_policy.interfaces = vec![
        Interface {
            name: "pwan".into(),
            zone: "wan".into(),
            addresses: vec!["192.0.2.2/24".into()],
            dhcp_client: false,
        },
        Interface {
            name: "psync".into(),
            zone: "dmz".into(),
            addresses: vec!["198.51.101.2/30".into()],
            dhcp_client: false,
        },
    ];
    let plan = compile(&peer, &peer_policy, &dir)?;
    let sync = dir.join("conntrackd.conf");
    fs::write(&sync, &plan.files["conntrackd.conf"])?;
    nft_input(Some(server),"add table inet ae_peer_track\nadd chain inet ae_peer_track input { type filter hook input priority 0; policy accept; }\nadd rule inet ae_peer_track input ct state established,related counter accept\n")?;
    let sync_process = f.spawn(
        Some(server),
        "/usr/sbin/conntrackd",
        &["-C", sync.to_str().unwrap()],
        None,
    )?;
    let election = dir.join("keepalived.conf");
    fs::write(&election,"global_defs {\n router_id AEGIS_DIAGNOSTIC\n vrrp_version 3\n}\nvrrp_instance PEER {\n state BACKUP\n interface pwan\n virtual_router_id 61\n priority 200\n advert_int 1\n nopreempt\n unicast_src_ip 192.0.2.2\n unicast_peer {\n 192.0.2.1\n }\n virtual_ipaddress {\n 192.0.2.254/24\n }\n}\n")?;
    let pid = dir.join("keepalived.pid");
    let vpid = dir.join("vrrp.pid");
    let peer_vrrp = f.spawn(
        Some(server),
        "/usr/sbin/keepalived",
        &[
            "--dont-fork",
            "--log-console",
            "--use-file",
            election.to_str().unwrap(),
            "--pid",
            pid.to_str().unwrap(),
            "--vrrp_pid",
            vpid.to_str().unwrap(),
        ],
        None,
    )?;
    wait_for("peer VRRP master", 10, || has_vip(Some(server)))?;
    apply_service_firewall(&c, p)?;
    apply(&c, p, Path::new(PRODUCT_ROOT))?;
    let generation = generation_for(&c, p)?;
    let root_sync = generation.join("conntrackd.conf");
    wait_for("root VRRP backup", 8, || {
        Ok(has_vip(Some(server))? && !has_vip(None)?)
    })?;
    let ns = server.to_string();
    thread::spawn(move || -> Result<()> {
        enter(&ns)?;
        let sink = UdpSocket::bind("203.0.113.9:47002")?;
        let source = UdpSocket::bind("192.0.2.2:47001")?;
        sink.set_read_timeout(Some(Duration::from_secs(2)))?;
        source.set_read_timeout(Some(Duration::from_secs(2)))?;
        source.send_to(b"ha-state", "203.0.113.9:47002")?;
        let mut bytes = [0u8; 32];
        let (n, from) = sink.recv_from(&mut bytes)?;
        sink.send_to(&bytes[..n], from)?;
        source.recv(&mut bytes)?;
        Ok(())
    })
    .join()
    .map_err(|_| anyhow::anyhow!("HA state fixture failed"))??;
    wait_for("FTFW external conntrack cache replication", 15, || {
        let cache = run(
            "/usr/sbin/conntrackd",
            &["-C", root_sync.to_str().unwrap(), "-e"],
        )?;
        Ok(String::from_utf8_lossy(&cache).contains("sport=47001"))
    })?;
    f.stop(peer_vrrp)?;
    wait_for("root VRRP promotion", 10, || has_vip(None))?;
    let promotion = wait_for("promotion hook commits replicated kernel state", 10, || {
        Ok(run(
            "/usr/sbin/conntrack",
            &["-L", "-p", "udp", "--sport", "47001"],
        )
        .is_ok_and(|output| String::from_utf8_lossy(&output).contains("src=192.0.2.2")))
    });
    if let Err(error) = promotion {
        // Preserve the failed automatic-promotion result. The explicit helper
        // invocation below is diagnostic only and can never turn it into a pass.
        println!("HA_AUTOMATIC_PROMOTION_FAILED: {error:#}");
        product_log_diagnostics();
        if let Ok(observed) = status(&c, p, Path::new(PRODUCT_ROOT), true) {
            println!("HA_PRODUCT_STATUS {observed}");
        }
        for operation in ["-e", "-i", "-s"] {
            match run(
                "/usr/sbin/conntrackd",
                &["-C", root_sync.to_str().unwrap(), operation],
            ) {
                Ok(output) => println!(
                    "HA_CACHE {operation}: {}",
                    String::from_utf8_lossy(&output[..output.len().min(8000)])
                ),
                Err(error) => println!("HA_CACHE {operation} ERROR: {error:#}"),
            }
        }
        let manual = run(
            "/usr/bin/aegis",
            &[
                "advanced-ha-transition",
                "--config",
                root_sync.to_str().unwrap(),
                "--state",
                "master",
            ],
        );
        match manual {
            Ok(output) => println!(
                "HA_DIAGNOSTIC_ONLY_MANUAL_HELPER OK {}",
                String::from_utf8_lossy(&output[..output.len().min(8000)])
            ),
            Err(error) => println!("HA_DIAGNOSTIC_ONLY_MANUAL_HELPER ERROR: {error:#}"),
        }
        match run(
            "/usr/sbin/conntrack",
            &["-L", "-p", "udp", "--sport", "47001"],
        ) {
            Ok(output) => println!(
                "HA_DIAGNOSTIC_ONLY_POST_HELPER_KERNEL {}",
                String::from_utf8_lossy(&output)
            ),
            Err(error) => println!("HA_DIAGNOSTIC_ONLY_POST_HELPER_KERNEL ERROR: {error:#}"),
        }
        return Err(error);
    }
    stop_owned(Path::new(PRODUCT_ROOT))?;
    ensure!(!has_vip(None)?, "stop must withdraw owned VIP");
    f.stop(sync_process)?;
    println!("PASS unicast VRRP backup/promotion, FTFW peer cache replication and promotion-to-kernel commit; split-brain and end-to-end flow continuity are separate gates");
    Ok(())
}

fn audit_queue_depth(c: &AdvancedConfig, p: &Policy) -> Result<u64> {
    let control = generation_for(c, p)?.join("syslog.ctl");
    let output = run(
        "/usr/sbin/syslog-ng-ctl",
        &["stats", "--control", control.to_str().unwrap()],
    )?;
    let statistics = std::str::from_utf8(&output)?;
    let mut depths = Vec::new();
    for line in statistics.lines() {
        let fields: Vec<_> = line.split(';').collect();
        if fields.len() == 6
            && fields[0].starts_with("dst.")
            && fields[3] == "a"
            && matches!(fields[4], "queued" | "stored")
        {
            // This isolated configuration has exactly one destination. Some
            // legacy syslog-ng control interfaces name this gauge `stored`.
            depths.push(fields[5].parse::<u64>()?);
        }
    }
    ensure!(
        depths.len() == 1,
        "expected one active audit destination queue gauge: {statistics}"
    );
    Ok(depths[0])
}

fn test_audit_export(f: &mut Fixture, server: &str, p: &Policy) -> Result<()> {
    // This case must also work in a fresh fixture when selected without NTS.
    let dir = peer_tls_material(f)?;
    let ca = dir.join("ca.pem");
    let cert = dir.join("server.pem");
    let key = dir.join("server.key");
    let args = [
        "s_server",
        "-accept",
        "192.0.2.2:6514",
        "-cert",
        cert.to_str().unwrap(),
        "-key",
        key.to_str().unwrap(),
        "-quiet",
        "-ign_eof",
    ];
    let collector = f.spawn(Some(server), "/usr/bin/openssl", &args, None)?;
    // Establish collector TLS/data behavior independently before using it to
    // judge the product. This client requires the exact IP and diagnostic CA;
    // no verification bypass or unauthenticated plaintext control is used.
    let control = f.spawn(
        None,
        "/usr/bin/openssl",
        &[
            "s_client",
            "-connect",
            "192.0.2.2:6514",
            "-CAfile",
            ca.to_str().unwrap(),
            "-verify_ip",
            "192.0.2.2",
            "-verify_return_error",
            "-quiet",
            "-ign_eof",
        ],
        None,
    )?;
    let input = f.processes[control]
        .child
        .stdin
        .as_mut()
        .context("diagnostic TLS client stdin pipe is absent")?;
    input.write_all(b"aegis-independent-tls-collector-control\n")?;
    input.flush()?;
    wait_for("independent authenticated TLS collector control", 8, || {
        Ok(fs::read_to_string(&f.processes[collector].log)?
            .contains("aegis-independent-tls-collector-control"))
    })?;
    f.stop(control)?;
    println!("PASS independent TLS collector control with exact IP verification and retained stdin; no product audit verdict inferred");
    let mut c = AdvancedConfig::default();
    c.logging = RemoteLogging {
        enabled: true,
        host: "192.0.2.2".into(),
        port: 6514,
        tls: true,
        server_name: "192.0.2.2".into(),
        trusted_ca_certificates_pem: vec![fs::read_to_string(ca)?],
    };
    apply_service_firewall(&c, p)?;
    apply(&c, p, Path::new(PRODUCT_ROOT))?;
    let write_record = |token: &str| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open("/var/lib/aegis/controller/audit.jsonl")?;
        writeln!(file, "{{\"native_audit_probe\":\"{token}\"}}")?;
        file.sync_all()?;
        Ok(())
    };
    write_record("aegis-tls-audit-first")?;
    let delivery = wait_for("authenticated TLS audit delivery", 15, || {
        Ok(fs::read_to_string(&f.processes[collector].log)?.contains("aegis-tls-audit-first"))
    });
    if let Err(error) = delivery {
        println!("AUDIT_FIRST_DELIVERY_FAILED: {error:#}");
        product_log_diagnostics();
        let source = Path::new("/var/lib/aegis/controller/audit.jsonl");
        let source_metadata = fs::metadata(source);
        if let Ok(metadata) = &source_metadata {
            println!(
                "AUDIT_SOURCE dev={} inode={} bytes={} uid={} gid={} mode={:o}",
                metadata.dev(),
                metadata.ino(),
                metadata.len(),
                metadata.uid(),
                metadata.gid(),
                metadata.mode()
            );
        }
        if let Ok(observed) = status(&c, p, Path::new(PRODUCT_ROOT), true) {
            println!("AUDIT_PRODUCT_STATUS {observed}");
            if let Some(pid) = observed["services"]
                .as_array()
                .and_then(|services| {
                    services
                        .iter()
                        .find(|service| service["id"] == "audit-export")
                })
                .and_then(|service| service["pid"].as_u64())
            {
                if let (Ok(entries), Ok(source)) =
                    (fs::read_dir(format!("/proc/{pid}/fd")), &source_metadata)
                {
                    for entry in entries.filter_map(|entry| entry.ok()).take(128) {
                        if fs::metadata(entry.path()).is_ok_and(|metadata| {
                            metadata.dev() == source.dev() && metadata.ino() == source.ino()
                        }) {
                            let path = PathBuf::from(format!(
                                "/proc/{pid}/fdinfo/{}",
                                entry.file_name().to_string_lossy()
                            ));
                            println!(
                                "AUDIT_SOURCE_FD {} {:?}",
                                entry.path().display(),
                                log_tail(&path, 2048)
                            );
                        }
                    }
                }
            }
        }
        let collector_pid = f.processes[collector].child.id();
        println!(
            "AUDIT_COLLECTOR pid={collector_pid} state={:?} executable={:?} netns={:?}",
            f.processes[collector].child.try_wait(),
            fs::read_link(format!("/proc/{collector_pid}/exe")),
            fs::read_link(format!("/proc/{collector_pid}/ns/net"))
        );
        for table in ["tcp", "tcp6"] {
            println!(
                "AUDIT_COLLECTOR_{table} {:?}",
                log_tail(
                    Path::new(&format!("/proc/{collector_pid}/net/{table}")),
                    8000
                )
            );
        }
        if let Ok(generation) = generation_for(&c, p) {
            let control = generation.join("syslog.ctl");
            match run(
                "/usr/sbin/syslog-ng-ctl",
                &["stats", "--control", control.to_str().unwrap()],
            ) {
                Ok(output) => println!(
                    "AUDIT_SOURCE_DESTINATION_STATS {}",
                    String::from_utf8_lossy(&output[..output.len().min(16000)])
                ),
                Err(error) => println!("AUDIT_SOURCE_DESTINATION_STATS ERROR: {error:#}"),
            }
        }
        return Err(error);
    }
    let old_generation = generation_for(&c, p)?;
    let old_stderr = old_generation.join("logs/audit-export.stderr.log");
    let diagnostic_offset = fs::metadata(&old_stderr)?.len();
    f.stop(collector)?;
    // TLS over TCP has no application-level delivery acknowledgement. A write
    // racing the peer's shutdown may enter a socket buffer before the sender
    // observes the disconnect. Use an explicitly unqualified control record
    // to expose that transition before testing the offline queue itself.
    write_record("aegis-tls-audit-disconnect-control")?;
    wait_for(
        "audit destination observed collector disconnect",
        15,
        || {
            let mut file = fs::File::open(&old_stderr)?;
            file.seek(SeekFrom::Start(diagnostic_offset))?;
            let mut diagnostics = String::new();
            file.take(64 * 1024).read_to_string(&mut diagnostics)?;
            Ok(diagnostics.contains("Syslog connection broken"))
        },
    )?;
    let before_queue = audit_queue_depth(&c, p)?;
    write_record("aegis-tls-audit-queued")?;
    wait_for("durable offline audit queue", 10, || {
        Ok(audit_queue_depth(&c, p)? > before_queue)
    })?;
    let queued_before_restart = audit_queue_depth(&c, p)?;
    println!("AUDIT_QUEUE_OFFLINE messages={queued_before_restart}");
    // Keep the collector absent throughout the actual generation transaction,
    // so no early reconnect can consume the record before restart is tested.
    c.time.max_step_seconds = 2;
    apply(&c, p, Path::new(PRODUCT_ROOT))?;
    let queued_after_restart = audit_queue_depth(&c, p)?;
    ensure!(
        queued_after_restart >= queued_before_restart,
        "audit generation restart lost pending queue records"
    );
    println!("AUDIT_QUEUE_RESTARTED messages={queued_after_restart}");
    let replacement = f.spawn(Some(server), "/usr/bin/openssl", &args, None)?;
    wait_for(
        "queued audit delivery after service generation change",
        // The shipped destination retains syslog-ng's 60-second reopen delay.
        75,
        || Ok(fs::read_to_string(&f.processes[replacement].log)?.contains("aegis-tls-audit-queued")),
    )?;
    wait_for(
        "audit queue drained after authenticated delivery",
        10,
        || Ok(audit_queue_depth(&c, p)? == 0),
    )?;
    ensure!(
        !fs::read_to_string(&f.processes[replacement].log)?.contains("aegis-tls-audit-first"),
        "source position reset replayed old audit records"
    );
    stop_owned(Path::new(PRODUCT_ROOT))?;
    f.stop(replacement)?;
    println!("PASS custom-CA authenticated TLS audit delivery, durable offline queue and source-position preservation across generation change");
    Ok(())
}

#[test]
#[ignore = "dedicated guest, diagnostic Kea root, pristine child namespace and private mounts only"]
fn guest_operational_services_peer_gate() -> Result<()> {
    let case = std::env::var("AEGIS_NATIVE_SERVICES_CASE").ok();
    ensure!(
        case.as_deref().is_none_or(|value| matches!(
            value,
            "nts" | "routing" | "dhcp" | "pd" | "ha" | "audit"
        )),
        "unknown diagnostic service case"
    );
    let selected = |name: &str| case.as_deref().is_none_or(|value| value == name);
    let work = tempfile::Builder::new()
        .prefix("ae-as-")
        .tempdir_in("/run")?;
    guarded_mounts(work.path())?;
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o711))?;
    let server = format!("as-server-{}", std::process::id());
    let client = format!("as-client-{}", std::process::id());
    let mut fixture = Fixture {
        work: work.path().into(),
        namespaces: vec![server.clone(), client.clone()],
        processes: vec![],
        passed: false,
    };
    for ns in [&server, &client] {
        ip(&["netns", "add", ns])?;
        peer_ip(ns, &["link", "set", "lo", "up"])?;
    }
    ip(&["link", "set", "lo", "up"])?;
    veth(
        "wan0",
        "pwan",
        &server,
        "192.0.2.1/24",
        "192.0.2.2/24",
        "2001:db8:2::1/64",
        "2001:db8:2::2/64",
    )?;
    veth(
        "lan0",
        "plan",
        &client,
        "192.168.50.1/24",
        "192.168.50.2/24",
        "2001:db8:50::1/64",
        "2001:db8:50::2/64",
    )?;
    veth(
        "ospf0",
        "pospf",
        &server,
        "10.33.0.1/30",
        "10.33.0.2/30",
        "2001:db8:33::1/64",
        "2001:db8:33::2/64",
    )?;
    veth(
        "sync0",
        "psync",
        &server,
        "198.51.101.1/30",
        "198.51.101.2/30",
        "2001:db8:101::1/64",
        "2001:db8:101::2/64",
    )?;
    peer_ip(
        &server,
        &["route", "add", "192.168.50.0/24", "via", "192.0.2.1"],
    )?;
    peer_ip(&client, &["route", "add", "default", "via", "192.168.50.1"])?;
    fs::write("/proc/sys/net/ipv4/ip_forward", "1\n")?;
    fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1\n")?;
    let mut p = Policy::example();
    p.interfaces = vec![
        Interface {
            name: "wan0".into(),
            zone: "wan".into(),
            addresses: vec!["192.0.2.1/24".into(), "2001:db8:2::1/64".into()],
            dhcp_client: false,
        },
        Interface {
            name: "lan0".into(),
            zone: "lan".into(),
            addresses: vec!["192.168.50.1/24".into(), "2001:db8:50::1/64".into()],
            dhcp_client: false,
        },
        Interface {
            name: "ospf0".into(),
            zone: "dmz".into(),
            addresses: vec!["10.33.0.1/30".into(), "2001:db8:33::1/64".into()],
            dhcp_client: false,
        },
        Interface {
            name: "sync0".into(),
            zone: "dmz".into(),
            addresses: vec!["198.51.101.1/30".into(), "2001:db8:101::1/64".into()],
            dhcp_client: false,
        },
    ];
    if selected("nts") {
        test_nts(&mut fixture, &server, &p)?;
    }
    if selected("routing") {
        // Remove the static diagnostic relay route so BGP must supply it itself.
        peer_ip(
            &server,
            &["route", "delete", "192.168.50.0/24", "via", "192.0.2.1"],
        )?;
        test_routing(&mut fixture, &server, &p)?;
        peer_ip(
            &server,
            &["route", "add", "192.168.50.0/24", "via", "192.0.2.1"],
        )?;
    }
    if selected("dhcp") || selected("pd") {
        let kea = PathBuf::from(
            std::env::var("AEGIS_KEA_ROOT").context("verified diagnostic Kea root is required")?,
        );
        ensure!(kea.is_absolute(), "diagnostic Kea root must be absolute");
        if selected("dhcp") {
            test_dhcp_and_ra(&mut fixture, &server, &client, &p, &kea)?;
        }
        if selected("pd") {
            test_pd(&mut fixture, &server, &client, &p, &kea)?;
        }
    }
    if selected("ha") {
        test_ha(&mut fixture, &server, &p)?;
    }
    if selected("audit") {
        test_audit_export(&mut fixture, &server, &p)?;
    }
    fixture.passed = true;
    if let Some(case) = case {
        println!("AEGIS_NATIVE_ADVANCED_SERVICE_CASE_PASS case={case} full_suite=0");
    } else {
        println!("AEGIS_NATIVE_ADVANCED_SERVICES_PASS nts=1 bgp=1 ospf=1 dhcp_relay=1 dhcpv6=1 ra_modes=1 independent_family_switches=1 ra_only_no_udp547=1 stateless_no_ra_information=1 ipv6_empty_dns_default=1 ipv6_dns_suppression=1 advertised_link_local_dns_query=1 prefix_delegation=1 persistent_pd_identity=1 vrrp_promotion=1 conntrack_replication_commit=1 product_firewall=1 tls_audit_durable=1");
    }
    Ok(())
}
