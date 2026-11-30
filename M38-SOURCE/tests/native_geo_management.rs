//! Guarded guest proof of Geo administration exceptions and ordinary source ACLs.
use aegis::{
    geo,
    policy::{Interface, Policy},
};
use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream},
    os::fd::{AsRawFd, FromRawFd},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

fn run(binary: &str, args: &[&str]) -> Result<Vec<u8>> {
    aegis::utm::run_native(
        Path::new(binary),
        &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        20,
    )
    .with_context(|| format!("native Geo management fixture command {binary} {args:?}"))
}
fn ip(args: &[&str]) -> Result<Vec<u8>> {
    run("/usr/sbin/ip", args)
}
fn peer(ns: &str, args: &[&str]) -> Result<Vec<u8>> {
    let mut values = vec!["netns", "exec", ns, "/usr/sbin/ip"];
    values.extend_from_slice(args);
    ip(&values)
}
fn nft(text: &str) -> Result<()> {
    let mut file = tempfile::Builder::new()
        .prefix("geo-mgmt-")
        .tempfile_in("/run")?;
    file.write_all(text.as_bytes())?;
    file.flush()?;
    for check in [true, false] {
        let mut args = Vec::new();
        if check {
            args.push("--check");
        }
        args.extend([
            "--file",
            file.path().to_str().context("invalid fixture path")?,
        ]);
        if let Err(error) = run("/usr/sbin/nft", &args) {
            bail!(
                "native management firewall rejected: {error:#}; controlled fixture text:\n{text}"
            );
        }
    }
    Ok(())
}
fn apply(policy: &Policy, state: &Path) -> Result<()> {
    let mut text = aegis::policy::compile_nft(policy, &[], 0).map_err(anyhow::Error::msg)?;
    text.push_str(&geo::compile_policy_or_recover(state, policy)?.nft);
    nft(&text)
}
struct Cleanup {
    names: Vec<String>,
    passed: bool,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        if !self.passed {
            for args in [vec!["list", "ruleset"]] {
                if let Ok(bytes) = run("/usr/sbin/nft", &args) {
                    println!(
                        "MANAGEMENT_FIREWALL_DIAGNOSTIC\n{}",
                        String::from_utf8_lossy(&bytes)
                    );
                }
            }
            for namespace in
                std::iter::once(None).chain(self.names.iter().map(|s| Some(s.as_str())))
            {
                for args in [
                    vec!["address", "show"],
                    vec!["route", "show"],
                    vec!["-6", "route", "show"],
                    vec!["neigh", "show"],
                ] {
                    let bytes = if let Some(ns) = namespace {
                        peer(ns, &args)
                    } else {
                        ip(&args)
                    };
                    if let Ok(bytes) = bytes {
                        println!(
                            "MANAGEMENT_NETWORK_DIAGNOSTIC {namespace:?} {args:?}\n{}",
                            String::from_utf8_lossy(&bytes)
                        );
                    }
                }
            }
        }
        for ns in &self.names {
            let _ = ip(&["netns", "delete", ns]);
        }
    }
}
struct Service {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}
impl Service {
    fn in_namespace(namespace: &str, address: &str, port: u16) -> Result<Self> {
        let namespace = namespace.to_string();
        let address = address.to_string();
        thread::spawn(move || -> Result<Self> {
            let file = fs::File::open(format!("/run/netns/{namespace}"))?;
            ensure!(
                unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } == 0,
                "peer service setns failed"
            );
            Self::new(&address, port)
        })
        .join()
        .map_err(|_| anyhow::anyhow!("peer service thread panicked"))?
    }
    fn new(address: &str, port: u16) -> Result<Self> {
        let listener = TcpListener::bind((address, port))?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let worker = thread::spawn(move || -> Result<()> {
            while !stopped.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut connection, _)) => {
                        connection.set_read_timeout(Some(Duration::from_secs(2)))?;
                        connection.set_write_timeout(Some(Duration::from_secs(2)))?;
                        let mut byte = [0];
                        if connection.read_exact(&mut byte).is_ok() {
                            let _ = connection.write_all(&[(port % 251) as u8]);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        });
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
fn sockaddr(address: IpAddr, port: u16) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let length = match address {
        IpAddr::V4(address) => {
            let value = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(address.octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write(
                    (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                    value,
                );
            }
            std::mem::size_of_val(&value)
        }
        IpAddr::V6(address) => {
            let value = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as u16,
                sin6_port: port.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: address.octets(),
                },
                sin6_scope_id: 0,
            };
            unsafe {
                std::ptr::write(
                    (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                    value,
                );
            }
            std::mem::size_of_val(&value)
        }
    };
    (storage, length as libc::socklen_t)
}
fn connect(ns: &str, source: &str, target: &str, port: u16) -> Result<bool> {
    connect_expected(ns, source, target, port, port)
}
fn connect_expected(
    ns: &str,
    source: &str,
    target: &str,
    port: u16,
    service_port: u16,
) -> Result<bool> {
    let ns = ns.to_string();
    let source = source.parse::<IpAddr>()?;
    let target = target.parse::<IpAddr>()?;
    thread::spawn(move || -> Result<bool> {
        let namespace = fs::File::open(format!("/run/netns/{ns}"))?;
        ensure!(
            unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } == 0,
            "client setns failed"
        );
        let fd = unsafe {
            libc::socket(
                if source.is_ipv4() {
                    libc::AF_INET
                } else {
                    libc::AF_INET6
                },
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        ensure!(fd >= 0, "client socket failed");
        let mut socket = unsafe { TcpStream::from_raw_fd(fd) };
        let (local, local_len) = sockaddr(source, 0);
        ensure!(
            unsafe {
                libc::bind(
                    fd,
                    (&local as *const libc::sockaddr_storage).cast(),
                    local_len,
                )
            } == 0,
            "client bind failed: {}",
            std::io::Error::last_os_error()
        );
        let (remote, remote_len) = sockaddr(target, port);
        if unsafe {
            libc::connect(
                fd,
                (&remote as *const libc::sockaddr_storage).cast(),
                remote_len,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            ensure!(
                error.raw_os_error() == Some(libc::EINPROGRESS),
                "client connect failed: {error}"
            );
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll, 1, 2500) };
            ensure!(ready >= 0, "client poll failed");
            if ready == 0 {
                return Ok(false);
            }
            let mut code = 0i32;
            let mut length = std::mem::size_of_val(&code) as libc::socklen_t;
            ensure!(
                unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut code as *mut i32).cast(),
                        &mut length,
                    )
                } == 0,
                "client socket result failed"
            );
            if matches!(
                code,
                libc::ECONNREFUSED | libc::ETIMEDOUT | libc::EHOSTUNREACH
            ) {
                return Ok(false);
            }
            ensure!(code == 0, "client socket error {code}");
        }
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.write_all(b"M")?;
        let mut byte = [0];
        socket.read_exact(&mut byte)?;
        ensure!(byte == [(service_port % 251) as u8], "wrong management fixture service; requested port {port}, expected service {service_port}, received tag {}",byte[0]);
        Ok(true)
    })
    .join()
    .map_err(|_| anyhow::anyhow!("management client panicked"))?
}
fn counter(table: &str, chain: &str, comment: &str) -> Result<u64> {
    let args = if chain == "*" {
        vec!["-j", "list", "table", "inet", table]
    } else {
        vec!["-j", "list", "chain", "inet", table, chain]
    };
    let data: Value = serde_json::from_slice(&run("/usr/sbin/nft", &args)?)?;
    Ok(data["nftables"]
        .as_array()
        .context("missing nft rules")?
        .iter()
        .filter(|v| v["rule"]["comment"] == comment)
        .flat_map(|v| v["rule"]["expr"].as_array().into_iter().flatten())
        .filter_map(|v| v["counter"]["packets"].as_u64())
        .sum())
}

#[test]
#[ignore = "dedicated marked appliance guest and pristine child network namespace only"]
fn guest_geo_management_preserves_exact_administration_without_acl_bypass() -> Result<()> {
    ensure!(
        std::env::var("AEGIS_NATIVE_GEO_MANAGEMENT").as_deref() == Ok("1"),
        "explicit guest opt-in required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "initial namespace is forbidden"
    );
    let initial: Value = serde_json::from_slice(&ip(&["-j", "link", "show"])?)?;
    let defaults = [
        "lo",
        "sit0",
        "tunl0",
        "gre0",
        "gretap0",
        "erspan0",
        "ip6tnl0",
        "ip6gre0",
        "ip6gretap0",
        "ip6erspan0",
    ];
    ensure!(
        initial
            .as_array()
            .context("missing interface inventory")?
            .iter()
            .all(|v| defaults.contains(&v["ifname"].as_str().unwrap_or(""))
                && !v["flags"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "UP"))),
        "pristine child namespace required"
    );
    let lan = format!("gm-lan-{}", std::process::id());
    let wan = format!("gm-wan-{}", std::process::id());
    let mut cleanup = Cleanup {
        names: vec![lan.clone(), wan.clone()],
        passed: false,
    };
    for ns in [&lan, &wan] {
        ip(&["netns", "add", ns])?;
        peer(ns, &["link", "set", "lo", "up"])?;
    }
    ip(&["link", "set", "lo", "up"])?;
    for (device, peer_device, ns, local4, remote4, local6, remote6) in [
        (
            "lan0",
            "lp0",
            &lan,
            "192.168.50.1/24",
            "192.168.50.2/24",
            "2001:db8:50::1/64",
            "2001:db8:50::2/64",
        ),
        (
            "wan0",
            "wp0",
            &wan,
            "192.0.2.1/24",
            "192.0.2.2/24",
            "2001:db8:2::1/64",
            "2001:db8:2::2/64",
        ),
    ] {
        ip(&[
            "link",
            "add",
            device,
            "type",
            "veth",
            "peer",
            "name",
            peer_device,
        ])?;
        ip(&["link", "set", peer_device, "netns", ns])?;
        ip(&["address", "add", local4, "dev", device])?;
        ip(&["-6", "address", "add", local6, "dev", device, "nodad"])?;
        ip(&["link", "set", device, "up"])?;
        peer(ns, &["address", "add", remote4, "dev", peer_device])?;
        peer(
            ns,
            &["-6", "address", "add", remote6, "dev", peer_device, "nodad"],
        )?;
        peer(ns, &["link", "set", peer_device, "up"])?;
        peer(
            ns,
            &[
                "route",
                "add",
                "default",
                "via",
                local4.split('/').next().unwrap(),
            ],
        )?;
        peer(
            ns,
            &[
                "-6",
                "route",
                "add",
                "default",
                "via",
                local6.split('/').next().unwrap(),
            ],
        )?;
    }
    peer(&lan, &["address", "add", "192.168.50.3/24", "dev", "lp0"])?;
    peer(
        &lan,
        &[
            "-6",
            "address",
            "add",
            "2001:db8:50::3/64",
            "dev",
            "lp0",
            "nodad",
        ],
    )?;
    let mut services = Vec::new();
    for address in ["192.168.50.1", "2001:db8:50::1"] {
        for port in [22, 8443, 9443] {
            services.push(Service::new(address, port)?);
        }
    }
    services.push(Service::in_namespace(&wan, "192.0.2.2", 8443)?);
    services.push(Service::in_namespace(&wan, "2001:db8:2::2", 8443)?);
    fs::write("/proc/sys/net/ipv4/ip_forward", "1\n")?;
    fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1\n")?;
    let state = tempfile::Builder::new()
        .prefix("gm-state-")
        .tempdir_in("/run")?;
    let mut policy = Policy::example();
    policy.interfaces = vec![
        Interface {
            name: "lan0".into(),
            zone: "lan".into(),
            addresses: vec!["192.168.50.1/24".into(), "2001:db8:50::1/64".into()],
            dhcp_client: false,
        },
        Interface {
            name: "wan0".into(),
            zone: "wan".into(),
            addresses: vec!["192.0.2.1/24".into(), "2001:db8:2::1/64".into()],
            dhcp_client: false,
        },
    ];
    policy.management.networks = vec!["192.168.50.2/32".into(), "2001:db8:50::2/128".into()];
    policy.nat.clear();
    let mut other = policy.rules[0].clone();
    other.id = "diagnostic-other-port".into();
    other.name = "Diagnostic non-management control".into();
    other.chain = "input".into();
    other.family = "inet".into();
    other.source.clear();
    other.out_interface.clear();
    other.protocol = "tcp".into();
    other.destination_ports = vec![9443];
    let mut transit = policy.rules[0].clone();
    transit.id = "diagnostic-transit".into();
    transit.name = "Diagnostic routed administration-port control".into();
    transit.family = "inet".into();
    transit.source.clear();
    transit.protocol = "tcp".into();
    transit.destination_ports = vec![8443];
    policy.rules = vec![other, transit];
    apply(&policy, state.path())?;
    for (source, target) in [
        ("192.168.50.2", "192.168.50.1"),
        ("2001:db8:50::2", "2001:db8:50::1"),
    ] {
        ensure!(
            connect(&lan, source, target, 8443)?,
            "baseline HTTPS-port control failed"
        );
        ensure!(
            connect(&lan, source, target, 9443)?,
            "baseline ordinary allowed port failed"
        );
    }
    ensure!(
        connect(&lan, "192.168.50.2", "192.0.2.2", 8443)?,
        "baseline routed control failed"
    );
    ensure!(
        connect(&lan, "2001:db8:50::2", "2001:db8:2::2", 8443)?,
        "baseline routed IPv6 control failed"
    );
    let data4 = ["192.0.2.2", "192.168.50.3"]
        .into_iter()
        .map(|s| {
            let n = u32::from(s.parse::<Ipv4Addr>().unwrap());
            format!("{n},{n},ZZ,Known fixture peer\n")
        })
        .collect::<String>();
    let data6 = ["2001:db8:2::2", "2001:db8:50::3"]
        .into_iter()
        .map(|s| {
            let n = u128::from(s.parse::<Ipv6Addr>().unwrap());
            format!("{n},{n},ZZ,Known fixture peer\n")
        })
        .collect::<String>();
    let database4 = geo::import_csv(state.path(), data4.as_bytes(), Some(geo::GeoFamily::Ipv4))?;
    let database6 = geo::import_csv(state.path(), data6.as_bytes(), Some(geo::GeoFamily::Ipv6))?;
    policy.geo = geo::GeoConfig {
        enabled: true,
        database_sha256: Some(database4.sha256),
        ipv6_database_sha256: Some(database6.sha256),
        blocked_countries: vec![],
        unknown_action: geo::UnknownAction::Block,
        scopes: vec![
            geo::GeoScope {
                id: "all-input".into(),
                enabled: true,
                chain: geo::GeoChain::Input,
                direction: geo::GeoDirection::Inbound,
                interfaces: vec!["lan0".into(), "wan0".into()],
            },
            geo::GeoScope {
                id: "all-output".into(),
                enabled: true,
                chain: geo::GeoChain::Output,
                direction: geo::GeoDirection::Outbound,
                interfaces: vec!["lan0".into(), "wan0".into()],
            },
        ],
    };
    apply(&policy, state.path())?;
    ip(&["-6", "neigh", "flush", "dev", "lan0"])?;
    peer(&lan, &["-6", "neigh", "flush", "dev", "lp0"])?;
    for (source, target) in [
        ("192.168.50.2", "192.168.50.1"),
        ("2001:db8:50::2", "2001:db8:50::1"),
    ] {
        ensure!(
            connect(&lan, source, target, 8443)?,
            "Geo blocked authorized administration"
        );
        ensure!(
            !connect(&lan, source, target, 9443)?,
            "Geo exemption leaked to an ordinary port"
        );
        ensure!(
            !connect(&lan, source, target, 22)?,
            "disabled SSH became reachable"
        );
    }
    ensure!(
        !connect(&lan, "192.168.50.3", "192.168.50.1", 8443)?,
        "known Geo address bypassed management source ACL"
    );
    ensure!(
        !connect(&wan, "192.0.2.2", "192.168.50.1", 8443)?,
        "known Geo address bypassed management interface ACL"
    );
    ensure!(
        counter("aegis_geo", "input", "geo:protected-management")? > 0
            && counter("aegis_geo", "output", "geo:protected-management")? > 0,
        "management exceptions did not count both directions"
    );
    ensure!(
        counter("aegis_geo", "input", "geo:protected-management-nd")? > 0
            && counter("aegis_geo", "output", "geo:protected-management-nd")? > 0,
        "IPv6 management did not exercise neighbor discovery"
    );
    ensure!(
        counter("aegis", "input", "protected:management-source")? > 0,
        "ordinary source guard was not exercised after Geo"
    );
    ensure!(
        counter("aegis", "input", "protected:management-ingress")? > 0,
        "ordinary interface guard was not exercised after Geo"
    );
    println!("PASS unknown-block preserves authorized IPv4/IPv6 administration and required ND while normal source/interface guards and non-management Geo drops remain effective");
    policy.management.ssh_enabled = true;
    // This fixture tests admission around its own listener, not SSH login.
    // Supply a structurally valid public test key to retain policy validation.
    policy.management.ssh.authorized_keys = vec![
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea aegis-public-test-fixture".into(),
    ];
    apply(&policy, state.path())?;
    ensure!(
        connect(&lan, "192.168.50.2", "192.168.50.1", 22)?,
        "enabled SSH IPv4 failed"
    );
    ensure!(
        connect(&lan, "2001:db8:50::2", "2001:db8:50::1", 22)?,
        "enabled SSH IPv6 failed"
    );
    policy.management.networks[0] = "192.168.50.3/32".into();
    apply(&policy, state.path())?;
    ensure!(
        !connect(&lan, "192.168.50.2", "192.168.50.1", 8443)?,
        "revoked management source remained allowed"
    );
    ensure!(
        connect(&lan, "192.168.50.3", "192.168.50.1", 8443)?,
        "new management source failed"
    );
    println!("PASS enabled SSH and live management source permission changes");
    policy.management.networks[0] = "192.168.50.2/32".into();
    policy.raw = vec![aegis::policy::RawRule {
        id: "diagnostic-raw".into(),
        family: "inet".into(),
        interface: "lan0".into(),
        source: String::new(),
        destination: String::new(),
        protocol: "any".into(),
        action: "drop".into(),
        enabled: true,
    }];
    apply(&policy, state.path())?;
    for (source, target) in [
        ("192.168.50.2", "192.168.50.1"),
        ("2001:db8:50::2", "2001:db8:50::1"),
    ] {
        ensure!(
            connect(&lan, source, target, 8443)?,
            "raw DROP blocked authorized local administration"
        );
        ensure!(
            !connect(&lan, source, target, 9443)?,
            "raw management exception leaked to ordinary port"
        );
    }
    ensure!(
        !connect(&lan, "192.168.50.3", "192.168.50.1", 8443)?,
        "raw exception leaked to disallowed source"
    );
    ensure!(
        !connect(&lan, "192.168.50.2", "192.0.2.2", 8443)?,
        "raw exception leaked to routed administration-port traffic"
    );
    ensure!(
        counter("aegis", "raw_prerouting", "raw:diagnostic-raw")? > 0,
        "raw drop was not exercised"
    );
    println!("PASS broad raw DROP preserves exact local administration while ordinary ports, disallowed sources and transit remain subject to the rule");
    policy.raw[0].action = "notrack".into();
    apply(&policy, state.path())?;
    nft("table inet gm_track {\n chain observe {\n type filter hook prerouting priority -190; policy accept;\n iifname \"lan0\" ip saddr 192.168.50.2 tcp dport 8443 ct state untracked counter comment \"fixture:admin-untracked\"\n iifname \"lan0\" ip saddr 192.168.50.2 tcp dport 9443 ct state untracked counter comment \"fixture:ordinary-untracked\"\n }\n}\n")?;
    ensure!(
        connect(&lan, "192.168.50.2", "192.168.50.1", 8443)?,
        "NOTRACK altered protected administration"
    );
    ensure!(
        connect(&lan, "2001:db8:50::2", "2001:db8:50::1", 8443)?,
        "NOTRACK altered protected IPv6 administration"
    );
    ensure!(
        !connect(&lan, "192.168.50.2", "192.168.50.1", 9443)?,
        "non-management unknown traffic escaped Geo after NOTRACK"
    );
    ensure!(
        counter("gm_track", "observe", "fixture:admin-untracked")? == 0,
        "protected management lost connection tracking"
    );
    ensure!(
        counter("gm_track", "observe", "fixture:ordinary-untracked")? > 0,
        "ordinary traffic was accidentally exempted from NOTRACK"
    );
    nft("delete table inet gm_track\n")?;
    println!("PASS broad NOTRACK leaves management tracked and still applies to ordinary traffic");
    policy.raw.clear();
    policy.geo.enabled = false;
    policy.nat = vec![aegis::policy::NatRule {
        id: "diagnostic-redirect".into(),
        kind: "redirect".into(),
        source: String::new(),
        destination: String::new(),
        in_interface: "lan0".into(),
        out_interface: String::new(),
        protocol: "tcp".into(),
        destination_port: None,
        to_address: String::new(),
        to_port: Some(9443),
        enabled: true,
    }];
    apply(&policy, state.path())?;
    ensure!(
        connect(&lan, "192.168.50.2", "192.168.50.1", 8443)?,
        "broad local redirect captured authorized administration"
    );
    ensure!(
        connect_expected(&lan, "192.168.50.2", "192.168.50.1", 9444, 9443)?,
        "broad redirect stopped applying to non-management ports"
    );
    ensure!(
        connect_expected(&lan, "192.168.50.3", "192.168.50.1", 8443, 9443)?,
        "NAT management exception leaked to a disallowed source"
    );
    ensure!(
        connect_expected(&lan, "192.168.50.2", "192.0.2.2", 8443, 9443)?,
        "NAT management exception leaked to transit traffic"
    );
    policy.geo.enabled = true;
    apply(&policy, state.path())?;
    ensure!(
        connect(&lan, "192.168.50.2", "192.168.50.1", 8443)?,
        "Geo plus local redirect blocked administration"
    );
    ensure!(
        !connect(&lan, "192.168.50.2", "192.168.50.1", 9444)?,
        "redirected non-management unknown traffic escaped Geo"
    );
    println!("PASS broad DNAT redirect preserves only authorized local administration; distinct service responses prove ordinary ports, disallowed clients and transit still redirect");
    policy.nat.clear();
    policy.granular_rules = vec![aegis::granular_firewall::Rule {
        id: "diagnostic-output-deny".into(),
        name: "Diagnostic broad output drop".into(),
        chain: aegis::granular_firewall::Chain::Output,
        action: aegis::granular_firewall::Action::Drop,
        ..Default::default()
    }];
    apply(&policy, state.path())?;
    ip(&["-6", "neigh", "flush", "dev", "lan0"])?;
    peer(&lan, &["-6", "neigh", "flush", "dev", "lp0"])?;
    ensure!(
        connect(&lan, "192.168.50.2", "192.168.50.1", 8443)?,
        "broad granular output drop blocked management replies"
    );
    ensure!(
        connect(&lan, "2001:db8:50::2", "2001:db8:50::1", 8443)?,
        "broad granular output drop blocked IPv6 management or ND"
    );
    ensure!(
        !connect(&lan, "192.168.50.3", "192.168.50.1", 9443)?,
        "ordinary known-address service bypassed granular output drop"
    );
    ensure!(
        counter("aegis", "*", "granular:diagnostic-output-deny")? > 0,
        "ordinary reply did not reach granular output enforcement"
    );
    println!("AEGIS_NATIVE_GEO_MANAGEMENT_PASS ipv4=1 ipv6=1 nd=1 exact_ports=1 source_acl=1 interface_acl=1 ssh_toggle=1 live_permission_change=1 raw_drop=1 raw_notrack=1 dnat_guard=1 transit_boundary=1 output_granular_guard=1");
    drop(services);
    cleanup.passed = true;
    Ok(())
}
