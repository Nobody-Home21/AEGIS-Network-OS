//! Explicitly opt-in guest traffic qualification. This executable refuses the
//! initial network namespace and unmarked machines before its first mutation.
use aegis::{
    advanced, geo,
    policy::{Interface, Policy},
    qos,
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    net::UdpSocket,
    os::fd::AsRawFd,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn run(binary: &str, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        bail!(
            "{} {:?}: {}",
            binary,
            args,
            String::from_utf8_lossy(&out.stderr)
        )
    }
    Ok(out.stdout)
}
fn ip(args: &[&str]) -> Result<Vec<u8>> {
    run("/usr/sbin/ip", args)
}
fn nft(text: &str) -> Result<()> {
    for check in [true, false] {
        let mut c = Command::new("/usr/sbin/nft");
        if check {
            c.arg("--check");
        }
        let mut child = c
            .args(["--file", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(text.as_bytes())?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "nft compilation/application failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )
        }
    }
    Ok(())
}
fn enter(ns: &str) -> Result<()> {
    let f = fs::File::open(format!("/run/netns/{ns}"))?;
    if unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn socket_options(s: &UdpSocket, v6: bool, receive: bool) -> Result<()> {
    let value: libc::c_int = if receive { 1 } else { 2 };
    let (level, opt) = if v6 {
        (
            libc::IPPROTO_IPV6,
            if receive {
                libc::IPV6_RECVTCLASS
            } else {
                libc::IPV6_TCLASS
            },
        )
    } else {
        (
            libc::IPPROTO_IP,
            if receive {
                libc::IP_RECVTOS
            } else {
                libc::IP_TOS
            },
        )
    };
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            opt,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn server(ns: &str, bind: &str) -> Result<()> {
    let ns = ns.to_string();
    let bind = bind.to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<()> {
            enter(&ns)?;
            let socket = UdpSocket::bind(&bind)?;
            socket_options(&socket, bind.contains('['), true)?;
            socket.set_read_timeout(Some(Duration::from_secs(180)))?;
            tx.send(())?;
            loop {
                let mut data = [0u8; 128];
                let (_, peer) = match socket.peek_from(&mut data) {
                    Ok(v) => v,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        return Ok(())
                    }
                    Err(e) => return Err(e.into()),
                };
                let mut control = [0 as libc::c_long; 32];
                let mut iov = libc::iovec {
                    iov_base: data.as_mut_ptr().cast(),
                    iov_len: data.len(),
                };
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = std::mem::size_of_val(&control);
                let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
                if n < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                let mut tos = 0u8;
                unsafe {
                    let mut h = libc::CMSG_FIRSTHDR(&msg);
                    while !h.is_null() {
                        if (*h).cmsg_level == libc::IPPROTO_IP && (*h).cmsg_type == libc::IP_TOS {
                            tos = *libc::CMSG_DATA(h);
                        }
                        if (*h).cmsg_level == libc::IPPROTO_IPV6
                            && (*h).cmsg_type == libc::IPV6_TCLASS
                        {
                            tos = *(libc::CMSG_DATA(h).cast::<libc::c_int>()) as u8;
                        }
                        h = libc::CMSG_NXTHDR(&msg, h);
                    }
                }
                let mut reply = vec![tos];
                reply.extend_from_slice(&data[..n as usize]);
                socket.send_to(&reply, peer)?;
            }
        })();
        if let Err(error) = result {
            eprintln!("UDP_SERVER_DIAGNOSTIC {ns} {bind}: {error:#}");
        }
    });
    rx.recv_timeout(Duration::from_secs(5))
        .context("UDP fixture server did not start")?;
    Ok(())
}
struct Client {
    tx: mpsc::Sender<u64>,
    rx: mpsc::Receiver<Result<Option<u8>>>,
}
impl Client {
    fn new(ns: &str, local: &str, peer: &str) -> Result<Self> {
        let ns = ns.to_string();
        let local = local.to_string();
        let peer = peer.to_string();
        let (tx, commands) = mpsc::channel::<u64>();
        let (replies, rx) = mpsc::channel();
        let (ready, wait) = mpsc::channel();
        thread::spawn(move || -> Result<()> {
            enter(&ns)?;
            let s = UdpSocket::bind(&local)?;
            socket_options(&s, local.contains('['), false)?;
            s.connect(&peer)?;
            s.set_read_timeout(Some(Duration::from_secs(2)))?;
            ready.send(())?;
            for nonce in commands {
                let payload = nonce.to_be_bytes();
                let reply = (|| -> Result<Option<u8>> {
                    s.send(&payload)?;
                    let started = Instant::now();
                    let mut data = [0u8; 128];
                    loop {
                        let Some(left) = Duration::from_secs(2).checked_sub(started.elapsed())
                        else {
                            return Ok(None);
                        };
                        if left.is_zero() {
                            return Ok(None);
                        }
                        s.set_read_timeout(Some(left))?;
                        match s.recv(&mut data) {
                            Ok(n) if n == 9 && data[1..9] == payload => return Ok(Some(data[0])),
                            Ok(_) => continue, // Discard an old reply after a readiness retry.
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                return Ok(None)
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                })();
                replies.send(reply)?;
            }
            Ok(())
        });
        wait.recv_timeout(Duration::from_secs(5))
            .context("UDP fixture client did not start")?;
        Ok(Self { tx, rx })
    }
    fn exchange(&self, nonce: u64) -> Result<Option<u8>> {
        self.tx.send(nonce)?;
        self.rx.recv_timeout(Duration::from_secs(5))?
    }
}
fn baseline_diagnostics(wan: &str, lan: &str) {
    for namespace in [None, Some(wan), Some(lan)] {
        for args in [
            vec!["-s", "link", "show"],
            vec!["address", "show"],
            vec!["route", "show"],
            vec!["-6", "route", "show"],
            vec!["neigh", "show"],
            vec!["rule", "show"],
        ] {
            let mut command = Vec::new();
            if let Some(ns) = namespace {
                command.extend(["netns", "exec", ns, "/usr/sbin/ip"]);
            }
            command.extend(args);
            match ip(&command) {
                Ok(bytes) => println!(
                    "BASELINE_DIAGNOSTIC {command:?}\n{}",
                    String::from_utf8_lossy(&bytes)
                ),
                Err(error) => println!("BASELINE_DIAGNOSTIC {command:?}: {error}"),
            }
        }
    }
    for args in [
        vec!["list", "ruleset"],
        vec!["list", "table", "inet", "ae_native_fixture"],
    ] {
        if let Ok(bytes) = run("/usr/sbin/nft", &args) {
            println!("BASELINE_NFT {args:?}\n{}", String::from_utf8_lossy(&bytes));
        }
    }
    for path in [
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        "/proc/sys/net/ipv4/conf/wan0/rp_filter",
        "/proc/sys/net/ipv4/conf/lan0/rp_filter",
        "/proc/sys/net/ipv6/conf/all/forwarding",
    ] {
        println!("BASELINE_SYSCTL {path}: {:?}", fs::read_to_string(path));
    }
}
fn wait_baseline(client: &Client, nonce: u64, wan: &str, lan: &str) -> Result<()> {
    let started = Instant::now();
    let mut attempt = 0;
    while started.elapsed() < Duration::from_secs(20) {
        match client.exchange(nonce + attempt) {
            Ok(Some(2)) => return Ok(()),
            Ok(None) => {}
            other => {
                baseline_diagnostics(wan, lan);
                bail!("baseline UDP/ECN result: {other:?}")
            }
        }
        attempt += 1;
    }
    baseline_diagnostics(wan, lan);
    bail!("baseline UDP delivery did not become ready within 20 seconds")
}
fn qos_diagnostics(wan: &str, lan: &str) {
    baseline_diagnostics(wan, lan);
    let ifb = qos::ifb_name("wan0");
    for device in ["wan0", "lan0", ifb.as_str()] {
        for mut args in [
            vec!["-s", "-d", "qdisc", "show", "dev", device],
            vec!["-s", "-d", "class", "show", "dev", device],
            vec!["-s", "-d", "filter", "show", "dev", device],
        ] {
            if args.contains(&"filter") {
                args.extend(["parent", if device == "wan0" { "ffff:" } else { "ae61:" }]);
            }
            match run("/usr/sbin/tc", &args) {
                Ok(bytes) => println!(
                    "QOS_DIAGNOSTIC {args:?}\n{}",
                    String::from_utf8_lossy(&bytes)
                ),
                Err(error) => println!("QOS_DIAGNOSTIC {args:?}: {error:#}"),
            }
        }
    }
    for namespace in [None, Some(wan), Some(lan)] {
        let args = [
            "/proc/net/snmp",
            "/proc/net/snmp6",
            "/proc/net/udp",
            "/proc/net/udp6",
        ];
        let output = if let Some(ns) = namespace {
            let mut command = vec!["netns", "exec", ns, "/bin/cat"];
            command.extend(args);
            ip(&command)
        } else {
            run("/bin/cat", &args)
        };
        if let Ok(bytes) = output {
            println!(
                "QOS_SOCKET_DIAGNOSTIC {namespace:?}\n{}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }
}
fn qos_ownership_diagnostics() {
    let inode = fs::read_link("/proc/self/ns/net").unwrap();
    let inode = inode
        .to_str()
        .unwrap()
        .trim_start_matches("net:[")
        .trim_end_matches(']');
    let file = format!("/run/aegis/qos/net-{inode}/owned.json");
    if let Ok(bytes) = fs::read(&file) {
        println!(
            "QOS_OWNERSHIP_RECEIPT {file}\n{}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let ifb = qos::ifb_name("wan0");
    for (device, parent) in [
        ("lan0", "ae61:"),
        ("wan0", "ffff:"),
        (ifb.as_str(), "ae61:"),
    ] {
        for kind in ["qdisc", "class", "filter"] {
            let mut args = vec!["-j", kind, "show", "dev", device];
            if kind == "filter" {
                args.extend(["parent", parent]);
            }
            match run("/usr/sbin/tc", &args) {
                Ok(bytes) => println!(
                    "QOS_OWNERSHIP_CURRENT {device} {kind}\n{}",
                    String::from_utf8_lossy(&bytes)
                ),
                Err(error) => println!("QOS_OWNERSHIP_CURRENT {device} {kind}: {error:#}"),
            }
        }
    }
}
fn qos_probe(client: &Client, nonce: u64) -> Result<Option<u8>> {
    for attempt in 0..3 {
        let value = client.exchange(nonce + attempt)?;
        if value.is_some() {
            return Ok(value);
        }
    }
    Ok(None)
}
struct Cleanup(Vec<String>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for ns in &self.0 {
            let _ = ip(&["netns", "delete", ns]);
        }
    }
}
fn class_bytes(dev: &str, class: &str) -> Result<u64> {
    let values: Vec<Value> = serde_json::from_slice(&run(
        "/usr/sbin/tc",
        &["-s", "-j", "class", "show", "dev", dev],
    )?)?;
    let value = values
        .iter()
        .find(|v| v["classid"].as_str() == Some(class) || v["handle"].as_str() == Some(class))
        .context("classified HTB leaf is absent")?;
    value["bytes"]
        .as_u64()
        .or_else(|| value["stats"]["bytes"].as_u64())
        .context("native HTB counters unavailable")
}
fn link_index(name: &str) -> Result<u64> {
    let value: Value = serde_json::from_slice(&ip(&["-j", "link", "show", "dev", name])?)?;
    value[0]["ifindex"].as_u64().context("link index missing")
}
fn positive_packets(value: &Value) -> u64 {
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| {
                if name == "packets" {
                    value.as_u64().unwrap_or(0)
                } else {
                    positive_packets(value)
                }
            })
            .sum(),
        Value::Array(items) => items.iter().map(positive_packets).sum(),
        _ => 0,
    }
}
fn vlan_probe() -> Result<()> {
    let socket = UdpSocket::bind("10.100.0.1:45005")?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.send_to(b"native-vlan", "10.100.0.2:5557")?;
    let mut buffer = [0u8; 128];
    let (n, _) = socket.recv_from(&mut buffer)?;
    assert_eq!(&buffer[1..n], b"native-vlan");
    Ok(())
}
fn wg_public(secret: &str) -> Result<String> {
    let mut c = Command::new("/usr/bin/wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    c.stdin
        .take()
        .unwrap()
        .write_all(format!("{secret}\n").as_bytes())?;
    let out = c.wait_with_output()?;
    if !out.status.success() {
        bail!("WireGuard pubkey failed")
    }
    Ok(String::from_utf8(out.stdout)?.trim().into())
}

#[test]
#[ignore = "dedicated appliance guest in a pristine child network namespace only"]
fn guest_geo_qos_advanced_packet_gate() -> Result<()> {
    if std::env::var("AEGIS_NATIVE_GUEST").as_deref() != Ok("1") {
        bail!("AEGIS_NATIVE_GUEST=1 is required")
    }
    aegis::maintenance::require_appliance()?;
    if fs::read_link("/proc/self/ns/net")? == fs::read_link("/proc/1/ns/net")? {
        bail!("initial guest network namespace is forbidden")
    }
    let initial: Vec<Value> = serde_json::from_slice(&ip(&["-j", "-d", "link", "show"])?)?;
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
    if initial.iter().any(|v| {
        !defaults.contains(&v["ifname"].as_str().unwrap_or(""))
            || v["flags"]
                .as_array()
                .is_some_and(|f| f.iter().any(|s| s == "UP"))
            || v["ifalias"].as_str().is_some_and(|s| !s.is_empty())
    }) {
        bail!("pristine child namespace required")
    }
    let wan = format!("ae-wan-{}", std::process::id());
    let lan = format!("ae-lan-{}", std::process::id());
    let _cleanup = Cleanup(vec![wan.clone(), lan.clone()]);
    for ns in [&wan, &lan] {
        ip(&["netns", "add", ns])?;
        ip(&[
            "netns",
            "exec",
            ns,
            "/usr/sbin/ip",
            "link",
            "set",
            "lo",
            "up",
        ])?;
    }
    for (name, peer, ns, router4, peer4, router6, peer6) in [
        (
            "wan0",
            "wp0",
            &wan,
            "192.0.2.1/24",
            "192.0.2.2/24",
            "2001:db8:2::1/64",
            "2001:db8:2::2/64",
        ),
        (
            "lan0",
            "lp0",
            &lan,
            "192.168.50.1/24",
            "192.168.50.2/24",
            "2001:db8:50::1/64",
            "2001:db8:50::2/64",
        ),
    ] {
        ip(&["link", "add", name, "type", "veth", "peer", "name", peer])?;
        ip(&["link", "set", peer, "netns", ns])?;
        ip(&["address", "add", router4, "dev", name])?;
        ip(&["-6", "address", "add", router6, "dev", name, "nodad"])?;
        ip(&["link", "set", name, "up"])?;
        ip(&[
            "netns",
            "exec",
            ns,
            "/usr/sbin/ip",
            "address",
            "add",
            peer4,
            "dev",
            peer,
        ])?;
        ip(&[
            "netns",
            "exec",
            ns,
            "/usr/sbin/ip",
            "-6",
            "address",
            "add",
            peer6,
            "dev",
            peer,
            "nodad",
        ])?;
        ip(&[
            "netns",
            "exec",
            ns,
            "/usr/sbin/ip",
            "link",
            "set",
            peer,
            "up",
        ])?;
        ip(&[
            "netns",
            "exec",
            ns,
            "/usr/sbin/ip",
            "route",
            "add",
            "default",
            "via",
            router4.split('/').next().unwrap(),
        ])?;
        ip(&[
            "netns",
            "exec",
            ns,
            "/usr/sbin/ip",
            "-6",
            "route",
            "add",
            "default",
            "via",
            router6.split('/').next().unwrap(),
        ])?;
    }
    ip(&["link", "set", "lo", "up"])?;
    ip(&["link", "add", "dmz0", "type", "dummy"])?;
    ip(&["address", "add", "198.51.100.1/24", "dev", "dmz0"])?;
    ip(&["link", "set", "dmz0", "up"])?;
    fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n")?;
    fs::write("/proc/sys/net/ipv6/conf/all/forwarding", b"1\n")?;
    nft("table inet ae_native_fixture {\n chain f {\n  type filter hook forward priority 0; policy accept;\n  ct state established,related counter accept\n  counter accept\n }\n chain m {\n  type filter hook prerouting priority -160; policy accept;\n  meta mark set 0xa0000042\n  ct mark set 0xb0000084\n }\n chain p {\n  type filter hook postrouting priority -130; policy accept;\n  meta mark 0xa02a0042 counter\n  ct mark 0xb02a0084 counter\n }\n}\n")?;
    server(&lan, "192.168.50.2:4444")?;
    server(&lan, "[2001:db8:50::2]:4444")?;
    let v4 = Client::new(&wan, "192.0.2.2:40000", "192.168.50.2:4444")?;
    let v6 = Client::new(&wan, "[2001:db8:2::2]:40000", "[2001:db8:50::2]:4444")?;
    wait_baseline(&v4, 1000, &wan, &lan)?;
    wait_baseline(&v6, 2000, &wan, &lan)?;
    println!("PASS native IPv4/IPv6 UDP controls and received ECN");
    let state = tempfile::Builder::new()
        .prefix("ae-gqa-")
        .tempdir_in("/run")?;
    let mut ifaces = vec!["wan0".into(), "lan0".into(), "dmz0".into()];
    let db4ip = u32::from("192.0.2.2".parse::<std::net::Ipv4Addr>()?);
    let db4 = geo::import_csv(
        state.path(),
        format!("\"{db4ip}\",\"{db4ip}\",\"ZZ\",\"Fixture Land\"\n").as_bytes(),
        Some(geo::GeoFamily::Ipv4),
    )?;
    let database4 = db4.sha256.clone();
    let mut gc = geo::GeoConfig {
        enabled: true,
        database_sha256: Some(db4.sha256),
        ipv6_database_sha256: None,
        blocked_countries: vec![],
        scopes: vec![geo::GeoScope {
            id: "wan-in".into(),
            enabled: true,
            chain: geo::GeoChain::Forward,
            direction: geo::GeoDirection::Inbound,
            interfaces: vec!["wan0".into()],
        }],
        unknown_action: geo::UnknownAction::Allow,
    };
    nft(&geo::compile_or_recover(state.path(), &gc, &ifaces)?.nft)?;
    assert!(v4.exchange(3)?.is_some());
    gc.blocked_countries = vec!["ZZ".into()];
    let blocked = geo::compile_or_recover(state.path(), &gc, &ifaces)?;
    nft(&blocked.nft)?;
    geo::remember_compiled(state.path(), &gc, &ifaces, &blocked.nft)?;
    assert_eq!(v4.exchange(4)?, None);
    assert!(v6.exchange(5)?.is_some());
    let rules = String::from_utf8(run(
        "/usr/sbin/nft",
        &["list", "table", "inet", "aegis_geo"],
    )?)?;
    assert!(rules.contains("packets 1") || rules.contains("packets 2"));
    gc.blocked_countries.clear();
    nft(&geo::compile_or_recover(state.path(), &gc, &ifaces)?.nft)?;
    assert!(v4.exchange(6)?.is_some());
    println!(
        "PASS Geo IPv4 deny overrides established-flow accept; reallow restores same UDP flow"
    );
    gc.unknown_action = geo::UnknownAction::Block;
    nft(&geo::compile_or_recover(state.path(), &gc, &ifaces)?.nft)?;
    assert!(v4.exchange(70)?.is_some());
    assert_eq!(v6.exchange(71)?, None);
    gc.unknown_action = geo::UnknownAction::Allow;
    nft(&geo::compile_or_recover(state.path(), &gc, &ifaces)?.nft)?;
    assert!(v6.exchange(72)?.is_some());
    println!("PASS uncovered IPv6 follows explicit unknown block/allow policy");
    let db6ip = u128::from("2001:db8:2::2".parse::<std::net::Ipv6Addr>()?);
    let db6 = geo::import_csv(
        state.path(),
        format!("\"{db6ip}\",\"{db6ip}\",\"ZZ\",\"Fixture Land\"\n").as_bytes(),
        Some(geo::GeoFamily::Ipv6),
    )?;
    gc.database_sha256 = Some(db6.sha256.clone());
    gc.blocked_countries = vec!["ZZ".into()];
    nft(&geo::compile_or_recover(state.path(), &gc, &ifaces)?.nft)?;
    assert_eq!(v6.exchange(7)?, None);
    assert!(v4.exchange(8)?.is_some());
    gc.blocked_countries.clear();
    nft(&geo::compile_or_recover(state.path(), &gc, &ifaces)?.nft)?;
    assert!(v6.exchange(9)?.is_some());
    println!("PASS exact128-bit IPv6 Geo enforcement and separate family coverage");
    gc.database_sha256 = Some(database4);
    gc.ipv6_database_sha256 = Some(db6.sha256);
    gc.blocked_countries = vec!["ZZ".into()];
    let both = geo::compile_or_recover(state.path(), &gc, &ifaces)?;
    nft(&both.nft)?;
    assert_eq!(v4.exchange(90)?, None);
    assert_eq!(v6.exchange(91)?, None);
    let rules: Value = serde_json::from_slice(&run(
        "/usr/sbin/nft",
        &["-j", "list", "chain", "inet", "aegis_geo", "forward"],
    )?)?;
    for family in ["ipv4", "ipv6"] {
        let comment = format!("geo:wan-in:blocked:{family}");
        let matched = rules["nftables"]
            .as_array()
            .context("missing Geo native rule list")?
            .iter()
            .find(|r| r["rule"]["comment"] == comment)
            .context("missing dual-family Geo rule")?;
        assert!(
            positive_packets(matched) > 0,
            "each family must increment its own Geo deny counter"
        );
    }
    geo::remember_compiled(state.path(), &gc, &ifaces, &both.nft)?;
    gc.blocked_countries.clear();
    nft(&geo::compile_or_recover(state.path(), &gc, &ifaces)?.nft)?;
    assert!(v4.exchange(92)?.is_some());
    assert!(v6.exchange(93)?.is_some());
    println!("PASS simultaneous IPv4/IPv6 country blocking, per-family counters and reallow of both existing tuples");
    let classes = vec![
        qos::QosClass {
            id: 2,
            parent: None,
            rate_kbit: 1000,
            ceil_kbit: 10000,
            priority: 4,
            burst_bytes: 65536,
            quantum: 1514,
            fq_codel: qos::FqCodelConfig::default(),
            tx_queue: None,
        },
        qos::QosClass {
            id: 42,
            parent: None,
            rate_kbit: 2000,
            ceil_kbit: 10000,
            priority: 1,
            burst_bytes: 65536,
            quantum: 1514,
            fq_codel: qos::FqCodelConfig::default(),
            tx_queue: None,
        },
    ];
    let mut qc = qos::QosConfig {
        enabled: true,
        vlan_priority_maps: vec![],
        links: vec![
            qos::QosLink {
                interface: "lan0".into(),
                direction: qos::Direction::Egress,
                bandwidth_kbit: 10000,
                default_class: 2,
                classes: classes.clone(),
            },
            qos::QosLink {
                interface: "wan0".into(),
                direction: qos::Direction::Ingress,
                bandwidth_kbit: 10000,
                default_class: 2,
                classes: classes.clone(),
            },
        ],
        rules: vec![],
    };
    qc.links[0].classes[1].tx_queue = Some(0);
    for (interface, direction, set_dscp) in [
        ("lan0", qos::Direction::Egress, 46),
        ("wan0", qos::Direction::Ingress, 10),
    ] {
        qc.rules.push(qos::QosRule {
            id: format!("udp-{interface}"),
            enabled: true,
            interface: interface.into(),
            direction,
            family: qos::Family::Any,
            source: String::new(),
            destination: String::new(),
            protocol: qos::Protocol::Udp,
            source_port: None,
            destination_port: Some(4444),
            dscp_match: None,
            class_id: 42,
            set_dscp: Some(set_dscp),
            set_priority: Some(5),
            save_connection_mark: direction == qos::Direction::Egress,
        });
    }
    nft(&qos::compile_nft(&qc, &ifaces)?)?;
    qos::apply(state.path(), &qc, &ifaces)?;
    assert!(qos::healthy(&qc, &ifaces)?);
    let ingress_device = qos::ifb_name("wan0");
    let ingress_before = class_bytes(&ingress_device, "ae61:2a")?;
    let received4 = qos_probe(&v4, 3000);
    let ingress_after4 = class_bytes(&ingress_device, "ae61:2a")?;
    let received6 = qos_probe(&v6, 4000);
    let ingress_after6 = class_bytes(&ingress_device, "ae61:2a")?;
    if !matches!(received4, Ok(Some(186)))
        || !matches!(received6, Ok(Some(186)))
        || ingress_after4 <= ingress_before
        || ingress_after6 <= ingress_after4
    {
        qos_diagnostics(&wan, &lan);
        bail!("QoS DSCP/ECN traffic check failed: IPv4={received4:?}, IPv6={received6:?}; IFB selected-class byte counters before={ingress_before}, after IPv4={ingress_after4}, after IPv6={ingress_after6}");
    }
    assert!(class_bytes("lan0", "ae61:2a")? > 0);
    assert!(ingress_after6 > 0);
    println!("PASS native IPv4/IPv6 DSCP46 with retained ECN and both-family selected IFB class increments");
    let reapplied = match qos::apply(state.path(), &qc, &ifaces) {
        Ok(value) => value,
        Err(error) => {
            qos_ownership_diagnostics();
            bail!("QoS unchanged reapply failed after classified traffic: {error:#}");
        }
    };
    assert_eq!(reapplied["changed"], false);
    let mut invalid_tx_queue = qc.clone();
    invalid_tx_queue.links[0].classes[1].tx_queue = Some(4095);
    assert!(!qos::healthy(&invalid_tx_queue, &ifaces)?);
    assert!(qos::apply(state.path(), &invalid_tx_queue, &ifaces).is_err());
    assert!(v4.exchange(110)?.is_some());
    let marks = String::from_utf8(run(
        "/usr/sbin/nft",
        &["list", "chain", "inet", "ae_native_fixture", "p"],
    )?)?;
    assert!(!marks.contains("packets 0 bytes 0"));
    println!("PASS native HTB/FQ-CoDel,IFB,IPv4/IPv6 classifiers,masked marks,DSCP46 and retained ECN,verified idempotence");
    run(
        "/usr/sbin/tc",
        &[
            "qdisc", "add", "dev", "dmz0", "root", "handle", "777:", "fq_codel",
        ],
    )?;
    let mut conflict = qc.clone();
    conflict.links.push(qos::QosLink {
        interface: "dmz0".into(),
        direction: qos::Direction::Egress,
        bandwidth_kbit: 10000,
        default_class: 2,
        classes,
    });
    assert!(qos::apply(state.path(), &conflict, &ifaces).is_err());
    assert!(v4.exchange(12)?.is_some());
    let foreign = String::from_utf8(run("/usr/sbin/tc", &["qdisc", "show", "dev", "dmz0"])?)?;
    assert!(foreign.contains("777:"));
    println!("PASS foreign qdisc refusal preserves active QoS and unrelated ownership");
    ip(&[
        "link", "add", "link", "lan0", "name", "lan0.100", "type", "vlan", "id", "100",
    ])?;
    ip(&["address", "add", "10.100.0.1/24", "dev", "lan0.100"])?;
    ip(&["link", "set", "lan0.100", "up"])?;
    ip(&[
        "netns",
        "exec",
        &lan,
        "/usr/sbin/ip",
        "link",
        "add",
        "link",
        "lp0",
        "name",
        "p100",
        "type",
        "vlan",
        "id",
        "100",
        "egress-qos-map",
        "0:6",
    ])?;
    ip(&[
        "netns",
        "exec",
        &lan,
        "/usr/sbin/ip",
        "address",
        "add",
        "10.100.0.2/24",
        "dev",
        "p100",
    ])?;
    ip(&[
        "netns",
        "exec",
        &lan,
        "/usr/sbin/ip",
        "link",
        "set",
        "p100",
        "up",
    ])?;
    ip(&[
        "netns",
        "exec",
        &lan,
        "/usr/sbin/tc",
        "qdisc",
        "add",
        "dev",
        "lp0",
        "ingress",
    ])?;
    ip(&[
        "netns",
        "exec",
        &lan,
        "/usr/sbin/tc",
        "filter",
        "add",
        "dev",
        "lp0",
        "parent",
        "ffff:",
        "protocol",
        "802.1Q",
        "priority",
        "1",
        "flower",
        "skip_hw",
        "vlan_id",
        "100",
        "vlan_prio",
        "6",
        "action",
        "skbedit",
        "mark",
        "0x1234",
    ])?;
    nft("add chain inet ae_native_fixture vlan_out { type filter hook postrouting priority -130; policy accept; }\nadd rule inet ae_native_fixture vlan_out oifname \"lan0.100\" meta priority set 5\nadd chain inet ae_native_fixture vlan_in { type filter hook input priority -130; policy accept; }\nadd rule inet ae_native_fixture vlan_in iifname \"lan0.100\" meta priority 9 counter\n")?;
    ifaces.push("lan0.100".into());
    qc.vlan_priority_maps.push(qos::VlanPriorityMap {
        interface: "lan0.100".into(),
        ingress: vec![qos::PriorityPair { from: 6, to: 9 }],
        egress: vec![qos::PriorityPair { from: 5, to: 6 }],
    });
    qos::apply(state.path(), &qc, &ifaces)?;
    server(&lan, "10.100.0.2:5557")?;
    vlan_probe()?;
    let peer_pcp_packets = || -> Result<u64> {
        Ok(positive_packets(&serde_json::from_slice::<Value>(&ip(
            &[
                "netns",
                "exec",
                &lan,
                "/usr/sbin/tc",
                "-s",
                "-j",
                "filter",
                "show",
                "dev",
                "lp0",
                "parent",
                "ffff:",
            ],
        )?)?))
    };
    assert!(
        peer_pcp_packets()? > 0,
        "peer must observe PCP 6 on tagged frames"
    );
    let ingress_priority: Value = serde_json::from_slice(&run(
        "/usr/sbin/nft",
        &[
            "-j",
            "list",
            "chain",
            "inet",
            "ae_native_fixture",
            "vlan_in",
        ],
    )?)?;
    assert!(
        positive_packets(&ingress_priority) > 0,
        "VLAN ingress PCP 6 must map to skb priority 9"
    );
    assert_eq!(qos::apply(state.path(), &qc, &ifaces)?["changed"], false);
    println!(
        "PASS VLAN on-wire PCP 6, ingress priority 9, TX queue 0 and out-of-range queue refusal"
    );
    assert!(qos::healthy(&qc, &ifaces)?);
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
            name: "dmz0".into(),
            zone: "dmz".into(),
            addresses: vec!["198.51.100.1/24".into()],
            dhcp_client: false,
        },
    ];
    let mut ac = advanced::AdvancedConfig::default();
    let private_a = STANDARD.encode([2u8; 32]);
    let private_b = STANDARD.encode([3u8; 32]);
    let public_a = wg_public(&private_a)?;
    let public_b = wg_public(&private_b)?;
    let advanced_root = state.path().join("advanced");
    advanced::store_secret(&advanced_root, "native-key-v1", &private_a)?;
    ac.wireguard.push(advanced::WireGuard {
        name: "awg0".into(),
        zone: "vpn".into(),
        private_key_id: "native-key-v1".into(),
        listen_port: 51820,
        addresses: vec!["10.80.0.1/24".into()],
        mtu: 1420,
        peers: vec![advanced::WireGuardPeer {
            public_key: public_b,
            preshared_key_id: None,
            endpoint: Some("192.0.2.2:51821".into()),
            allowed_ips: vec!["10.80.0.2/32".into()],
            keepalive_seconds: 1,
            install_routes: false,
        }],
        enabled: true,
    });
    ac.tunnels.push(advanced::Tunnel {
        name: "agre0".into(),
        zone: "vpn".into(),
        kind: advanced::TunnelKind::Gre,
        local: "192.0.2.1".into(),
        remote: "192.0.2.2".into(),
        parent: "wan0".into(),
        mtu: 1420,
        key: 42,
        destination_port: 0,
        addresses: vec!["10.82.0.1/30".into()],
        enabled: true,
    });
    ac.vrfs.push(advanced::Vrf {
        name: "tenant0".into(),
        table: 10042,
        interfaces: vec!["dmz0".into()],
        enabled: true,
    });
    if let Err(error) = advanced::apply(&ac, &p, &advanced_root) {
        if let Ok(bytes) = ip(&["-d", "-j", "link", "show"]) {
            println!(
                "ADVANCED_CREATION_LINK_DIAGNOSTIC\n{}",
                String::from_utf8_lossy(&bytes)
            );
        }
        if let Ok(namespace) = fs::read_link("/proc/self/ns/net") {
            if let Some(inode) = namespace
                .to_str()
                .and_then(|s| s.strip_prefix("net:["))
                .and_then(|s| s.strip_suffix(']'))
            {
                let path = format!("/run/aegis/advanced/net-{inode}/pending.json");
                if let Ok(bytes) = fs::read(path) {
                    println!(
                        "ADVANCED_CREATION_INTENT_DIAGNOSTIC\n{}",
                        String::from_utf8_lossy(&bytes[..bytes.len().min(65_536)])
                    );
                }
            }
        }
        return Err(error);
    }
    let index = link_index("awg0")?;
    advanced::apply(&ac, &p, &advanced_root)?;
    assert_eq!(index, link_index("awg0")?);
    ip(&[
        "netns",
        "exec",
        &wan,
        "/usr/sbin/ip",
        "link",
        "add",
        "wgpeer",
        "type",
        "wireguard",
    ])?;
    let peerconf = state.path().join("peer-wg.conf");
    fs::write(&peerconf,format!("[Interface]\nPrivateKey = {private_b}\nListenPort = 51821\n[Peer]\nPublicKey = {public_a}\nAllowedIPs = 10.80.0.1/32\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 1\n"))?;
    ip(&[
        "netns",
        "exec",
        &wan,
        "/usr/bin/wg",
        "setconf",
        "wgpeer",
        peerconf.to_str().unwrap(),
    ])?;
    ip(&[
        "netns",
        "exec",
        &wan,
        "/usr/sbin/ip",
        "address",
        "add",
        "10.80.0.2/24",
        "dev",
        "wgpeer",
    ])?;
    ip(&[
        "netns",
        "exec",
        &wan,
        "/usr/sbin/ip",
        "link",
        "set",
        "wgpeer",
        "up",
    ])?;
    ip(&[
        "netns",
        "exec",
        &wan,
        "/usr/sbin/ip",
        "link",
        "add",
        "grepeer",
        "type",
        "gre",
        "local",
        "192.0.2.2",
        "remote",
        "192.0.2.1",
        "dev",
        "wp0",
        "key",
        "42",
    ])?;
    ip(&[
        "netns",
        "exec",
        &wan,
        "/usr/sbin/ip",
        "address",
        "add",
        "10.82.0.2/30",
        "dev",
        "grepeer",
    ])?;
    ip(&[
        "netns",
        "exec",
        &wan,
        "/usr/sbin/ip",
        "link",
        "set",
        "grepeer",
        "up",
    ])?;
    for (local, remote) in [
        ("10.80.0.1:45001", "10.80.0.2:5556"),
        ("10.82.0.1:45002", "10.82.0.2:5556"),
    ] {
        server(&wan, remote)?;
        let socket = UdpSocket::bind(local)?;
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
        socket.send_to(b"native-tunnel", remote)?;
        let mut buf = [0u8; 128];
        let (n, _) = socket.recv_from(&mut buf)?;
        assert_eq!(&buf[1..n], b"native-tunnel");
    }
    let routes = String::from_utf8(ip(&["route", "show", "table", "10042"])?)?;
    assert!(routes.contains("198.51.100.0/24"));
    println!("PASS product-created WireGuard handshake+payload,GRE payload,VRF connected routing and topology idempotence");
    ip(&["link", "add", "rogue0", "type", "dummy"])?;
    let mut bad = ac.clone();
    let mut wg = bad.wireguard[0].clone();
    wg.name = "rogue0".into();
    wg.listen_port = 51822;
    bad.wireguard.push(wg);
    assert!(advanced::apply(&bad, &p, &advanced_root).is_err());
    assert_eq!(index, link_index("awg0")?);
    assert!(link_index("rogue0").is_ok());
    advanced::apply(&advanced::AdvancedConfig::default(), &p, &advanced_root)?;
    assert!(link_index("awg0").is_err());
    assert!(link_index("agre0").is_err());
    assert!(link_index("tenant0").is_err());
    assert!(link_index("rogue0").is_ok());
    assert!(
        String::from_utf8(run("/usr/sbin/tc", &["qdisc", "show", "dev", "dmz0"])?)?
            .contains("777:")
    );
    println!("PASS advanced conflict refusal and disable remove only recorded owned resources");
    let mut interrupted = advanced::AdvancedConfig::default();
    interrupted.vrfs.push(advanced::Vrf {
        name: "recover0".into(),
        table: 10043,
        interfaces: vec!["dmz0".into()],
        enabled: true,
    });
    advanced::apply(&interrupted, &p, &advanced_root)?;
    // Reconstruct the exact durable point after RTM_NEWLINK succeeded but
    // before its parent-side readback snapshot. The namespace contains only
    // this fixture's explicitly created topology and a retained foreign dummy.
    ip(&["link", "set", "dev", "dmz0", "nomaster"])?;
    let namespace = fs::read_link("/proc/self/ns/net")?;
    let inode = namespace
        .to_str()
        .context("invalid fixture namespace")?
        .strip_prefix("net:[")
        .and_then(|v| v.strip_suffix(']'))
        .context("invalid fixture namespace")?;
    let journal = std::path::PathBuf::from(format!("/run/aegis/advanced/net-{inode}"));
    let mut candidate: Value = serde_json::from_slice(&fs::read(journal.join("owned.json"))?)?;
    let alias = candidate["links"][0]["alias"]
        .as_str()
        .context("missing unique creation alias")?
        .to_string();
    assert!(alias.starts_with("aegis:advanced:v2:"));
    let command = advanced::NativeCommand {
        binary: "/usr/sbin/ip".into(),
        arguments: [
            "link", "add", "recover0", "alias", &alias, "type", "vrf", "table", "10043",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
    };
    candidate["links"] = json!([]);
    candidate["members"] = json!([]);
    let pending = json!({"version":1,"previous":null,"candidate":candidate,
        "phase":"applying","commands_completed":0,"starting":null,
        "command_intent":{"index":0,"digest":aegis::storage::digest(&serde_json::to_vec(&command)?),
            "effect":{"kind":"create","name":"recover0","device_kind":"vrf","alias":alias}}});
    aegis::storage::atomic_json(&journal.join("pending.json"), &pending)?;
    fs::remove_file(journal.join("owned.json"))?;
    advanced::recover(&advanced_root)?;
    assert!(link_index("recover0").is_err());
    assert!(link_index("rogue0").is_ok());
    assert!(!journal.join("pending.json").exists());
    println!("PASS interrupted native interface creation recovers its pre-recorded unique alias without adopting or deleting an unrelated device");
    qos::apply(state.path(), &qos::QosConfig::default(), &ifaces)?;
    assert!(qos::healthy(&qos::QosConfig::default(), &ifaces)?);
    assert!(link_index(&qos::ifb_name("wan0")).is_err());
    assert!(
        String::from_utf8(run("/usr/sbin/tc", &["qdisc", "show", "dev", "dmz0"])?)?
            .contains("777:")
    );
    let before = peer_pcp_packets()?;
    vlan_probe()?;
    assert_eq!(
        before,
        peer_pcp_packets()?,
        "disabled mapping must restore PCP 0"
    );
    assert!(
        link_index("lan0.100").is_ok(),
        "QoS must preserve externally created VLAN device"
    );
    println!("AEGIS_NATIVE_GEO_QOS_ADVANCED_PASS ipv4=1 ipv6=1 simultaneous_geo=1 existing_flow_deny=1 dscp_ecn=1 mark_mask=1 ifb_classification=1 foreign_ownership=1 wireguard_payload=1 gre_payload=1 vrf=1 vlan_pcp=1 tx_queue_bounds=1 interrupted_create_recovery=1");
    Ok(())
}
